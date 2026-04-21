"""
ML Model Manager - Orchestrates all threat detection models.
Handles model loading, inference pipeline, performance monitoring,
and continuous model updates.
"""
import logging
import os
import json
import time
import threading
from typing import Dict, Optional, List
from datetime import datetime, timezone
import numpy as np
from concurrent.futures import ThreadPoolExecutor, as_completed
import torch
from contextlib import contextmanager

from .anomaly_detector import AnomalyDetectionEngine
from .threat_classifier import ThreatClassifier
from .payload_analyzer import PayloadAnalysisEngine
from .behavioral_analyzer import BehavioralAnalyzer
from signatures.engine import SignatureEngine
from config import gpu_manager, settings
from integrations.otx_client import get_otx_client

logger = logging.getLogger(__name__)


class MLModelManager:
    """
    Central manager for all ML models in AI Firewall.
    Provides unified inference interface and performance tracking.
    """

    def __init__(self, models_dir: str = 'backend/ml/models'):
        self.models_dir = models_dir
        os.makedirs(models_dir, exist_ok=True)

        # Models
        self.anomaly_detector: Optional[AnomalyDetectionEngine] = None
        self.threat_classifier: Optional[ThreatClassifier] = None
        self.payload_analyzer: Optional[PayloadAnalysisEngine] = None
        self.behavioral_analyzer: Optional[BehavioralAnalyzer] = None
        self.signature_engine: Optional[SignatureEngine] = None  # Phase 4

        # Performance metrics — guarded by lock for thread-safe append from executor
        self.inference_times = {
            'anomaly': [],
            'classifier': [],
            'payload': [],
            'behavioral': [],
            'signature': []  # Phase 4
        }
        self._perf_lock = threading.Lock()

        # Score distribution tracking for drift detection
        self._score_window_size = 1000
        self._score_history: List[float] = []
        self._baseline_mean: Optional[float] = None
        self._baseline_std: Optional[float] = None
        self._drift_alert_threshold = 2.0  # z-score threshold

        # Device info
        self.device = gpu_manager.get_device()
        logger.info(f"ML Model Manager initialized on device: {self.device}")

    @staticmethod
    @contextmanager
    def _cuda_stream_ctx():
        """Use a dedicated CUDA stream for thread-safe parallel inference."""
        if torch.cuda.is_available():
            stream = torch.cuda.Stream()
            with torch.cuda.stream(stream):
                yield
            stream.synchronize()
        else:
            yield

    def load_models(self) -> bool:
        """
        Load all trained models from disk.

        Returns:
            True if all models loaded successfully
        """
        try:
            logger.info("Loading ML models...")

            # Load Anomaly Detector
            try:
                ad_dir = os.path.join(self.models_dir, 'anomaly_detector')
                if os.path.exists(ad_dir):
                    self.anomaly_detector = AnomalyDetectionEngine.load_models(
                        ad_dir, device=self.device
                    )
                    logger.info("✓ Anomaly detector loaded")
                else:
                    logger.warning("Anomaly detector model not found")
            except Exception as e:
                logger.error(f"Failed to load anomaly detector: {e}")

            # Load Threat Classifier
            try:
                clf_path = os.path.join(self.models_dir, 'threat_classifier.json')
                if os.path.exists(clf_path):
                    self.threat_classifier = ThreatClassifier.load(
                        clf_path,
                        gpu_id=settings.GPU_DEVICE_ID,
                        use_gpu=gpu_manager.cuda_available and settings.GPU_ENABLED,
                    )
                    logger.info("✓ Threat classifier loaded")
                else:
                    logger.warning("Threat classifier model not found")
            except Exception as e:
                logger.error(f"Failed to load threat classifier: {e}")

            # Load Payload Analyzer
            try:
                pa_path = os.path.join(self.models_dir, 'payload_analyzer.pth')
                if os.path.exists(pa_path):
                    self.payload_analyzer = PayloadAnalysisEngine.load(
                        pa_path, device=self.device
                    )
                    logger.info("✓ Payload analyzer loaded")
                else:
                    logger.warning("Payload analyzer model not found")
            except Exception as e:
                logger.error(f"Failed to load payload analyzer: {e}")

            # Behavioral analyzer doesn't need loading (stateless)
            self.behavioral_analyzer = BehavioralAnalyzer()
            logger.info("✓ Behavioral analyzer initialized")

            # Initialize Signature Engine (Phase 4)
            if settings.SIGNATURE_ENGINE_ENABLED:
                self.signature_engine = SignatureEngine()
                logger.info("✓ Signature engine initialized")

            return True

        except Exception as e:
            logger.error(f"Error loading models: {e}")
            return False

    def score_flow(self, flow_dict: Dict) -> Dict:
        """
        Score a network flow through all available ML engines.

        Args:
            flow_dict: {
                'src_ip': str,
                'dst_ip': str,
                'src_port': int,
                'dst_port': int,
                'protocol': str,
                'duration': float,
                'packets': int,
                'bytes': int,
                'payload_forward': bytes,
                'payload_reverse': bytes,
                'tcp_flags': str,
                'timestamp': float
            }

        Returns:
            {
                'flow_key': str,
                'timestamp': str,
                'anomaly_score': {...},
                'classification': {...},
                'payload_analysis': {...},
                'behavioral_risk': {...},
                'ensemble_threat_score': 0.0-1.0,
                'inference_time_ms': float,
                'recommended_action': str
            }
        """

        flow_key = f"{flow_dict.get('src_ip')}:{flow_dict.get('src_port')}->" \
                   f"{flow_dict.get('dst_ip')}:{flow_dict.get('dst_port')}"

        result = {
            'flow_key': flow_key,
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'scores': {},
            'inference_times': {}
        }

        # Extract features for different models
        flow_features = self._extract_flow_features(flow_dict)

        # Parallel inference (if multiple models available)
        with ThreadPoolExecutor(max_workers=5) as executor:  # Increased to 5 for signature engine
            futures = {}

            if self.anomaly_detector:
                futures['anomaly'] = executor.submit(
                    self._score_anomaly, flow_features
                )

            if self.threat_classifier:
                futures['classification'] = executor.submit(
                    self._score_classification, flow_features
                )

            if self.payload_analyzer and flow_dict.get('payload_forward'):
                futures['payload'] = executor.submit(
                    self._score_payload, flow_dict.get('payload_forward')
                )

            if self.behavioral_analyzer:
                futures['behavioral'] = executor.submit(
                    self._score_behavioral, flow_dict
                )

            if self.signature_engine:  # Phase 4: Signature detection
                futures['signature'] = executor.submit(
                    self._score_signature, flow_dict
                )

            # Collect results
            for model_name, future in futures.items():
                try:
                    score_result = future.result(timeout=5)
                    if score_result:
                        result['scores'][model_name] = score_result.get('scores')
                        result['inference_times'][model_name] = score_result.get('time_ms', 0)
                except Exception as e:
                    logger.warning(f"Error scoring {model_name}: {e}")
                    result['scores'][model_name] = None

        # Ensemble scoring
        result['ensemble_threat_score'] = self._ensemble_threat_score(result['scores'])

        # OTX threat intelligence enrichment — adjust score based on IP reputation
        src_ip = flow_dict.get('src_ip', '')
        dst_ip = flow_dict.get('dst_ip', '')
        otx_client = get_otx_client()
        if otx_client.enabled and src_ip and dst_ip:
            try:
                classification = ''
                if result['scores'].get('classification'):
                    classification = result['scores']['classification'].get('predicted_class', '')
                otx_adjustment = otx_client.adjust_threat_score(
                    result['ensemble_threat_score'], classification, src_ip, dst_ip
                )
                result['ensemble_threat_score'] = otx_adjustment['adjusted_score']
                result['otx_enrichment'] = {
                    'adjustment': otx_adjustment['adjustment'],
                    'reasons': otx_adjustment['reasons'],
                    'reclassification_hint': otx_adjustment.get('reclassification_hint'),
                }
                result['otx_features'] = otx_client.get_ml_enrichment(src_ip, dst_ip)
            except Exception as e:
                logger.debug(f"OTX enrichment skipped in scoring: {e}")

        result['recommended_action'] = self._recommend_action(
            result['ensemble_threat_score'],
            result['scores']
        )

        # Track score distribution for drift detection
        self._track_score(result['ensemble_threat_score'])

        return result

    def _track_score(self, score: float) -> None:
        """Track ensemble score distribution and detect model drift."""
        with self._perf_lock:
            self._score_history.append(score)
            if len(self._score_history) > self._score_window_size:
                self._score_history = self._score_history[-self._score_window_size:]

            # Establish baseline after first full window
            if self._baseline_mean is None and len(self._score_history) >= self._score_window_size:
                self._baseline_mean = float(np.mean(self._score_history))
                self._baseline_std = max(float(np.std(self._score_history)), 1e-6)
                logger.info(f"Drift baseline: mean={self._baseline_mean:.4f}, std={self._baseline_std:.4f}")

            # Check for drift once baseline exists
            if self._baseline_mean is not None and len(self._score_history) >= 100:
                recent_mean = float(np.mean(self._score_history[-100:]))
                z_score = abs(recent_mean - self._baseline_mean) / self._baseline_std
                if z_score > self._drift_alert_threshold:
                    logger.warning(
                        f"MODEL DRIFT DETECTED: recent_mean={recent_mean:.4f}, "
                        f"baseline_mean={self._baseline_mean:.4f}, z={z_score:.2f}"
                    )

    def get_drift_status(self) -> Dict:
        """Return current drift detection status."""
        with self._perf_lock:
            n = len(self._score_history)
            recent_mean = float(np.mean(self._score_history[-100:])) if n >= 100 else None
            return {
                "baseline_established": self._baseline_mean is not None,
                "baseline_mean": self._baseline_mean,
                "baseline_std": self._baseline_std,
                "samples_collected": n,
                "recent_mean": recent_mean,
                "window_size": self._score_window_size,
            }

    def score_batch(self, flows: List[Dict]) -> List[Dict]:
        """Fast batch scoring of multiple flows."""
        results = []
        for flow in flows:
            result = self.score_flow(flow)
            results.append(result)
        return results

    def _extract_flow_features(self, flow_dict: Dict) -> np.ndarray:
        """Extract 50-dimensional feature vector for threat classifier."""
        # Placeholder - actual implementation in Phase 2 data pipeline
        features = np.zeros(50, dtype=np.float32)

        # Basic features (simplified version)
        features[0] = flow_dict.get('duration', 0)
        features[1] = flow_dict.get('packets', 0)
        features[2] = flow_dict.get('bytes', 0) / max(flow_dict.get('packets', 1), 1)

        return features

    def extract_flow_features(self, flow_dict: Dict) -> np.ndarray:
        """Public API for extracting flow feature vectors."""
        return self._extract_flow_features(flow_dict)

    def _score_anomaly(self, features: np.ndarray) -> Optional[Dict]:
        """Score via anomaly detection engine (CUDA-stream-safe)."""
        if not self.anomaly_detector:
            return None

        start = time.time()
        try:
            with self._cuda_stream_ctx():
                result = self.anomaly_detector.predict(features.reshape(1, -1))
            inference_time = (time.time() - start) * 1000

            with self._perf_lock:
                self.inference_times['anomaly'].append(inference_time)

            return {
                'scores': {
                    'ensemble_score': result['ensemble_score'],
                    'is_anomalous': result['is_anomalous'],
                    'confidence': result['confidence']
                },
                'time_ms': inference_time
            }
        except Exception as e:
            logger.error(f"Anomaly scoring error: {e}")
            return None

    def _score_classification(self, features: np.ndarray) -> Optional[Dict]:
        """Score via threat classifier."""
        if not self.threat_classifier:
            return None

        start = time.time()
        try:
            result = self.threat_classifier.predict(features.reshape(1, -1))
            inference_time = (time.time() - start) * 1000

            with self._perf_lock:
                self.inference_times['classifier'].append(inference_time)

            return {
                'scores': {
                    'predicted_class': result['predicted_class'],
                    'confidence': result['confidence'],
                    'top_3': result['top_3_classes']
                },
                'time_ms': inference_time
            }
        except Exception as e:
            logger.error(f"Classification scoring error: {e}")
            return None

    def _score_payload(self, payload_bytes: bytes) -> Optional[Dict]:
        """Score via payload analyzer (CUDA-stream-safe)."""
        if not self.payload_analyzer:
            return None

        start = time.time()
        try:
            with self._cuda_stream_ctx():
                result = self.payload_analyzer.predict(payload_bytes)
            inference_time = (time.time() - start) * 1000

            with self._perf_lock:
                self.inference_times['payload'].append(inference_time)

            return {
                'scores': {
                    'malicious_probability': result['malicious_probability'],
                    'is_malicious': result['is_malicious'],
                    'confidence': result['confidence']
                },
                'time_ms': inference_time
            }
        except Exception as e:
            logger.error(f"Payload scoring error: {e}")
            return None

    def _score_behavioral(self, flow_dict: Dict) -> Optional[Dict]:
        """Score via behavioral analyzer."""
        if not self.behavioral_analyzer:
            return None

        try:
            self.behavioral_analyzer.update_host_profile(flow_dict)
            analysis = self.behavioral_analyzer.analyze_network_behavior()

            return {
                'scores': {
                    'overall_risk': analysis['overall_risk_score'],
                    'alerts': analysis['alerts']
                },
                'time_ms': 0  # Behavioral analysis is asynchronous
            }
        except Exception as e:
            logger.error(f"Behavioral scoring error: {e}")
            return None

    def _score_signature(self, flow_dict: Dict) -> Optional[Dict]:
        """Score via signature detection engine (Phase 4)."""
        if not self.signature_engine:
            return None

        start = time.time()
        try:
            result = self.signature_engine.score_signature(flow_dict)
            inference_time = (time.time() - start) * 1000

            with self._perf_lock:
                self.inference_times['signature'].append(inference_time)

            return {
                'scores': {
                    'signature_score': result['signature_score'],
                    'matched_rules_count': result['matched_rules_count'],
                    'matched_rules': result['matched_rules'],
                    'highest_severity': result['highest_severity']
                },
                'time_ms': inference_time
            }
        except Exception as e:
            logger.error(f"Signature scoring error: {e}")
            return None

    def _ensemble_threat_score(self, scores: Dict) -> float:
        """
        Combine model scores into single threat score (0-1).
        Updated weights (Phase 4):
        - Anomaly: 15%
        - Classifier: 35%
        - Payload: 20%
        - Behavioral: 15%
        - Signature: 15% (NEW)
        """
        weighted_scores = []

        if scores.get('anomaly') and scores['anomaly'].get('ensemble_score'):
            weighted_scores.append(
                (scores['anomaly']['ensemble_score'], 0.15)  # 15% weight (reduced from 20%)
            )

        if scores.get('classification') and scores['classification'].get('confidence'):
            predicted_class = scores['classification'].get('predicted_class', 'BENIGN')
            confidence = scores['classification']['confidence']
            # Only treat classifier confidence as a threat signal when predicting a threat class.
            # Treating BENIGN confidence as threat score would invert the signal.
            threat_confidence = confidence if predicted_class != 'BENIGN' else (1.0 - confidence)
            weighted_scores.append(
                (float(np.clip(threat_confidence, 0.0, 1.0)), 0.35)  # 35% weight
            )

        if scores.get('payload') and scores['payload'].get('malicious_probability'):
            weighted_scores.append(
                (scores['payload']['malicious_probability'], 0.20)  # 20% weight (reduced from 25%)
            )

        if scores.get('behavioral') and scores['behavioral'].get('overall_risk'):
            weighted_scores.append(
                (scores['behavioral']['overall_risk'], 0.15)  # 15% weight (unchanged)
            )

        if scores.get('signature') and scores['signature'].get('signature_score') is not None:
            weighted_scores.append(
                (scores['signature']['signature_score'], 0.15)  # 15% weight (NEW)
            )

        if not weighted_scores:
            return 0.0

        # Weighted average
        total_weight = sum(w for _, w in weighted_scores)
        ensemble = sum(s * w for s, w in weighted_scores) / total_weight

        return float(ensemble)

    def _recommend_action(self, threat_score: float, scores: Dict) -> str:
        """
        Recommend action based on threat score and model outputs.

        BLOCK is only issued when the ensemble score is high AND at least one
        high-confidence signal supports it, preventing false-positive blocks
        caused by a single low-confidence model outlier.
        """
        if threat_score < 0.3:
            return 'ALLOW'
        elif threat_score < 0.6:
            return 'MONITOR'
        elif threat_score < 0.8:
            return 'ALERT'
        else:
            # Require corroborating high-confidence signal before blocking
            max_confidence = 0.0
            clf = scores.get('classification')
            if clf and clf.get('predicted_class', 'BENIGN') != 'BENIGN':
                max_confidence = max(max_confidence, clf.get('confidence', 0.0))
            sig = scores.get('signature')
            if sig and sig.get('signature_score', 0) > 0:
                max_confidence = max(max_confidence, sig['signature_score'])
            pay = scores.get('payload')
            if pay:
                max_confidence = max(max_confidence, pay.get('malicious_probability', 0.0))
            # Only block if at least one model is confident enough
            if max_confidence >= 0.7:
                return 'BLOCK'
            return 'ALERT'

    def get_performance_stats(self) -> Dict:
        """
        Get ML model performance statistics.

        Returns:
            {
                'model_status': {...},
                'inference_latencies': {...},
                'throughput_flows_per_second': float,
                'gpu_status': {...}
            }
        """
        stats = {
            'model_status': {
                'anomaly_detector': bool(self.anomaly_detector),
                'threat_classifier': bool(self.threat_classifier),
                'payload_analyzer': bool(self.payload_analyzer),
                'behavioral_analyzer': bool(self.behavioral_analyzer),
                'signature_engine': bool(self.signature_engine)  # Phase 4
            },
            'inference_latencies_ms': {
                'anomaly': self._avg_inference_time('anomaly'),
                'classifier': self._avg_inference_time('classifier'),
                'payload': self._avg_inference_time('payload'),
                'behavioral': self._avg_inference_time('behavioral'),
                'signature': self._avg_inference_time('signature')  # Phase 4
            },
            'gpu_device': gpu_manager.get_device(),
            'gpu_info': gpu_manager.get_status()
        }

        return stats

    def _avg_inference_time(self, model_name: str) -> float:
        """Get average inference time for a model."""
        times = self.inference_times.get(model_name, [])
        if not times:
            return 0.0
        return float(np.mean(times[-100:]))  # Last 100 inferences

    def save_models(self) -> bool:
        """Save all models to disk."""
        try:
            if self.anomaly_detector:
                ad_dir = os.path.join(self.models_dir, 'anomaly_detector')
                self.anomaly_detector.save_models(ad_dir)

            if self.threat_classifier:
                clf_path = os.path.join(self.models_dir, 'threat_classifier.json')
                self.threat_classifier.save(clf_path)

            if self.payload_analyzer:
                pa_path = os.path.join(self.models_dir, 'payload_analyzer.pth')
                self.payload_analyzer.save(pa_path)

            logger.info("All models saved successfully")
            return True

        except Exception as e:
            logger.error(f"Error saving models: {e}")
            return False


# ---------------------------------------------------------------------------
# Canonical process-wide singleton (BF5 — closes PF-6)
# ---------------------------------------------------------------------------
# Every subsystem that needs to score flows (api.ml_routes, api.flow_routes,
# backend.main lifespan) must go through ``get_model_manager()`` so only ONE
# MLModelManager exists per process. Multiple instances would each load the
# full XGBoost / CNN+BiLSTM / IsolationForest ensemble into memory and race
# on the GPU, which is exactly what PF-6 flagged.
#
# Thread-safety: double-checked locking. The outer ``is None`` avoids taking
# the lock on the hot path after initialization.

_MANAGER_SINGLETON: Optional["MLModelManager"] = None
_MANAGER_LOCK = threading.Lock()


def get_model_manager() -> "MLModelManager":
    """Return the process-wide MLModelManager, constructing + loading on first call."""
    global _MANAGER_SINGLETON
    if _MANAGER_SINGLETON is None:
        with _MANAGER_LOCK:
            if _MANAGER_SINGLETON is None:
                mgr = MLModelManager()
                # load_models() is idempotent and logs its own failures; we
                # still want the instance cached even on partial load so that
                # subsequent callers do not thrash the filesystem retrying.
                try:
                    mgr.load_models()
                except Exception:  # noqa: BLE001 — load failures surface via /readyz
                    logger.exception("MLModelManager.load_models() raised during singleton init")
                _MANAGER_SINGLETON = mgr
    return _MANAGER_SINGLETON


def reset_model_manager_for_testing() -> None:
    """Test-only hook to drop the cached singleton."""
    global _MANAGER_SINGLETON
    with _MANAGER_LOCK:
        _MANAGER_SINGLETON = None


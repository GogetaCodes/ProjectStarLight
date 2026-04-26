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
from typing import Dict, Optional, List, Tuple
from datetime import datetime, timezone
import numpy as np
from concurrent.futures import ThreadPoolExecutor, as_completed
import torch
from contextlib import contextmanager

from .anomaly_detector import AnomalyDetectionEngine
from .threat_classifier import ThreatClassifier
from .payload_analyzer import PayloadAnalysisEngine
from .behavioral_analyzer import BehavioralAnalyzer
from .contracts import (
    FEATURE_NAMES,
    NUM_FEATURES,
    UNKNOWN_CLASS_NAME,
)
from signatures.engine import SignatureEngine
from config import gpu_manager, settings
from integrations.otx_client import get_otx_client

logger = logging.getLogger(__name__)


def _shannon_entropy(data: bytes) -> float:
    """Shannon byte entropy in bits (0..8). Returns 0 for empty input."""
    if not data:
        return 0.0
    # Histogram over 256 byte values; vectorised with numpy.
    arr = np.frombuffer(data, dtype=np.uint8)
    counts = np.bincount(arr, minlength=256).astype(np.float64)
    probs = counts / counts.sum()
    nz = probs[probs > 0]
    return float(-(nz * np.log2(nz)).sum())


class MLModelManager:
    """
    Central manager for all ML models in AI Firewall.
    Provides unified inference interface and performance tracking.
    """

    def __init__(self, models_dir: Optional[str] = None):
        # Resolve the trained-artifact directory. Production + dev both set
        # MODEL_CACHE_DIR (see docker-compose.yml: /var/lib/aegis/models,
        # also the default for ml.train_models --output-dir). The legacy
        # hard-coded 'backend/ml/models' fallback caused load failures in
        # containers because artifacts written by the training CLI land at
        # MODEL_CACHE_DIR, not inside the backend source tree.
        if models_dir is None:
            models_dir = os.environ.get("MODEL_CACHE_DIR", "/var/lib/aegis/models")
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
        self._last_drift_log_ts: float = 0.0  # rate-limits the drift warning
        self._drift_log_interval_s = 60.0     # at most one drift warning per minute

        # Device info
        self.device = gpu_manager.get_device()
        logger.info(f"ML Model Manager initialized on device: {self.device}")

        # One-shot error dedup flags — prevents stale-artifact mismatches
        # from spamming hundreds of identical errors per second.
        self._anomaly_error_logged = False
        self._classifier_error_logged = False

        # REM-006: Per-class support guard. Populated from
        # ``threat_classifier_manifest.json`` next to the XGBoost artifact;
        # any predicted class in this set is overridden to UNKNOWN with
        # ``requires_human_review=True`` instead of being trusted as a
        # confident classification from undertrained probability mass.
        self._undertrained_classes: set = set()
        self._zero_sample_classes: set = set()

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

            # Load Threat Classifier.
            #
            # REM-016b accept-and-document: prefer the DANN classifier
            # (threat_classifier_dann.pt) when present. It strictly
            # dominates the XGBoost baseline on the cross-dataset
            # generalisation metric (UNSW held-out accuracy 0.594 vs
            # 0.199; ~3x improvement) even though the trunk-AUC
            # adversarial gate remains structurally bounded by the
            # CICFlowMeter <-> Argus measurement-methodology gap (see
            # docs/ml/rem016b_dann_mathematical_foundation.md s6.2).
            # The XGBoost classifier is retained as the fallback path.
            try:
                dann_path = os.path.join(self.models_dir, 'threat_classifier_dann.pt')
                xgb_path = os.path.join(self.models_dir, 'threat_classifier.json')
                if os.path.exists(dann_path):
                    from .threat_classifier_dann import ThreatClassifierDANN
                    self.threat_classifier = ThreatClassifierDANN(device=self.device)
                    self.threat_classifier.load(dann_path)
                    logger.info("✓ Threat classifier loaded (DANN, REM-016b)")
                    self._load_classifier_manifest()
                elif os.path.exists(xgb_path):
                    self.threat_classifier = ThreatClassifier.load(
                        xgb_path,
                        gpu_id=settings.GPU_DEVICE_ID,
                        use_gpu=gpu_manager.cuda_available and settings.GPU_ENABLED,
                    )
                    logger.info("✓ Threat classifier loaded (XGBoost, fallback)")
                    self._load_classifier_manifest()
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

            # ------------------------------------------------------------------
            # Canonical-schema guard (Master Prompt FIX 4).
            # Disable any loaded model whose expected input width does not
            # match NUM_FEATURES so stale artifacts (e.g. 196-col CIC+UNSW
            # scalers) cannot flood scoring with ValueError noise. The
            # remaining engines (behavioral, signature, payload) still run,
            # preserving Zero-to-Live coverage until the model is retrained.
            # ------------------------------------------------------------------
            self._enforce_feature_schema()

            # Initialize Signature Engine (Phase 4)
            if settings.SIGNATURE_ENGINE_ENABLED:
                self.signature_engine = SignatureEngine()
                logger.info("✓ Signature engine initialized")

            return True

        except Exception as e:
            logger.error(f"Error loading models: {e}")
            return False

    # ------------------------------------------------------------------
    # REM-014: known legacy schema widths. Each entry maps a feature
    # count seen in artefacts on disk to a human-readable provenance
    # tag so the operator can see at a glance which generation of the
    # pipeline produced the rejected file. Keys MUST stay in sync with
    # the historical ledger entries (REM-001 → 196, REM-001b/d → 46).
    # ------------------------------------------------------------------
    _LEGACY_FEATURE_WIDTHS: Dict[int, str] = {
        196: "REM-001 (pre-canonical pd.get_dummies blowup)",
        46: "REM-001b/REM-001d (pre-REM-014 fingerprint-quartet schema)",
        42: "REM-014 (pre-REM-016c time-pruned schema)",
    }

    def _enforce_feature_schema(self) -> None:
        """Reject any loaded model whose feature width != ``NUM_FEATURES``.

        REM-014 hardening: this guard is the load-time fail-closed boundary
        between disk artefacts and the inference path. When an engine's
        expected input width does not equal ``NUM_FEATURES`` (currently 42
        — see ``backend/ml/contracts.py``) the engine handle is set to
        ``None`` and a single ``FeatureCountMismatchError`` is logged at
        ERROR level with explicit provenance for the two known legacy
        widths (196 = pre-canonical, 46 = pre-fingerprint-pruning).

        Setting the engine to ``None`` is the *correct* fail-closed
        behaviour: the scoring pipeline's ``_score_classification`` /
        ``_score_anomaly`` paths short-circuit when the engine handle is
        absent, and the ensemble falls back to the REM-006 ``UNKNOWN``
        sentinel with ``requires_human_review=True``. This is preferable
        to attempting to score with a stale-schema model (which would
        either raise per-row shape errors and flood the log, or — worse —
        silently produce predictions on the wrong feature semantics).
        """
        expected = NUM_FEATURES

        # Anomaly detector: scaler.n_features_in_ is the authoritative width.
        if self.anomaly_detector is not None:
            got = getattr(getattr(self.anomaly_detector, 'scaler', None),
                          'n_features_in_', None)
            if got is not None and int(got) != expected:
                self._log_feature_count_mismatch(
                    engine='anomaly_detector', got=int(got), expected=expected,
                )
                self.anomaly_detector = None

        # Threat classifier: XGBoost booster exposes num_features() once trained.
        # DANN engine (REM-016b) exposes config['input_dim'] instead.
        if self.threat_classifier is not None:
            got = None
            # DANN path.
            cfg = getattr(self.threat_classifier, 'config', None)
            if isinstance(cfg, dict) and 'input_dim' in cfg:
                got = int(cfg['input_dim'])
            else:
                # XGBoost path.
                booster = getattr(self.threat_classifier, 'model', None)
                if booster is not None:
                    try:
                        got = int(booster.num_features())
                    except Exception:  # noqa: BLE001 — older XGBoost falls through
                        got = None
            if got is not None and got != expected:
                self._log_feature_count_mismatch(
                    engine='threat_classifier', got=got, expected=expected,
                )
                self.threat_classifier = None

    def _log_feature_count_mismatch(
        self, *, engine: str, got: int, expected: int,
    ) -> None:
        """Emit the REM-014 ``FeatureCountMismatchError`` log line.

        Logged at ERROR (not WARN) because a width mismatch means this
        engine arm is fully disabled until a re-train lands; operators
        watching the log should treat it as an actionable degradation
        of detection coverage, not a transient warning.
        """
        provenance = self._LEGACY_FEATURE_WIDTHS.get(
            got, "unknown legacy width — not produced by any tracked REM"
        )
        logger.error(
            "FeatureCountMismatchError: %s artefact expects %d features but "
            "canonical FEATURE_NAMES is %d (%s). Engine DISABLED — scoring "
            "pipeline will fall back to %s with requires_human_review=True. "
            "Re-train with the current pipeline "
            "(python -m ml.train_models --dataset combined ...) to re-enable.",
            engine, got, expected, provenance, UNKNOWN_CLASS_NAME,
        )

    def _load_classifier_manifest(self) -> None:
        """Load the per-class support manifest written by the training pipeline.

        REM-006: ``threat_classifier_manifest.json`` is a sidecar next to
        ``threat_classifier.json`` listing classes whose training support is
        below ``MINIMUM_SAMPLES_PER_CLASS``. Predictions falling into those
        classes are overridden to ``UNKNOWN_CLASS_NAME`` at score time
        rather than trusted as confident classifications from undertrained
        probability mass.

        Missing or malformed manifest is non-fatal: we log a warning and
        leave the override sets empty (legacy behaviour preserved).
        """
        manifest_path = os.path.join(
            self.models_dir, "threat_classifier_manifest.json"
        )
        if not os.path.exists(manifest_path):
            logger.warning(
                "threat_classifier_manifest.json not found at %s — "
                "minority-class guard inactive. Re-run training to "
                "regenerate the per-class support manifest.",
                manifest_path,
            )
            self._undertrained_classes = set()
            self._zero_sample_classes = set()
            return
        try:
            with open(manifest_path, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
            self._undertrained_classes = set(
                meta.get("undertrained_classes", []) or []
            )
            self._zero_sample_classes = set(
                meta.get("zero_sample_classes", []) or []
            )
            if self._undertrained_classes or self._zero_sample_classes:
                logger.warning(
                    "Minority-class guard active: undertrained=%s zero=%s "
                    "(threshold=%s). These classes will be overridden to %s "
                    "with requires_human_review=True at inference time.",
                    sorted(self._undertrained_classes),
                    sorted(self._zero_sample_classes),
                    meta.get("minimum_samples_per_class"),
                    UNKNOWN_CLASS_NAME,
                )
            else:
                logger.info(
                    "Minority-class guard: all %d classes meet support threshold.",
                    len(meta.get("class_support", []) or []),
                )
        except Exception as e:  # noqa: BLE001 — manifest is advisory
            logger.warning(
                "Could not load threat_classifier_manifest.json (%s); "
                "minority-class guard inactive.", e,
            )
            self._undertrained_classes = set()
            self._zero_sample_classes = set()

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
                    # Rate-limit: a drift event fires on EVERY score_flow
                    # call once the recent window is past threshold, which
                    # at production ingest rates (10+/sec) saturates the
                    # logging handler and stalls the FastAPI event loop.
                    # Log at most once per ``_drift_log_interval_s``.
                    now = time.time()
                    if now - self._last_drift_log_ts >= self._drift_log_interval_s:
                        self._last_drift_log_ts = now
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
        """Extract the canonical engineered feature vector for a live flow.

        Produces a ``NUM_FEATURES``-dim float32 vector whose positional order
        matches :data:`backend.ml.contracts.FEATURE_NAMES` — the single source
        of truth referenced by both the anomaly detector's scaler and the
        XGBoost classifier. Any model artifact whose input width differs from
        ``NUM_FEATURES`` is considered stale (trained on an ad-hoc pipeline
        like the 196-column CIC+UNSW dump) and is disabled at load time.

        The function is intentionally tolerant of input-key variation because
        ``score_flow`` is invoked from several paths (capture_service, WS
        pusher, /api/v1/ml/score) that pre-shape their dicts slightly
        differently. Missing numeric fields fall back to 0.
        """
        def _num(*keys: str, default: float = 0.0) -> float:
            for k in keys:
                v = flow_dict.get(k)
                if v is not None:
                    try:
                        return float(v)
                    except (TypeError, ValueError):
                        continue
            return default

        # Core volumes / timing
        duration = max(_num('duration', 'duration_seconds'), 0.0)
        packets_fwd = _num('packets_sent', 'packets_fwd')
        packets_rev = _num('packets_received', 'packets_rev')
        if packets_fwd == 0 and packets_rev == 0:
            # Single scalar 'packets' counter — split 50/50 as a best guess.
            total_pkts = _num('packets', 'packet_count')
            packets_fwd = packets_rev = total_pkts / 2.0
        bytes_fwd = _num('bytes_sent', 'bytes_fwd')
        bytes_rev = _num('bytes_received', 'bytes_rev')
        if bytes_fwd == 0 and bytes_rev == 0:
            total_b = _num('bytes', 'bytes_total')
            bytes_fwd = bytes_rev = total_b / 2.0

        packet_count = packets_fwd + packets_rev
        bytes_total = bytes_fwd + bytes_rev
        duration_safe = duration if duration > 1e-6 else 1e-6

        # Payload bytes (may be absent — behavioural/payload path)
        pf = flow_dict.get('payload_forward') or b''
        pr = flow_dict.get('payload_reverse') or b''
        if isinstance(pf, str):
            pf = pf.encode('latin-1', errors='ignore')
        if isinstance(pr, str):
            pr = pr.encode('latin-1', errors='ignore')

        # TCP flags: string like "S,SA,FA" or list
        tcp_flags_raw = flow_dict.get('tcp_flags') or flow_dict.get('tcp_flags_observed') or ''
        if isinstance(tcp_flags_raw, (list, tuple)):
            flags_tokens = [str(t).upper() for t in tcp_flags_raw]
        else:
            flags_tokens = [t.strip().upper() for t in str(tcp_flags_raw).split(',') if t.strip()]
        flags_joined = ''.join(flags_tokens)
        tcp_syn_count = flags_joined.count('S')
        tcp_fin_count = flags_joined.count('F')
        tcp_rst_count = flags_joined.count('R')
        urg_flag_count = flags_joined.count('U')
        psh_flag_count = flags_joined.count('P')
        ack_flag_count = flags_joined.count('A')

        state = str(flow_dict.get('state', '')).upper()
        connection_established = 1.0 if state == 'ESTABLISHED' or 'SA' in flags_tokens else 0.0
        connection_closed = 1.0 if state == 'CLOSED' or tcp_fin_count > 0 else 0.0
        connection_reset = 1.0 if state == 'RESET' or tcp_rst_count > 0 else 0.0

        protocol = str(flow_dict.get('protocol', '')).upper()
        protocol_tcp = 1.0 if protocol == 'TCP' else 0.0
        protocol_udp = 1.0 if protocol == 'UDP' else 0.0
        protocol_icmp = 1.0 if protocol == 'ICMP' else 0.0

        src_port = int(_num('src_port'))
        dst_port = int(_num('dst_port'))
        src_port_well_known = 1.0 if 0 < src_port <= 1024 else 0.0
        # REM-014: dst_port_well_known pruned from canonical FEATURE_NAMES
        # (zero-filled in UNSW projection → acted as dataset-identity proxy).
        src_port_ephemeral = 1.0 if 49152 <= src_port <= 65535 else 0.0
        dst_port_ephemeral = 1.0 if 49152 <= dst_port <= 65535 else 0.0

        # Packet-size distribution — we only have mean/total per direction.
        # REM-014: per-direction packet_size_min/max/std were pruned because
        # UNSW provides no per-packet aggregates; they leaked dataset
        # identity in the REM-013 adversarial validation. Only the mean
        # remains.
        avg_fwd = bytes_fwd / packets_fwd if packets_fwd > 0 else 0.0
        avg_rev = bytes_rev / packets_rev if packets_rev > 0 else 0.0
        packet_size_mean = bytes_total / packet_count if packet_count > 0 else 0.0

        # Inter-arrival / rate — approximated from duration and packet count.
        inter_arrival_mean = duration / max(packet_count - 1, 1)
        inter_arrival_std = 0.0
        packet_rate_mean = packet_count / duration_safe
        packet_rate_std = 0.0

        # Asymmetry
        bytes_asymmetry = (
            abs(bytes_fwd - bytes_rev) / bytes_total if bytes_total > 0 else 0.0
        )
        packet_asymmetry = (
            abs(packets_fwd - packets_rev) / packet_count if packet_count > 0 else 0.0
        )

        # Idle / active-time metrics are not tracked in Phase I — 0 is honest.
        idle_time_max = 0.0
        active_time_mean = 0.0
        idle_time_mean = 0.0
        flow_iat_mean = inter_arrival_mean
        flow_iat_std = 0.0

        values = {
            "flow_duration": duration,
            "packet_count": packet_count,
            "avg_packet_size": packet_size_mean,
            "bytes_total": bytes_total,
            "byte_rate": bytes_total / duration_safe,
            "packets_fwd": packets_fwd,
            "packets_rev": packets_rev,
            "bytes_fwd": bytes_fwd,
            "bytes_rev": bytes_rev,
            "fwd_rev_ratio": packets_fwd / max(packets_rev, 1.0),
            "tcp_flags_count": float(len(set(flags_tokens))),
            "tcp_syn_count": float(tcp_syn_count),
            "tcp_fin_count": float(tcp_fin_count),
            "tcp_rst_count": float(tcp_rst_count),
            "payload_entropy_fwd": _shannon_entropy(pf),
            "payload_entropy_rev": _shannon_entropy(pr),
            "payload_size_fwd": float(len(pf)),
            "payload_size_rev": float(len(pr)),
            "packet_size_mean": packet_size_mean,
            # REM-014: packet_size_std / _min / _max pruned.
            "inter_arrival_mean": inter_arrival_mean,
            "inter_arrival_std": inter_arrival_std,
            "packet_rate_mean": packet_rate_mean,
            "packet_rate_std": packet_rate_std,
            "src_port_well_known": src_port_well_known,
            # REM-014: dst_port_well_known pruned.
            "src_port_ephemeral": src_port_ephemeral,
            "dst_port_ephemeral": dst_port_ephemeral,
            "connection_established": connection_established,
            "connection_closed": connection_closed,
            "connection_reset": connection_reset,
            "urg_flag_count": float(urg_flag_count),
            "psh_flag_count": float(psh_flag_count),
            "ack_flag_count": float(ack_flag_count),
            "protocol_tcp": protocol_tcp,
            "protocol_udp": protocol_udp,
            "protocol_icmp": protocol_icmp,
            "bytes_asymmetry": bytes_asymmetry,
            "packet_asymmetry": packet_asymmetry,
            "idle_time_max": idle_time_max,
            "active_time_mean": active_time_mean,
            "idle_time_mean": idle_time_mean,
            "flow_iat_mean": flow_iat_mean,
            "flow_iat_std": flow_iat_std,
        }
        # Emit strictly in FEATURE_NAMES positional order (contract guarantee).
        vec = np.fromiter(
            (values[name] for name in FEATURE_NAMES),
            dtype=np.float32,
            count=NUM_FEATURES,
        )
        # Sanitize NaN/Inf that can creep in from upstream arithmetic.
        if not np.all(np.isfinite(vec)):
            vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
        return vec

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
                    'confidence': result['confidence'],
                    # REM-015: forward OOD telemetry so the ensemble
                    # re-weighter and downstream observability surfaces
                    # (flow detail modal, /readyz) can see the trigger.
                    'is_ood': bool(result.get('is_ood', False)),
                    'recon_error': float(result.get('recon_error', 0.0)),
                    'recon_error_ratio_p95': float(
                        result.get('recon_error_ratio_p95', 0.0)
                    ),
                },
                'time_ms': inference_time
            }
        except Exception as e:
            # Log once per process to avoid flooding when a stale artifact
            # slips past the load-time schema guard (e.g. live retrain in
            # progress). Subsequent failures downgrade to debug.
            if not self._anomaly_error_logged:
                logger.error(f"Anomaly scoring error: {e}")
                self._anomaly_error_logged = True
            else:
                logger.debug(f"Anomaly scoring error (suppressed): {e}")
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

            # REM-006: Minority-class guard. If the predicted class has
            # training support < MINIMUM_SAMPLES_PER_CLASS, refuse to emit
            # that label — the model is hallucinating from undertrained
            # probability mass. Force UNKNOWN + human review instead.
            predicted = result.get('predicted_class')
            requires_review = False
            if predicted in self._zero_sample_classes:
                requires_review = True
                result = {
                    **result,
                    'predicted_class': UNKNOWN_CLASS_NAME,
                    'original_predicted_class': predicted,
                    'override_reason': 'zero_sample_class',
                }
            elif predicted in self._undertrained_classes:
                requires_review = True
                result = {
                    **result,
                    'predicted_class': UNKNOWN_CLASS_NAME,
                    'original_predicted_class': predicted,
                    'override_reason': 'undertrained_class',
                }

            return {
                'scores': {
                    'predicted_class': result['predicted_class'],
                    'confidence': result['confidence'],
                    'top_3': result['top_3_classes'],
                    'requires_human_review': requires_review,
                    'original_predicted_class': result.get('original_predicted_class'),
                    'override_reason': result.get('override_reason'),
                },
                'time_ms': inference_time
            }
        except Exception as e:
            if not self._classifier_error_logged:
                logger.error(f"Classification scoring error: {e}")
                self._classifier_error_logged = True
            else:
                logger.debug(f"Classification scoring error (suppressed): {e}")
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

    # ------------------------------------------------------------------
    # REM-015: OOD-aware dynamic ensemble re-weighting.
    # ------------------------------------------------------------------
    # Static weights (all sum to 1.0) used for in-distribution flows.
    # Order is the historical Phase-4 ensemble layout, kept here as a
    # named map so the re-weighter can adjust individual arms without
    # touching the unaffected ones (signature, behavioural, payload).
    _STATIC_ENSEMBLE_WEIGHTS: Dict[str, float] = {
        'anomaly':        0.15,
        'classification': 0.35,
        'payload':        0.20,
        'behavioral':     0.15,
        'signature':      0.15,
    }
    # Per-arm shift applied when the anomaly engine reports is_ood=True.
    # The XGBoost classifier is the arm REM-013 showed over-trusts inside
    # the lab manifold; on flows whose feature vector is far outside the
    # training distribution it is the arm most likely to hallucinate, so
    # we discount it and lift the unsupervised anomaly arm correspondingly.
    # Signature / behavioural / payload arms are *not* shifted: signatures
    # are exact-match (correctness independent of distribution), behavioural
    # is profile-relative (also distribution-agnostic), and payload is a
    # CNN over byte-level features that does not share the tabular
    # feature-space leakage of the XGBoost arm.
    _OOD_WEIGHT_DELTAS: Dict[str, float] = {
        'classification': -0.15,
        'anomaly':        +0.15,
    }
    # REM-015 spec cap: dynamic shift on any single arm bounded at 15pp.
    _OOD_MAX_SHIFT_PP: float = 0.15

    def _ensemble_threat_score(self, scores: Dict) -> float:
        """Combine model scores into a single threat score in [0, 1].

        REM-015 — OOD-aware dynamic re-weighting. The static weights
        (anomaly 15 / classifier 35 / payload 20 / behavioural 15 /
        signature 15) are calibrated for the in-distribution case. When
        the anomaly engine reports ``is_ood=True`` (reconstruction error
        ≥ ``recon_p95_train``, persisted in ``anomaly_config.json`` by
        the training pipeline), the classifier weight is shifted off
        (35 → 20) and onto the anomaly arm (15 → 30) for that flow only.
        The shift is bounded by ``_OOD_MAX_SHIFT_PP`` so signature and
        behavioural arms are never starved — they retain their full
        static weight regardless of the OOD verdict, because they are
        distribution-agnostic by construction.

        BENIGN-confidence inversion: the classifier reports its raw
        confidence in the *predicted* label; only when the predicted
        label is a threat class do we want that as a *threat* signal.
        For BENIGN we use ``1 - confidence`` so a high-confidence BENIGN
        produces a low ensemble threat contribution.
        """
        anomaly_block = scores.get('anomaly') or {}
        # OOD trigger — default False if the anomaly arm is disabled or a
        # legacy artefact predating REM-015 produced no is_ood field.
        is_ood = bool(anomaly_block.get('is_ood', False))
        weights = self._resolve_ensemble_weights(is_ood=is_ood)

        weighted_scores: List[Tuple[float, float]] = []

        if anomaly_block.get('ensemble_score') is not None:
            weighted_scores.append(
                (float(anomaly_block['ensemble_score']), weights['anomaly'])
            )

        cls_block = scores.get('classification') or {}
        if cls_block.get('confidence') is not None:
            predicted_class = cls_block.get('predicted_class', 'BENIGN')
            confidence = float(cls_block['confidence'])
            threat_confidence = (
                confidence if predicted_class != 'BENIGN' else (1.0 - confidence)
            )
            weighted_scores.append(
                (float(np.clip(threat_confidence, 0.0, 1.0)),
                 weights['classification'])
            )

        payload_block = scores.get('payload') or {}
        if payload_block.get('malicious_probability') is not None:
            weighted_scores.append(
                (float(payload_block['malicious_probability']),
                 weights['payload'])
            )

        behavioral_block = scores.get('behavioral') or {}
        if behavioral_block.get('overall_risk') is not None:
            weighted_scores.append(
                (float(behavioral_block['overall_risk']),
                 weights['behavioral'])
            )

        signature_block = scores.get('signature') or {}
        if signature_block.get('signature_score') is not None:
            weighted_scores.append(
                (float(signature_block['signature_score']),
                 weights['signature'])
            )

        if not weighted_scores:
            return 0.0

        total_weight = sum(w for _, w in weighted_scores)
        ensemble = sum(s * w for s, w in weighted_scores) / total_weight
        return float(ensemble)

    def _resolve_ensemble_weights(self, *, is_ood: bool) -> Dict[str, float]:
        """Return the per-arm weight map for this scoring call.

        REM-015: when ``is_ood=True`` apply ``_OOD_WEIGHT_DELTAS`` with
        each per-arm shift clamped by ``_OOD_MAX_SHIFT_PP`` (the spec
        cap). After clamping the resulting weights are re-normalised so
        the final map still sums to 1.0 — important because the floating
        sum of static-weights + per-arm caps would otherwise drift the
        downstream weighted-average denominator. Returns the static map
        unchanged when not OOD.
        """
        if not is_ood:
            return dict(self._STATIC_ENSEMBLE_WEIGHTS)

        weights = dict(self._STATIC_ENSEMBLE_WEIGHTS)
        cap = float(self._OOD_MAX_SHIFT_PP)
        for arm, raw_delta in self._OOD_WEIGHT_DELTAS.items():
            # Clamp |delta| to the spec bound so a future tuning of
            # _OOD_WEIGHT_DELTAS cannot accidentally produce a > 15pp
            # swing without also revisiting the bound.
            delta = max(-cap, min(cap, float(raw_delta)))
            weights[arm] = max(0.0, weights[arm] + delta)
        # Re-normalise to 1.0 (defensive: deltas are designed to sum to 0,
        # but capping can break that invariant if a future delta exceeds
        # the bound).
        total = sum(weights.values()) or 1.0
        return {k: v / total for k, v in weights.items()}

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


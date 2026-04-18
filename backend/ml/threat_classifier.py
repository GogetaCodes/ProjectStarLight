"""
Supervised Threat Classification Engine - XGBoost-based multi-class classifier.
Classifies network flows into 10 threat categories using gradient boosting.
GPU-accelerated training and inference.
"""
import logging
import numpy as np
import xgboost as xgb
from typing import Dict, List, Tuple, Optional
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report, confusion_matrix, f1_score
import joblib
from datetime import datetime, timezone
import shap

logger = logging.getLogger(__name__)


class ThreatClassifier:
    """
    Multi-class XGBoost classifier for network threat categorization.
    """

    THREAT_CLASSES = {
        0: 'BENIGN',
        1: 'RECONNAISSANCE',      # Port scans, OS fingerprinting
        2: 'DENIAL_OF_SERVICE',   # SYN floods, UDP floods, DDoS
        3: 'EXPLOITATION',        # Known CVE attempts, shellcode execution
        4: 'EXFILTRATION',        # Data staging, DNS tunneling, large transfers
        5: 'C2_COMMUNICATION',    # Beaconing, command channels
        6: 'LATERAL_MOVEMENT',    # ERP attempts, Kerberos attacks, SMB lateral
        7: 'BRUTE_FORCE',         # Credential guessing, auth floods
        8: 'WEB_ATTACK',          # SQLi, XSS, path traversal, RFI
        9: 'INSIDER_THREAT'       # Policy violations, suspicious internal activity
    }

    FEATURE_NAMES = [
        'flow_duration', 'packet_count', 'avg_packet_size', 'bytes_total', 'byte_rate',
        'packets_fwd', 'packets_rev', 'bytes_fwd', 'bytes_rev', 'fwd_rev_ratio',
        'tcp_flags_count', 'tcp_syn_count', 'tcp_fin_count', 'tcp_rst_count',
        'payload_entropy_fwd', 'payload_entropy_rev', 'payload_size_fwd', 'payload_size_rev',
        'packet_size_mean', 'packet_size_std', 'packet_size_min', 'packet_size_max',
        'inter_arrival_mean', 'inter_arrival_std', 'packet_rate_mean', 'packet_rate_std',
        'src_port_well_known', 'dst_port_well_known', 'src_port_ephemeral', 'dst_port_ephemeral',
        'connection_established', 'connection_closed', 'connection_reset',
        'urg_flag_count', 'psh_flag_count', 'ack_flag_count',
        'protocol_tcp', 'protocol_udp', 'protocol_icmp',
        'bytes_asymmetry', 'packet_asymmetry', 'idle_time_max',
        'active_time_mean', 'idle_time_mean', 'flow_iat_mean', 'flow_iat_std'
    ]

    def __init__(self, gpu_id: int = 0, use_gpu: bool = True):
        self.gpu_id = gpu_id
        self.use_gpu = use_gpu
        self.model: Optional[xgb.Booster] = None
        self.scaler = None
        self.label_encoder = LabelEncoder()
        self.explainer: Optional[shap.TreeExplainer] = None
        self.background_data = None

    def train(self, X_train: np.ndarray, y_train: np.ndarray,
              X_val: Optional[np.ndarray] = None,
              y_val: Optional[np.ndarray] = None,
              num_rounds: int = 500,
              early_stopping_rounds: int = 50):
        """
        Train XGBoost classifier with optional validation set.

        Args:
            X_train: Training features (n_samples, n_features)
            y_train: Training labels (threat class IDs)
            X_val: Validation features (optional)
            y_val: Validation labels (optional)
            num_rounds: Boosting rounds
            early_stopping_rounds: Stop if no improvement for N rounds
        """
        logger.info(f"Training threat classifier on {len(X_train)} samples")

        # Configure XGBoost for multi-class
        params = {
            'objective': 'multi:softmax',
            'num_class': len(self.THREAT_CLASSES),
            'max_depth': 8,
            'learning_rate': 0.1,
            'subsample': 0.8,
            'colsample_bytree': 0.8,
            'min_child_weight': 1,
            'gamma': 0,
            'reg_alpha': 0,
            'reg_lambda': 1,
        }

        # Use GPU if available — XGBoost 2.x uses `device` instead of deprecated gpu_hist/gpu_id
        if self.use_gpu:
            params['device'] = f'cuda:{self.gpu_id}'
            params['tree_method'] = 'hist'  # 'hist' on a cuda device = GPU
            logger.info(f"Using GPU {self.gpu_id} for training (XGBoost device=cuda:{self.gpu_id})")
        else:
            params['device'] = 'cpu'
            params['tree_method'] = 'hist'
            logger.info("Using CPU for training")

        # Prepare DMatrix
        dtrain = xgb.DMatrix(X_train, label=y_train)

        eval_set = []
        if X_val is not None and y_val is not None:
            dval = xgb.DMatrix(X_val, label=y_val)
            eval_set = [(dtrain, 'train'), (dval, 'val')]

        # Train
        self.model = xgb.train(
            params,
            dtrain,
            num_boost_round=num_rounds,
            evals=eval_set,
            early_stopping_rounds=early_stopping_rounds if eval_set else None,
            verbose_eval=10,
            evals_result={}
        )

        logger.info("Training complete")
        self._log_feature_importance()

        # Initialize SHAP explainer with random background samples
        try:
            # Use 100 background samples for efficiency
            background_indices = np.random.choice(len(X_train), min(100, len(X_train)), replace=False)
            self.background_data = X_train[background_indices]
            self.explainer = shap.TreeExplainer(self.model)
            logger.info("SHAP TreeExplainer initialized with background data")
        except Exception as e:
            logger.warning(f"Failed to initialize SHAP explainer: {e}")

    def predict(self, X: np.ndarray) -> Dict:
        """
        Classify flows into threat categories.

        Args:
            X: Feature matrix (can be 1 or many samples)

        Returns:
            {
                'predicted_class': 'RECONNAISSANCE',
                'class_id': 1,
                'confidence': 0.92,
                'class_probabilities': {
                    'BENIGN': 0.02,
                    'RECONNAISSANCE': 0.92,
                    'C2_COMMUNICATION': 0.04,
                    ...
                },
                'top_3_classes': [
                    {'class': 'RECONNAISSANCE', 'probability': 0.92},
                    ...
                ],
                'feature_importance': {...}  # Top 10 contributing features
            }
        """
        if self.model is None:
            raise RuntimeError("Model not trained. Call train() first.")

        dtest = xgb.DMatrix(X)

        # Get raw predictions (unnormalized scores)
        raw_output = self.model.predict(dtest, output_margin=True)

        # Convert to probabilities (softmax)
        if raw_output.ndim == 1:
            raw_output = raw_output.reshape(-1, len(self.THREAT_CLASSES))

        exp_output = np.exp(raw_output - raw_output.max(axis=1, keepdims=True))
        probabilities = exp_output / exp_output.sum(axis=1, keepdims=True)

        predicted_class_id = int(probabilities[0].argmax())
        predicted_class_name = self.THREAT_CLASSES[predicted_class_id]
        confidence = float(probabilities[0, predicted_class_id])

        # Get top 3 classes
        top_3_indices = np.argsort(-probabilities[0])[:3]
        top_3_classes = [
            {
                'class': self.THREAT_CLASSES[idx],
                'probability': float(probabilities[0, idx])
            }
            for idx in top_3_indices
        ]

        # Class probabilities
        class_probs = {
            self.THREAT_CLASSES[i]: float(probabilities[0, i])
            for i in range(len(self.THREAT_CLASSES))
        }

        # Feature importance (SHAP-like approximation using tree importance)
        top_features = self._get_feature_importance()[:10]

        return {
            'predicted_class': predicted_class_name,
            'class_id': predicted_class_id,
            'confidence': confidence,
            'class_probabilities': class_probs,
            'top_3_classes': top_3_classes,
            'top_features': top_features,
            'timestamp': datetime.now(timezone.utc).isoformat()
        }

    def explain_prediction(self, X: np.ndarray) -> Dict:
        """
        Generate SHAP-based explanation for a single prediction.

        Args:
            X: Feature matrix (single sample, shape: (1, n_features))

        Returns:
            {
                'predicted_class': 'RECONNAISSANCE',
                'shap_values': [array of SHAP values per feature],
                'base_value': float,
                'feature_names': [list of 50 feature names],
                'top_contributing_features': [
                    {
                        'feature': 'feature_name',
                        'feature_value': float,
                        'shap_value': float,
                        'direction': 'increased' | 'decreased'
                    },
                    ...  # Top 10
                ],
                'explanation_text': 'Human-readable summary'
            }
        """
        if self.model is None:
            raise RuntimeError("Model not trained")

        if self.explainer is None:
            logger.warning("SHAP explainer not initialized; returning tree importance instead")
            return self._fallback_explanation(X)

        try:
            # Compute SHAP values for the sample
            shap_values = self.explainer.shap_values(X)

            # For multi-class, shap_values is list of arrays (one per class)
            predicted_class_id = int(self.predict_batch(X)[0])

            if isinstance(shap_values, list):
                shap_values_for_class = shap_values[predicted_class_id]
            else:
                shap_values_for_class = shap_values

            # Get base value
            base_value = self.explainer.expected_value
            if isinstance(base_value, (list, np.ndarray)):
                base_value = float(base_value[predicted_class_id])
            else:
                base_value = float(base_value)

            # Sort by absolute SHAP value
            abs_shap = np.abs(shap_values_for_class[0])
            top_indices = np.argsort(-abs_shap)[:10]

            top_contributing = []
            for idx in top_indices:
                if idx < len(self.FEATURE_NAMES):
                    feature_name = self.FEATURE_NAMES[idx]
                    shap_val = float(shap_values_for_class[0, idx])
                    feature_val = float(X[0, idx])
                    direction = "increased" if shap_val > 0 else "decreased"

                    top_contributing.append({
                        'feature': feature_name,
                        'feature_value': feature_val,
                        'shap_value': shap_val,
                        'direction': direction
                    })

            # Get prediction
            prediction = self.predict(X)

            return {
                'predicted_class': prediction['predicted_class'],
                'confidence': prediction['confidence'],
                'shap_values': shap_values_for_class[0].tolist(),
                'base_value': base_value,
                'feature_names': self.FEATURE_NAMES,
                'top_contributing_features': top_contributing,
                'explanation_text': self._generate_explanation_text(top_contributing, prediction['predicted_class']),
                'timestamp': datetime.now(timezone.utc).isoformat()
            }
        except Exception as e:
            logger.error(f"SHAP explanation failed: {e}")
            return self._fallback_explanation(X)

    def _fallback_explanation(self, X: np.ndarray) -> Dict:
        """Fallback to tree importance when SHAP fails."""
        prediction = self.predict(X)
        top_features = self._get_feature_importance()[:10]

        return {
            'predicted_class': prediction['predicted_class'],
            'confidence': prediction['confidence'],
            'top_contributing_features': [
                {
                    'feature': fname,
                    'feature_value': float(X[0, self.FEATURE_NAMES.index(fname)]) if fname in self.FEATURE_NAMES else 0,
                    'importance': imp,
                    'direction': 'importance_based'
                }
                for fname, imp in top_features
            ],
            'explanation_method': 'tree_importance_fallback',
            'timestamp': datetime.now(timezone.utc).isoformat()
        }

    def _generate_explanation_text(self, top_contributing: List[Dict], threat_class: str) -> str:
        """Generate human-readable explanation from top features."""
        if not top_contributing:
            return f"Predicted threat class: {threat_class}"

        positive_features = [f for f in top_contributing if f['direction'] == 'increased']
        negative_features = [f for f in top_contributing if f['direction'] == 'decreased']

        text_parts = [f"Classification: {threat_class}."]

        if positive_features:
            feature_list = ", ".join([f['feature'] for f in positive_features[:3]])
            text_parts.append(f"Indicators supporting this classification: {feature_list}.")

        if negative_features:
            feature_list = ", ".join([f['feature'] for f in negative_features[:2]])
            text_parts.append(f"Mitigating factors: {feature_list}.")

        return " ".join(text_parts)

    def predict_batch(self, X: np.ndarray) -> np.ndarray:
        """Fast batch prediction."""
        if self.model is None:
            raise RuntimeError("Model not trained")

        dtest = xgb.DMatrix(X)
        return self.model.predict(dtest)

    def evaluate(self, X_test: np.ndarray, y_test: np.ndarray) -> Dict:
        """
        Evaluate model on test set.

        Returns:
            {
                'accuracy': 0.94,
                'macro_precision': 0.92,
                'macro_recall': 0.89,
                'macro_f1': 0.90,
                'per_class_metrics': {...},
                'confusion_matrix': [...],
                'classification_report': {...}
            }
        """
        if self.model is None:
            raise RuntimeError("Model not trained")

        y_pred = self.predict_batch(X_test).astype(int)

        accuracy = (y_pred == y_test).mean()
        macro_f1 = f1_score(y_test, y_pred, average='macro', zero_division=0)

        # Per-class metrics
        class_report = classification_report(
            y_test, y_pred,
            target_names=[self.THREAT_CLASSES[i] for i in range(len(self.THREAT_CLASSES))],
            output_dict=True,
            zero_division=0
        )

        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred, labels=range(len(self.THREAT_CLASSES)))

        return {
            'accuracy': float(accuracy),
            'macro_f1': float(macro_f1),
            'per_class_metrics': class_report,
            'confusion_matrix': cm.tolist()
        }

    def _get_feature_importance(self) -> List[Tuple[str, float]]:
        """Get feature importance from model."""
        if self.model is None:
            return []

        importance = self.model.get_score(importance_type='weight')

        # Convert to list of (feature_name, importance)
        features_with_importance = []
        for fid, score in importance.items():
            # fid is like 'f0', 'f1', etc.
            feature_idx = int(fid[1:])
            if feature_idx < len(self.FEATURE_NAMES):
                feature_name = self.FEATURE_NAMES[feature_idx]
                features_with_importance.append((feature_name, score))

        return sorted(features_with_importance, key=lambda x: x[1], reverse=True)

    def _log_feature_importance(self):
        """Log top 15 important features."""
        top_features = self._get_feature_importance()[:15]
        logger.info("Top 15 important features:")
        for feature, importance in top_features:
            logger.info(f"  {feature}: {importance}")

    def save(self, model_path: str):
        """Save model to disk."""
        if self.model is None:
            raise RuntimeError("No model to save")

        self.model.save_model(model_path)
        logger.info(f"Model saved to {model_path}")

    @classmethod
    def load(cls, model_path: str, gpu_id: int = 0, use_gpu: bool = True) -> 'ThreatClassifier':
        """Load model from disk."""
        classifier = cls(gpu_id=gpu_id, use_gpu=use_gpu)
        classifier.model = xgb.Booster(model_file=model_path)
        # Restore the device the booster should run on for prediction
        if use_gpu:
            classifier.model.set_param({'device': f'cuda:{gpu_id}'})
        logger.info(f"Model loaded from {model_path}")

        # Initialize SHAP explainer on load
        try:
            classifier.explainer = shap.TreeExplainer(classifier.model)
            logger.info("SHAP TreeExplainer initialized for loaded model")
        except Exception as e:
            logger.warning(f"Failed to initialize SHAP explainer for loaded model: {e}")

        return classifier

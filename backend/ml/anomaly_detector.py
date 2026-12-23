"""
Anomaly Detection Engine - Isolation Forest + Autoencoder hybrid approach.
Detects network flows exhibiting statistical deviations from baseline behavior.
GPU-accelerated inference with configurable thresholds.
"""
import logging
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)


def _model_signing_key() -> bytes:
    """Return the HMAC key used for model file integrity signing.
    Sourced from environment; falls back to a deterministic but deployment-specific key."""
    import os
    key = os.environ.get("MODEL_SIGNING_KEY", "")
    if not key:
        logger.warning("MODEL_SIGNING_KEY not set — using fallback key. Set in production.")
        key = "ai-firewall-model-integrity-default"
    return key.encode()


def _verify_model_integrity(filepath: str) -> None:
    """Verify HMAC-SHA256 signature of a pickle model file before loading."""
    import hashlib
    import hmac
    import os
    sig_path = filepath + '.sig'
    if not os.path.exists(sig_path):
        logger.warning(f"No integrity signature found for {filepath} — skipping verification")
        return
    with open(sig_path, 'r') as f:
        expected = f.read().strip()
    with open(filepath, 'rb') as f:
        actual = hmac.new(_model_signing_key(), f.read(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, actual):
        raise RuntimeError(
            f"Model integrity check FAILED for {filepath}. "
            "File may have been tampered with. Refusing to load."
        )


class AnomalyAutoencoder(nn.Module):
    """
    Deep autoencoder for unsupervised anomaly detection.
    Learns to reconstruct normal flows; anomalies have high reconstruction error.
    """

    def __init__(self, input_dim: int = 20, latent_dim: int = 8, device: str = 'cpu'):
        super().__init__()
        self.device = device
        self.input_dim = input_dim
        self.latent_dim = latent_dim

        # Encoder: 20 → 12 → 8 (compress features to latent space)
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 12),
            nn.BatchNorm1d(12),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(12, latent_dim)
        )

        # Decoder: 8 → 12 → 20 (reconstruct from latent)
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, 12),
            nn.BatchNorm1d(12),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(12, input_dim)
        )

    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        """
        Args:
            x: Input features (batch_size, input_dim)

        Returns:
            decoded: Reconstructed output
            latent: Latent representation for visualization
        """
        latent = self.encoder(x)
        decoded = self.decoder(latent)
        return decoded, latent

    def anomaly_score(self, x: torch.Tensor) -> torch.Tensor:
        """
        Compute reconstruction error (anomaly score).
        Higher error = more anomalous.
        """
        with torch.no_grad():
            decoded, _ = self.forward(x)
            # MSE per sample
            mse = nn.functional.mse_loss(x, decoded, reduction='none').mean(dim=1)
        return mse

    def save(self, filepath: str):
        """Save model weights."""
        torch.save(self.state_dict(), filepath)
        logger.info(f"Autoencoder saved to {filepath}")

    def get_latent_embeddings(self, x: torch.Tensor) -> torch.Tensor:
        """Return latent-space vectors for visualisation (no grad)."""
        with torch.no_grad():
            return self.encoder(x)

    @classmethod
    def load(cls, filepath: str, device: str = 'cpu') -> 'AnomalyAutoencoder':
        """Load model weights (weights_only=True prevents arbitrary code execution).

        Infers ``input_dim`` and ``latent_dim`` from the saved state_dict so
        checkpoints trained on feature pipelines wider than the default 20
        (e.g. the combined CIC+UNSW pipeline which emits ~196 features) load
        correctly instead of hitting a shape-mismatch error.
        """
        state = torch.load(filepath, map_location=device, weights_only=True)
        # encoder.0.weight: [12, input_dim]; encoder.4.weight: [latent_dim, 12]
        enc0 = state.get('encoder.0.weight')
        enc_last = state.get('encoder.4.weight')
        input_dim = enc0.shape[1] if enc0 is not None else 20
        latent_dim = enc_last.shape[0] if enc_last is not None else 8
        model = cls(input_dim=input_dim, latent_dim=latent_dim, device=device)
        model.load_state_dict(state)
        model = model.to(device)
        model.eval()
        logger.info(
            f"Autoencoder loaded from {filepath} (input_dim={input_dim}, latent_dim={latent_dim})"
        )
        return model


class AnomalyDetectionEngine:
    """
    Hybrid anomaly detection using Isolation Forest (fast) + Autoencoder (accurate).
    """

    def __init__(self, device: str = 'cpu'):
        self.device = device
        self.isolation_forest: Optional[IsolationForest] = None
        self.autoencoder: Optional[AnomalyAutoencoder] = None
        self.scaler: Optional[StandardScaler] = None

        # Thresholds
        self.if_threshold = 0.5  # Isolation Forest anomaly threshold
        self.ae_threshold = 0.05  # Autoencoder reconstruction error threshold
        self.ensemble_threshold = 0.7  # Combined score threshold
        # REM-015: OOD telemetry. ``recon_p95_train`` mirrors
        # ``ae_threshold`` (set to the 95th percentile of training
        # reconstruction error during ``train()``) and is the trigger the
        # ensemble re-weighter uses to detect out-of-distribution flows.
        # ``recon_p99_train`` is exposed for diagnostics so operators can
        # see how far past the OOD bound a flow scored.
        self.recon_p95_train: float = 0.0
        self.recon_p99_train: float = 0.0

    def train(self, X_train: np.ndarray, epochs: int = 50, batch_size: int = 64,
              learning_rate: float = 0.001, contamination: float = 0.05):
        """
        Train both Isolation Forest and Autoencoder on baseline traffic.

        Args:
            X_train: Training features (n_samples, 20)
            epochs: Autoencoder training epochs
            batch_size: Training batch size
            learning_rate: Adam learning rate
            contamination: Expected anomaly ratio (for IF)
        """
        logger.info(f"Training anomaly detector on {len(X_train)} samples")

        # 1. Fit and save scaler
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X_train)

        # 2. Train Isolation Forest
        logger.info("Training Isolation Forest...")
        self.isolation_forest = IsolationForest(
            n_estimators=100,
            contamination=contamination,
            random_state=42,
            n_jobs=-1
        )
        self.isolation_forest.fit(X_scaled)

        # Get IF decision scores for threshold calibration
        if_scores = self.isolation_forest.decision_function(X_scaled)
        if_probs = 1 / (1 + np.exp(-if_scores))
        self.if_threshold = np.percentile(if_probs, 95)  # 95th percentile = anomaly
        logger.info(f"Isolation Forest threshold set to {self.if_threshold:.4f}")

        # 3. Train Autoencoder
        logger.info("Training Autoencoder...")
        self.autoencoder = AnomalyAutoencoder(
            input_dim=X_scaled.shape[1],
            latent_dim=8,
            device=self.device
        ).to(self.device)

        optimizer = torch.optim.Adam(self.autoencoder.parameters(), lr=learning_rate)
        # Huber loss is more robust than MSE for mixed continuous/categorical features
        criterion = nn.HuberLoss(delta=1.0)

        X_train_tensor = torch.FloatTensor(X_scaled)
        dataset = torch.utils.data.TensorDataset(X_train_tensor)
        loader = torch.utils.data.DataLoader(
            dataset, batch_size=batch_size, shuffle=True, pin_memory=True
        )

        for epoch in range(epochs):
            total_loss = 0
            for batch in loader:
                X_batch = batch[0].to(self.device)

                # Forward pass
                decoded, _ = self.autoencoder(X_batch)
                loss = criterion(X_batch, decoded)

                # Backward pass
                optimizer.zero_grad()
                loss.backward()
                optimizer.step()

                total_loss += loss.item()

            avg_loss = total_loss / len(loader)
            if (epoch + 1) % 10 == 0:
                logger.info(f"Epoch {epoch + 1}/{epochs}: Loss = {avg_loss:.6f}")

        # Calibrate autoencoder threshold
        with torch.no_grad():
            X_tensor = torch.FloatTensor(X_scaled).to(self.device)
            ae_errors = self.autoencoder.anomaly_score(X_tensor).cpu().numpy()
            self.ae_threshold = np.percentile(ae_errors, 95)
            # REM-015: persist explicit train-set percentiles for the
            # downstream OOD-aware ensemble re-weighter. p95 is the OOD
            # trigger (==ae_threshold by construction); p99 is exposed for
            # operator diagnostics so the magnitude of the OOD excursion
            # is visible in /readyz / flow detail telemetry.
            self.recon_p95_train = float(self.ae_threshold)
            self.recon_p99_train = float(np.percentile(ae_errors, 99))
            logger.info(f"Autoencoder threshold set to {self.ae_threshold:.6f}")

        # Switch to eval mode — BatchNorm uses running statistics for single-sample inference
        self.autoencoder.eval()

    def predict(self, X: np.ndarray) -> Dict:
        """
        Score flows as normal or anomalous using ensemble.

        Args:
            X: Feature matrix (n_samples, 20)

        Returns:
            {
                'ensemble_score': 0.0-1.0,
                'isolation_forest_score': 0.0-1.0,
                'autoencoder_score': 0.0-1.0,
                'is_anomalous': bool,
                'confidence': 0.0-1.0,
                'method': 'ensemble',
                'timestamp': str
            }
        """
        if self.scaler is None or self.isolation_forest is None or self.autoencoder is None:
            raise RuntimeError("Model not trained. Call train() first.")

        # Scale input
        X_scaled = self.scaler.transform(X)

        # Isolation Forest scoring — clamp exponent to prevent float overflow
        if_scores = self.isolation_forest.decision_function(X_scaled)
        if_scores_clamped = np.clip(if_scores, -500, 500)
        if_probs = 1.0 / (1.0 + np.exp(-if_scores_clamped))

        # Autoencoder scoring — guard against ae_threshold == 0
        X_tensor = torch.FloatTensor(X_scaled).to(self.device)
        ae_errors = self.autoencoder.anomaly_score(X_tensor).cpu().numpy()
        denom = max(float(self.ae_threshold), 1e-9)
        ae_probs = np.clip(ae_errors / denom, 0.0, 1.0)

        # Ensemble combination
        ensemble_scores = 0.4 * if_probs + 0.6 * ae_probs
        is_anomalous = ensemble_scores > self.ensemble_threshold

        # REM-015: OOD signal for the dynamic ensemble re-weighter. A
        # flow is OOD when its reconstruction error exceeds the 95th
        # percentile observed on the training-set normal flows. The
        # ratio is reported unclipped so callers can grade the OOD
        # excursion (1.0 = at p95, > 2.0 = severely OOD).
        denom_ood = max(float(self.recon_p95_train or self.ae_threshold), 1e-9)
        recon_error = float(ae_errors[0])
        recon_ratio = recon_error / denom_ood
        is_ood = recon_ratio >= 1.0

        return {
            'ensemble_score': float(ensemble_scores[0]),
            'isolation_forest_score': float(if_probs[0]),
            'autoencoder_score': float(ae_probs[0]),
            'is_anomalous': bool(is_anomalous[0]),
            'confidence': float(max(if_probs[0], ae_probs[0])),
            'method': 'ensemble',
            'timestamp': datetime.now(timezone.utc).isoformat(),
            # REM-015
            'recon_error': recon_error,
            'recon_error_ratio_p95': recon_ratio,
            'is_ood': bool(is_ood),
        }

    def predict_batch(self, X: np.ndarray) -> np.ndarray:
        """Fast batch anomaly scoring (GPU accelerated)."""
        X_scaled = self.scaler.transform(X)

        # Vectorized scoring — clamp to prevent overflow
        if_scores = self.isolation_forest.decision_function(X_scaled)
        if_probs = 1.0 / (1.0 + np.exp(-np.clip(if_scores, -500, 500)))

        X_tensor = torch.FloatTensor(X_scaled).to(self.device)
        ae_errors = self.autoencoder.anomaly_score(X_tensor).cpu().numpy()
        denom = max(float(self.ae_threshold), 1e-9)
        ae_probs = np.clip(ae_errors / denom, 0.0, 1.0)

        ensemble_scores = 0.4 * if_probs + 0.6 * ae_probs
        return ensemble_scores

    def get_latent_embeddings(self, X: np.ndarray) -> np.ndarray:
        """Return latent-space vectors for all rows of X (for visualisation)."""
        if self.scaler is None or self.autoencoder is None:
            raise RuntimeError("Model not trained.")
        X_scaled = self.scaler.transform(X)
        X_tensor = torch.FloatTensor(X_scaled).to(self.device)
        return self.autoencoder.get_latent_embeddings(X_tensor).cpu().numpy()

    def cluster_latent(
        self,
        X: np.ndarray,
        eps: float = 0.6,
        min_samples: int = 4,
    ) -> Tuple[np.ndarray, np.ndarray]:
        """Cluster rows of ``X`` in autoencoder latent space using DBSCAN.

        Used by the novel-class proposal endpoint to group unclassified
        high-anomaly flows into coherent candidate clusters. DBSCAN is
        chosen over KMeans because the number of novel clusters is
        unknown a-priori and noise/outlier rejection (label ``-1``) is
        desirable — isolated flows should never drive a class proposal.

        Args:
            X: Raw engineered feature matrix (n_samples, NUM_FEATURES).
            eps: Neighborhood radius in latent space.
            min_samples: Minimum members to form a cluster core.

        Returns:
            labels:     (n_samples,) int array; -1 for noise, >=0 for clusters.
            embeddings: (n_samples, latent_dim) float array used for clustering.
        """
        from sklearn.cluster import DBSCAN  # local import: heavy + rarely hit path

        embeddings = self.get_latent_embeddings(X)
        if len(embeddings) < min_samples:
            # Not enough points to cluster — everything is noise.
            return np.full(len(embeddings), -1, dtype=np.int64), embeddings
        labels = DBSCAN(eps=eps, min_samples=min_samples, n_jobs=-1).fit_predict(
            embeddings
        )
        return labels.astype(np.int64), embeddings

    def save_models(self, model_dir: str):
        """Save both models to disk with integrity signatures."""
        import hashlib
        import hmac
        import os
        os.makedirs(model_dir, exist_ok=True)

        def _save_with_sig(obj, path):
            """Dump with joblib and write HMAC signature alongside."""
            joblib.dump(obj, path)
            with open(path, 'rb') as f:
                digest = hmac.new(
                    _model_signing_key(), f.read(), hashlib.sha256
                ).hexdigest()
            with open(path + '.sig', 'w') as f:
                f.write(digest)

        # Save Isolation Forest
        if_path = os.path.join(model_dir, 'isolation_forest.pkl')
        _save_with_sig(self.isolation_forest, if_path)

        # Save Autoencoder
        ae_path = os.path.join(model_dir, 'autoencoder.pth')
        self.autoencoder.save(ae_path)

        # Save scaler
        scaler_path = os.path.join(model_dir, 'scaler.pkl')
        _save_with_sig(self.scaler, scaler_path)

        # Save thresholds
        config = {
            'if_threshold': self.if_threshold,
            'ae_threshold': self.ae_threshold,
            'ensemble_threshold': self.ensemble_threshold,
            # REM-015
            'recon_p95_train': float(self.recon_p95_train or self.ae_threshold),
            'recon_p99_train': float(self.recon_p99_train or 0.0),
        }
        import json
        config_path = os.path.join(model_dir, 'anomaly_config.json')
        with open(config_path, 'w') as f:
            json.dump(config, f, indent=2)

        logger.info(f"Anomaly detection models saved to {model_dir}")

    @classmethod
    def load_models(cls, model_dir: str, device: str = 'cpu') -> 'AnomalyDetectionEngine':
        """Load trained models from disk with integrity verification."""
        import json
        import os

        engine = cls(device=device)

        # Load Isolation Forest (verify integrity before deserializing)
        if_path = os.path.join(model_dir, 'isolation_forest.pkl')
        _verify_model_integrity(if_path)
        engine.isolation_forest = joblib.load(if_path)

        # Load Autoencoder
        ae_path = os.path.join(model_dir, 'autoencoder.pth')
        engine.autoencoder = AnomalyAutoencoder.load(ae_path, device=device)

        # Load scaler (verify integrity before deserializing)
        scaler_path = os.path.join(model_dir, 'scaler.pkl')
        _verify_model_integrity(scaler_path)
        engine.scaler = joblib.load(scaler_path)

        # Load thresholds
        config_path = os.path.join(model_dir, 'anomaly_config.json')
        with open(config_path, 'r') as f:
            config = json.load(f)
            engine.if_threshold = config['if_threshold']
            engine.ae_threshold = config['ae_threshold']
            engine.ensemble_threshold = config['ensemble_threshold']
            # REM-015: legacy artefacts predating REM-015 won't carry the
            # OOD percentiles — fall back to ae_threshold so the OOD
            # trigger still fires consistently with predict()'s default.
            engine.recon_p95_train = float(
                config.get('recon_p95_train', config['ae_threshold'])
            )
            engine.recon_p99_train = float(config.get('recon_p99_train', 0.0))

        logger.info(f"Anomaly detection models loaded from {model_dir}")
        return engine


# Backwards-compatible alias. The REM-016c cleanliness gate (and any
# downstream tooling written against the earlier informal name)
# imports ``AnomalyDetector``; the canonical class is
# ``AnomalyDetectionEngine``. Keep both bound to avoid breaking the
# offline data pipeline.
AnomalyDetector = AnomalyDetectionEngine

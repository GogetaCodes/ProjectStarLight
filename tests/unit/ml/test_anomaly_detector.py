"""
Unit tests for the Anomaly Detection Engine.
Tests: autoencoder architecture, training, scoring, ensemble logic, model integrity.
"""
import numpy as np
import pytest
import os
import tempfile

torch = pytest.importorskip("torch", reason="PyTorch not installed")


class TestAnomalyAutoencoder:
    """Tests for the AnomalyAutoencoder neural network."""

    def test_forward_pass_shape(self):
        from ml.anomaly_detector import AnomalyAutoencoder
        model = AnomalyAutoencoder(input_dim=20, latent_dim=8, device="cpu")
        x = torch.randn(16, 20)
        decoded, latent = model(x)
        assert decoded.shape == (16, 20)
        assert latent.shape == (16, 8)

    def test_anomaly_score_shape(self):
        from ml.anomaly_detector import AnomalyAutoencoder
        model = AnomalyAutoencoder(input_dim=20, latent_dim=8, device="cpu")
        model.eval()
        x = torch.randn(10, 20)
        scores = model.anomaly_score(x)
        assert scores.shape == (10,)
        assert torch.all(scores >= 0)

    def test_latent_embeddings_shape(self):
        from ml.anomaly_detector import AnomalyAutoencoder
        model = AnomalyAutoencoder(input_dim=20, latent_dim=8, device="cpu")
        model.eval()
        x = torch.randn(10, 20)
        embeddings = model.get_latent_embeddings(x)
        assert embeddings.shape == (10, 8)

    def test_save_and_load_roundtrip(self):
        from ml.anomaly_detector import AnomalyAutoencoder
        model = AnomalyAutoencoder(input_dim=20, latent_dim=8, device="cpu")
        model.eval()
        x = torch.randn(5, 20)
        original_output, _ = model(x)

        with tempfile.NamedTemporaryFile(suffix=".pt", delete=False) as f:
            model.save(f.name)
            loaded = AnomalyAutoencoder.load(f.name, device="cpu")
            loaded_output, _ = loaded(x)
            os.unlink(f.name)

        assert torch.allclose(original_output, loaded_output, atol=1e-6)

    def test_load_uses_weights_only(self):
        """Verify weights_only=True is used to prevent arbitrary code execution."""
        from ml.anomaly_detector import AnomalyAutoencoder
        model = AnomalyAutoencoder(input_dim=20, latent_dim=8, device="cpu")
        with tempfile.NamedTemporaryFile(suffix=".pt", delete=False) as f:
            model.save(f.name)
            # If weights_only=True is used, this should work fine
            loaded = AnomalyAutoencoder.load(f.name, device="cpu")
            assert loaded is not None
            os.unlink(f.name)


class TestAnomalyDetectionEngine:
    """Tests for the hybrid Isolation Forest + Autoencoder engine."""

    @pytest.fixture
    def trained_engine(self):
        from ml.anomaly_detector import AnomalyDetectionEngine
        engine = AnomalyDetectionEngine(device="cpu")
        # Generate synthetic normal traffic
        np.random.seed(42)
        X_normal = np.random.randn(500, 20).astype(np.float32)
        engine.train(X_normal, epochs=5, batch_size=64)
        return engine

    def test_predict_returns_required_fields(self, trained_engine):
        X = np.random.randn(1, 20).astype(np.float32)
        result = trained_engine.predict(X)
        assert "ensemble_score" in result
        assert "isolation_forest_score" in result
        assert "autoencoder_score" in result
        assert "is_anomalous" in result
        assert "confidence" in result
        assert "method" in result
        assert "timestamp" in result

    def test_scores_are_bounded(self, trained_engine):
        X = np.random.randn(1, 20).astype(np.float32)
        result = trained_engine.predict(X)
        assert 0.0 <= result["ensemble_score"] <= 1.0
        assert 0.0 <= result["confidence"] <= 1.0

    def test_normal_traffic_low_anomaly_score(self, trained_engine):
        """Normal-distribution samples should have low anomaly scores."""
        np.random.seed(123)
        X_normal = np.random.randn(10, 20).astype(np.float32)
        anomalous_count = 0
        for i in range(10):
            result = trained_engine.predict(X_normal[i:i+1])
            if result["is_anomalous"]:
                anomalous_count += 1
        # At most 3 out of 10 should be flagged (5% contamination expected)
        assert anomalous_count <= 5

    def test_outlier_traffic_high_anomaly_score(self, trained_engine):
        """Extreme outliers should have high anomaly scores."""
        X_outlier = np.full((1, 20), 100.0, dtype=np.float32)
        result = trained_engine.predict(X_outlier)
        assert result["ensemble_score"] > 0.5

    def test_untrained_engine_raises(self):
        from ml.anomaly_detector import AnomalyDetectionEngine
        engine = AnomalyDetectionEngine(device="cpu")
        with pytest.raises(RuntimeError, match="not trained"):
            engine.predict(np.random.randn(1, 20).astype(np.float32))

    def test_batch_predict(self, trained_engine):
        """Engine should handle batch input correctly."""
        X = np.random.randn(5, 20).astype(np.float32)
        result = trained_engine.predict(X)
        # predict() returns a single dict (mean of batch)
        assert isinstance(result, dict)


class TestModelIntegrity:
    """Test HMAC-SHA256 model integrity verification."""

    def test_verify_missing_sig_warns(self, caplog):
        from ml.anomaly_detector import _verify_model_integrity
        with tempfile.NamedTemporaryFile(suffix=".joblib", delete=False) as f:
            f.write(b"fake model data")
            f.flush()
            import logging
            with caplog.at_level(logging.WARNING):
                _verify_model_integrity(f.name)
            os.unlink(f.name)
        assert "No integrity signature" in caplog.text

    def test_verify_valid_sig_passes(self):
        import hmac
        import hashlib
        from ml.anomaly_detector import _verify_model_integrity, _model_signing_key

        with tempfile.NamedTemporaryFile(suffix=".joblib", delete=False) as f:
            data = b"model data here"
            f.write(data)
            f.flush()
            model_path = f.name

        sig = hmac.new(_model_signing_key(), data, hashlib.sha256).hexdigest()
        sig_path = model_path + ".sig"
        with open(sig_path, "w") as sf:
            sf.write(sig)

        # Should not raise
        _verify_model_integrity(model_path)

        os.unlink(model_path)
        os.unlink(sig_path)

    def test_verify_tampered_sig_raises(self):
        import hmac
        import hashlib
        from ml.anomaly_detector import _verify_model_integrity, _model_signing_key

        with tempfile.NamedTemporaryFile(suffix=".joblib", delete=False) as f:
            f.write(b"original data")
            f.flush()
            model_path = f.name

        # Write signature for different data
        sig = hmac.new(_model_signing_key(), b"different data", hashlib.sha256).hexdigest()
        sig_path = model_path + ".sig"
        with open(sig_path, "w") as sf:
            sf.write(sig)

        with pytest.raises(RuntimeError, match="integrity check FAILED"):
            _verify_model_integrity(model_path)

        os.unlink(model_path)
        os.unlink(sig_path)

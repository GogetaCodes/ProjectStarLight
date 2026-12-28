"""Resume training from where the autoencoder left off.

Autoencoder is already saved to /var/lib/outside/models/anomaly_detector/.
Just train the threat classifier + payload analyzer.
"""
import json
import logging
import os
import time
import datetime

import numpy as np
from sklearn.model_selection import train_test_split

logging.basicConfig(
    level="INFO",
    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
)

from ml.training_pipeline import ModelTrainingPipeline  # type: ignore

OUT = "/var/lib/outside/models"
CSV = "/var/lib/outside/models/_cicids2017_merged.csv"

pipeline = ModelTrainingPipeline(dataset_dir="/tmp", output_dir=OUT)
start = time.time()

X, y = pipeline.prepare_cicids2017(CSV)
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42
)
X_train, X_val, y_train, y_val = train_test_split(
    X_train, y_train, test_size=0.2, stratify=y_train, random_state=42
)

# Skip anomaly (already trained). Train classifier + payload.
pipeline.train_threat_classifier(X_train, y_train, X_val, y_val)

# Synthetic payload bootstrap
rng = np.random.default_rng(42)
n = 2048
seq_len = 1024
benign = rng.integers(32, 127, size=(n // 2, seq_len), dtype=np.int64)
malicious = rng.integers(0, 256, size=(n // 2, seq_len), dtype=np.int64)
X_pay = np.vstack([benign, malicious]).astype(np.int64)
y_pay = np.concatenate(
    [np.zeros(n // 2, dtype=np.int64), np.ones(n // 2, dtype=np.int64)]
)
idx = rng.permutation(n)
X_pay, y_pay = X_pay[idx], y_pay[idx]
split = int(0.8 * n)
pipeline.train_payload_analyzer(
    X_pay[:split], y_pay[:split], X_pay[split:], y_pay[split:]
)

elapsed = time.time() - start
manifest = {
    "trained_at_utc": datetime.datetime.utcnow().isoformat(),
    "duration_seconds": round(elapsed, 1),
    "rows_used": len(X),
    "dataset": "CICIDS2017 (6 CSVs, 60k subsample)",
    "artifacts": sorted(
        f for f in os.listdir(OUT) if not f.startswith("_")
    ),
}
with open(os.path.join(OUT, "training_manifest.json"), "w") as fh:
    json.dump(manifest, fh, indent=2)

print(f"DONE in {elapsed:.1f}s. Artifacts: {manifest['artifacts']}")

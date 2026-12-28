"""Train classifier on the new merged dataset — uses all 566K rows."""
import logging, os, time, json, datetime
logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")

from ml.training_pipeline import ModelTrainingPipeline  # type: ignore

OUT = "/var/lib/outside/models"
CSV = "/var/lib/outside/models/_cicids2017_merged.csv"

pipeline = ModelTrainingPipeline(dataset_dir="/tmp", output_dir=OUT)
start = time.time()
# Train classifier only — anomaly detector + payload already exist
X, y = pipeline.prepare_cicids2017(CSV)
from sklearn.model_selection import train_test_split
import numpy as np
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
X_train, X_val, y_train, y_val = train_test_split(X_train, y_train, test_size=0.2, stratify=y_train, random_state=42)
print(f"Train: {len(X_train):,}  Val: {len(X_val):,}  Test: {len(X_test):,}")
print(f"Unique classes in train: {sorted(np.unique(y_train).tolist())}")

pipeline.train_threat_classifier(X_train, y_train, X_val, y_val)
elapsed = time.time() - start
print(f"\nDONE in {elapsed:.1f}s")

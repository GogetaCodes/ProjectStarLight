"""
Standalone evaluation script — reproduces the exact held-out 20% test split
from the training pipeline and prints per-class precision/recall/F1.

Run inside the backend container:
  docker exec outside-backend python /app/_eval_classifier.py
"""
import os, sys, logging
import numpy as np
import pandas as pd
import xgboost as xgb
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, f1_score, confusion_matrix

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger(__name__)

MODEL_DIR   = "/var/lib/outside/models"
CSV_PATH    = os.path.join(MODEL_DIR, "_cicids2017_merged.csv")
CLF_PATH    = os.path.join(MODEL_DIR, "threat_classifier.json")
SCALER_PATH = os.path.join(MODEL_DIR, "pipeline_scaler.pkl")

# Canonical label → class-id map (mirrors contracts.LABEL_TO_CLASS_ID)
LABEL_TO_CLASS_ID = {
    "BENIGN": 0,
    "Infiltration": 1, "Port Scan": 1, "PortScan": 1,
    "DDoS": 2, "DoS GoldenEye": 2,
    "DoS SlowHTTPTest": 2, "DoS Slowhttptest": 2,
    "DoS Slowloris": 2, "DoS slowloris": 2,
    "DoS Hulk": 2,
    "Heartbleed": 3,
    "Bot": 5,
    "FTP-Patator": 7, "SSH-Patator": 7,
    "Web Attack - Brute Force": 8, "Web Attack \u0096 Brute Force": 8, "Web Attack \ufffd Brute Force": 8,
    "Web Attack - XSS": 8,          "Web Attack \u0096 XSS": 8,          "Web Attack \ufffd XSS": 8,
    "Web Attack - Sql Injection": 8,"Web Attack \u0096 Sql Injection": 8,"Web Attack \ufffd Sql Injection": 8,
}

def _resolve(raw):
    s = str(raw).strip()
    if s in LABEL_TO_CLASS_ID:
        return LABEL_TO_CLASS_ID[s]
    if s.startswith("Web Attack"):
        return 8
    return -1

THREAT_CLASSES = {
    0: "BENIGN",
    1: "RECONNAISSANCE",
    2: "DENIAL_OF_SERVICE",
    3: "EXPLOITATION",
    4: "EXFILTRATION",
    5: "C2_COMMUNICATION",
    6: "LATERAL_MOVEMENT",
    7: "BRUTE_FORCE",
    8: "WEB_ATTACK",
    9: "INSIDER_THREAT",
}

# ── 1. Load CSV ──────────────────────────────────────────────────────────────
log.info(f"Loading {CSV_PATH} ...")
df = pd.read_csv(CSV_PATH)
log.info(f"  Raw shape: {df.shape}")

# ── 2. Clean (mirrors training_pipeline.prepare_cicids2017) ─────────────────
df = df.dropna()
df = df.replace('Infinity', np.nan).dropna()

label_col = ' Label' if ' Label' in df.columns else 'Label'
df['threat_class'] = df[label_col].map(_resolve).astype(int)

# Drop unmapped rows — must mirror training pipeline exactly or the
# stratified split diverges from what the model was trained on.
n_before = len(df)
df = df[df['threat_class'] >= 0].copy()
if len(df) < n_before:
    log.info(f"  Dropped {n_before - len(df)} rows with unmapped labels")

X = df.drop([label_col, 'threat_class'], axis=1, errors='ignore')
X = X.select_dtypes(include=[np.number]).values
y = df['threat_class'].values
log.info(f"  After cleaning: {X.shape[0]} rows × {X.shape[1]} features")

# ── 3. Apply saved scaler ────────────────────────────────────────────────────
log.info(f"Loading scaler from {SCALER_PATH} ...")
scaler = joblib.load(SCALER_PATH)
if X.shape[1] != scaler.n_features_in_:
    log.error(f"Feature count mismatch: CSV has {X.shape[1]}, scaler expects {scaler.n_features_in_}")
    sys.exit(1)
X = scaler.transform(X)

# ── 4. Reproduce identical split (random_state=42, test_size=0.2) ───────────
_, X_test, _, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42
)
log.info(f"  Test set: {len(X_test)} samples")

# ── 5. Load XGBoost model ────────────────────────────────────────────────────
log.info(f"Loading classifier from {CLF_PATH} ...")
booster = xgb.Booster()
booster.load_model(CLF_PATH)

# ── 6. Predict ───────────────────────────────────────────────────────────────
dtest = xgb.DMatrix(X_test)
raw = booster.predict(dtest, output_margin=True)

if raw.ndim == 1:
    raw = raw.reshape(-1, len(THREAT_CLASSES))

exp = np.exp(raw - raw.max(axis=1, keepdims=True))
probs = exp / exp.sum(axis=1, keepdims=True)
y_pred = probs.argmax(axis=1).astype(int)

# ── 7. Compute metrics ───────────────────────────────────────────────────────
present_labels = sorted(set(y_test.tolist()) | set(y_pred.tolist()))
present_names  = [THREAT_CLASSES.get(i, f"class_{i}") for i in present_labels]

print("\n" + "="*70)
print("THREAT CLASSIFIER — PER-CLASS METRICS (held-out 20% test split)")
print("="*70)
print(f"Dataset : CICIDS2017 ({len(df):,} rows after cleaning)")
print(f"Test set: {len(X_test):,} samples  |  Features: {X_test.shape[1]}")
print()

report = classification_report(
    y_test, y_pred,
    labels=present_labels,
    target_names=present_names,
    digits=4,
    zero_division=0,
)
print(report)

macro_f1 = f1_score(y_test, y_pred, labels=present_labels, average='macro', zero_division=0)
weighted_f1 = f1_score(y_test, y_pred, labels=present_labels, average='weighted', zero_division=0)

print(f"Macro-averaged F1   : {macro_f1:.4f}")
print(f"Weighted-averaged F1: {weighted_f1:.4f}")

# ── 8. Class distribution in test set ───────────────────────────────────────
print("\n── Test-set class distribution ──")
unique, counts = np.unique(y_test, return_counts=True)
for cls_id, cnt in zip(unique, counts):
    print(f"  {THREAT_CLASSES.get(cls_id, cls_id):25s}  {cnt:6d} samples")

# ── 9. Confusion matrix (compact) ───────────────────────────────────────────
print("\n── Confusion matrix (rows=actual, cols=predicted) ──")
cm = confusion_matrix(y_test, y_pred, labels=present_labels)
header = "".join(f"{n[:5]:>7}" for n in present_names)
print(f"{'':20s} {header}")
for i, name in enumerate(present_names):
    row = "".join(f"{v:7d}" for v in cm[i])
    print(f"  {name:18s} {row}")

print("\n" + "="*70)
print("DONE — copy the table above into your proposal.")
print("="*70)

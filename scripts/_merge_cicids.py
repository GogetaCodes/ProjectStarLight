"""
Merge all 8 CICIDS2017 CSV files into one balanced dataset.
- Caps BENIGN at 25,000 rows (prevents Monday's 530K from dominating)
- Takes ALL attack rows from every file (most have < 10,000 per type)
- Writes merged CSV to /var/lib/outside/models/_cicids2017_merged.csv

Run inside the backend container:
  docker exec outside-backend python /app/_merge_cicids.py
"""
import os, sys, logging
import pandas as pd
import numpy as np

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger(__name__)

CSV_DIR     = "/tmp/cicids"
OUTPUT_CSV  = "/var/lib/outside/models/_cicids2017_merged.csv"
BENIGN_CAP  = 25_000   # max BENIGN rows total

LABEL_TO_CLASS_ID = {
    "BENIGN": 0,
    "Infiltration": 1, "Port Scan": 1, "PortScan": 1,
    # DoS/DDoS — multiple case/spelling variants across CICIDS2017 files
    "DDoS": 2, "DoS GoldenEye": 2,
    "DoS SlowHTTPTest": 2, "DoS Slowhttptest": 2,
    "DoS Slowloris": 2,  "DoS slowloris": 2,
    "DoS Hulk": 2,
    "Heartbleed": 3,
    # Bot = C2_COMMUNICATION (Friday-Morning file)
    "Bot": 5,
    "FTP-Patator": 7, "SSH-Patator": 7,
    # Web attacks — both dash variants (latin-1 \u0096 vs plain hyphen)
    "Web Attack - Brute Force": 8, "Web Attack \u0096 Brute Force": 8,
    "Web Attack - XSS": 8,          "Web Attack \u0096 XSS": 8,
    "Web Attack - Sql Injection": 8,"Web Attack \u0096 Sql Injection": 8,
}

csv_files = [f for f in os.listdir(CSV_DIR) if f.endswith('.csv')]
if not csv_files:
    log.error(f"No CSV files found in {CSV_DIR}")
    sys.exit(1)

log.info(f"Found {len(csv_files)} CSV files in {CSV_DIR}")

all_frames = []
for fname in sorted(csv_files):
    path = os.path.join(CSV_DIR, fname)
    log.info(f"  Loading {fname} ...")
    try:
        # Use latin-1 so Windows-1252 byte 0x96 (en-dash) stays as U+0096
        # matching the contract labels in contracts.py
        df = pd.read_csv(path, low_memory=False, encoding='latin-1')
    except Exception as e:
        log.warning(f"    SKIP — could not read: {e}")
        continue

    # Normalise column names (strip leading/trailing spaces)
    df.columns = [c.strip() for c in df.columns]

    label_col = 'Label' if 'Label' in df.columns else None
    if label_col is None:
        log.warning(f"    SKIP — no Label column found")
        continue

    df = df.dropna()
    # Drop Infinity values
    for col in df.select_dtypes(include=[np.number]).columns:
        df = df[df[col] != np.inf]
        df = df[df[col] != -np.inf]

    labels_in_file = df[label_col].unique()
    log.info(f"    Labels: {sorted(labels_in_file)}  ({len(df):,} rows)")

    all_frames.append(df)

log.info("Concatenating all frames ...")
combined = pd.concat(all_frames, ignore_index=True)

# Normalise label column name (it may be 'Label' or ' Label' after strip)
label_col = 'Label' if 'Label' in combined.columns else ' Label'
log.info(f"Label column: '{label_col}'")

log.info("\nFull class distribution before balancing:")
dist = combined[label_col].value_counts()
for lbl, cnt in dist.items():
    cid = LABEL_TO_CLASS_ID.get(str(lbl).strip(), -1)
    log.info(f"  {str(lbl):40s}  {cnt:8,}  -> class_id={cid}")

# Map labels to class IDs for quick filtering.
# CICIDS2017 Web Attack labels contain corrupted dash bytes (0x96 Windows-1252
# or U+FFFD replacement char depending on source); match by substring.
def _resolve_cid(raw):
    s = str(raw).strip()
    if s in LABEL_TO_CLASS_ID:
        return LABEL_TO_CLASS_ID[s]
    if s.startswith("Web Attack"):
        return 8
    return -1

combined['_class_id'] = combined[label_col].map(_resolve_cid)

# Keep only known labels
unknown = combined[combined['_class_id'] == -1][label_col].unique()
if len(unknown):
    log.warning(f"Dropping {len(unknown)} unknown label(s): {unknown}")
combined = combined[combined['_class_id'] >= 0].copy()

# Balance: cap BENIGN, keep all attacks
benign = combined[combined['_class_id'] == 0]
attacks = combined[combined['_class_id'] > 0]

if len(benign) > BENIGN_CAP:
    benign = benign.sample(BENIGN_CAP, random_state=42)
    log.info(f"Capped BENIGN to {BENIGN_CAP:,} rows")

merged = pd.concat([benign, attacks], ignore_index=True).drop(columns=['_class_id'])
merged = merged.sample(frac=1, random_state=42).reset_index(drop=True)  # shuffle

log.info(f"\nFinal merged dataset: {len(merged):,} rows x {len(merged.columns)} columns")
log.info("Final class distribution:")
for lbl, cnt in merged[label_col].value_counts().items():
    cid = LABEL_TO_CLASS_ID.get(str(lbl).strip(), -1)
    log.info(f"  {str(lbl):40s}  {cnt:8,}  -> class_id={cid}")

merged.to_csv(OUTPUT_CSV, index=False)
log.info(f"\nSaved to {OUTPUT_CSV}")

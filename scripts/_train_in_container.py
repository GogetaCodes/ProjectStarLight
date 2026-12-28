"""One-shot training driver. Runs inside outside-backend container."""
import logging
import os
import time
import json
import datetime

logging.basicConfig(
    level="INFO",
    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
)

from ml.training_pipeline import ModelTrainingPipeline  # type: ignore

OUT = "/var/lib/outside/models"
CSV = "/var/lib/outside/models/_cicids2017_merged.csv"

pipeline = ModelTrainingPipeline(dataset_dir="/tmp", output_dir=OUT)
start = time.time()
pipeline.train_all_models(CSV)
elapsed = time.time() - start

manifest = {
    "trained_at_utc": datetime.datetime.utcnow().isoformat(),
    "duration_seconds": round(elapsed, 1),
    "rows_used": 60000,
    "artifacts": sorted(
        f for f in os.listdir(OUT) if not f.startswith("_")
    ),
}
with open(os.path.join(OUT, "training_manifest.json"), "w") as fh:
    json.dump(manifest, fh, indent=2)
print(f"DONE in {elapsed:.1f}s")

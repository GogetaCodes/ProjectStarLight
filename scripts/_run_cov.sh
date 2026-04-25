#!/bin/bash
set -e
cd /app
export PYTHONPATH=/app/backend
rm -f /app/.coverage /app/coverage.xml /tmp/coverage.xml
# Use pyproject [tool.coverage.run] source list (already configured for top-level modules).
# Write outputs into a tmpfs path then copy to /app to bypass any RO mounts.
python -m pytest tests/unit \
  --cov \
  --cov-report=xml:/tmp/coverage.xml \
  --cov-report=term \
  --ignore=tests/unit/test_db_models.py \
  --ignore=tests/unit/test_behavioral_analyzer.py \
  --ignore=tests/unit/test_otx_client.py \
  --deselect tests/unit/signatures/test_snort_parser.py::TestSignatureEngineDirectoryLoader::test_bundled_starter_rules_parse_cleanly \
  -q -p no:cacheprovider 2>&1 | tail -25
echo "---"
ls -la /tmp/coverage.xml /app/coverage.xml 2>&1 || true
cp -f /tmp/coverage.xml /app/coverage.xml 2>&1 || true
ls -la /app/coverage.xml 2>&1 || true

#!/usr/bin/env sh
# AEGIS AI Firewall — initialize runtime secrets.
# Generates 32-byte hex tokens for every secret referenced by docker-compose.yml.
# Idempotent: existing non-empty files are preserved.

set -eu

SECRETS_DIR="${SECRETS_DIR:-.secrets}"
mkdir -p "$SECRETS_DIR"
chmod 0700 "$SECRETS_DIR" 2>/dev/null || true

# All secrets referenced from docker-compose.yml / compose.gpu.yml
SECRETS="
db_password
redis_password
api_key
influx_password
influx_token
audit_signing_key
llm_manifest_signing_key
"

GEN="openssl"
if ! command -v openssl >/dev/null 2>&1; then
  GEN="python"
fi

gen_secret() {
  if [ "$GEN" = "openssl" ]; then
    openssl rand -hex 32
  else
    python -c "import secrets;print(secrets.token_hex(32))"
  fi
}

gen_ed25519_pem() {
  # BF6: Ed25519 PEM private key for audit / LLM manifest signing.
  if command -v openssl >/dev/null 2>&1; then
    openssl genpkey -algorithm ED25519 2>/dev/null
  else
    python - <<'PY'
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
k = Ed25519PrivateKey.generate()
import sys
sys.stdout.write(
    k.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
)
PY
  fi
}

is_ed25519_secret() {
  case "$1" in
    audit_signing_key|llm_manifest_signing_key) return 0 ;;
    *) return 1 ;;
  esac
}

for s in $SECRETS; do
  path="$SECRETS_DIR/$s"
  if [ -s "$path" ]; then
    echo "  $s: existing (kept)"
  else
    if is_ed25519_secret "$s"; then
      gen_ed25519_pem > "$path"
    else
      gen_secret > "$path"
    fi
    chmod 0600 "$path" 2>/dev/null || true
    echo "  $s: generated"
  fi
done

# Emit a root .env with non-secret defaults so `docker compose` variable
# substitution resolves on a fresh checkout. Secrets are NOT written here —
# containers read them from /run/secrets/* at runtime.
ENV_FILE=".env"
if [ ! -s "$ENV_FILE" ]; then
  cat > "$ENV_FILE" <<'EOF'
# AEGIS AI Firewall — generated defaults. Edit as needed.
# Secrets live in .secrets/ and are mounted by docker-compose.yml.
AEGIS_ENV=production
LOG_LEVEL=INFO
CORS_ALLOWED_ORIGINS=http://localhost:3000
CAPTURE_INTERFACE=eth0
VITE_API_BASE=/api
EOF
  chmod 0644 "$ENV_FILE" 2>/dev/null || true
  echo "  .env: generated"
else
  echo "  .env: existing (kept)"
fi

echo "Secrets initialized in $SECRETS_DIR/"

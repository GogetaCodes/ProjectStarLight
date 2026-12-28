#!/usr/bin/env sh
# Outside — operator CLI.
# Zero-to-Live wrapper around docker compose.

set -eu

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

COMPOSE_FILES="-f docker-compose.yml"
if [ "${OUTSIDE_GPU:-0}" = "1" ]; then
  COMPOSE_FILES="$COMPOSE_FILES -f compose.gpu.yml"
fi

usage() {
  cat <<'EOF'
Outside — operator CLI

Usage:
  outside.sh install    Initialize secrets + build + start (Zero-to-Live)
  outside.sh demo       Install (idempotent) + tail backend logs
  outside.sh start      Start the stack (assumes already installed)
  outside.sh stop       Stop containers (preserves volumes)
  outside.sh restart    Restart the stack
  outside.sh down       Stop + remove containers (preserves named volumes)
  outside.sh nuke       Remove containers AND volumes (destructive)
  outside.sh status     Show compose service status + health
  outside.sh logs [svc] Tail logs (default: backend)
  outside.sh health     Print /healthz and /readyz results

Environment:
  OUTSIDE_GPU=1         Include compose.gpu.yml override
EOF
}

cmd="${1:-}"
case "$cmd" in
  install)
    sh scripts/init-secrets.sh
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES build
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES up -d --wait --wait-timeout 300
    echo "Outside installed. Backend: http://localhost:8000  Frontend: http://localhost:3000"
    ;;
  demo)
    sh scripts/init-secrets.sh
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES up -d --wait --wait-timeout 300 || true
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES logs -f backend
    ;;
  start)
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES up -d --wait --wait-timeout 300
    ;;
  stop)
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES stop
    ;;
  restart)
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES restart
    ;;
  down)
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES down
    ;;
  nuke)
    printf "This will DELETE all Outside volumes (models, training, audit). Type YES to confirm: "
    read -r confirm
    [ "$confirm" = "YES" ] || { echo "aborted"; exit 1; }
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES down -v
    ;;
  status)
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES ps
    ;;
  logs)
    svc="${2:-backend}"
    # shellcheck disable=SC2086
    docker compose $COMPOSE_FILES logs -f "$svc"
    ;;
  health)
    echo "--- /healthz ---"
    curl -fsS http://localhost:8000/healthz || echo "(no response)"
    echo ""
    echo "--- /readyz ---"
    curl -sS http://localhost:8000/readyz || echo "(no response)"
    echo ""
    ;;
  -h|--help|help|"")
    usage
    ;;
  *)
    echo "unknown command: $cmd" >&2
    usage
    exit 2
    ;;
esac

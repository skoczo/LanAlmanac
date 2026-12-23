#!/usr/bin/env bash
set -euo pipefail

ENV_FILE=".env"
DO_BACKUP=false
DRY_RUN=false

usage() {
  cat <<'EOF'
Usage: scripts/migrate-live.sh [--env-file PATH] [--backup] [--dry-run]
Checks prerequisites for safely upgrading a live GreatNetworkManager instance.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)
      ENV_FILE="${2:-}"
      shift 2
      ;;
    --backup)
      DO_BACKUP=true
      shift
      ;;
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 2
      ;;
  esac
done

echo "[gnm-migrate] Checking environment configuration..."
if [[ ! -f "$ENV_FILE" ]]; then
  echo "[gnm-migrate] ERROR: Env file not found: $ENV_FILE" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "$ENV_FILE"
set +a

missing=0
for var in POSTGRES_PASSWORD GNM_PKG_WORKER_AUTH_SECRET; do
  val="${!var:-}"
  if [[ -z "$val" ]]; then
    echo "[gnm-migrate] ERROR: Required variable '$var' is empty in $ENV_FILE" >&2
    missing=1
  fi
done

if [[ -n "${GNM_PKG_WORKER_AUTH_SECRET:-}" && ${#GNM_PKG_WORKER_AUTH_SECRET} -lt 32 ]]; then
  echo "[gnm-migrate] ERROR: GNM_PKG_WORKER_AUTH_SECRET must be at least 32 characters" >&2
  missing=1
fi

if [[ "${GNM_PKG_WORKER_REQUIRE_TLS:-true}" != "true" ]]; then
  echo "[gnm-migrate] WARN: GNM_PKG_WORKER_REQUIRE_TLS is not 'true'. Enable TLS 1.3 pinning before production use." >&2
fi

if [[ -z "${GNM_BACKUP_KEY:-}" ]]; then
  echo "[gnm-migrate] WARN: GNM_BACKUP_KEY is not set; GUI scheduled backups will remain inactive until set." >&2
fi

if [[ $missing -ne 0 ]]; then
  exit 1
fi

if [[ "$DRY_RUN" == "true" ]]; then
  echo "[gnm-migrate] Dry-run check passed cleanly."
  exit 0
fi

if [[ "$DO_BACKUP" == "true" ]]; then
  mkdir -p backups
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  out="backups/pre_upgrade_${ts}.sql"
  echo "[gnm-migrate] Taking PostgreSQL snapshot to $out ..."
  if docker ps --format '{{.Names}}' | grep -q '^lanalmanac_postgres$'; then
    docker exec lanalmanac_postgres pg_dump -U "${POSTGRES_USER:-gnm}" "${POSTGRES_DB:-gnm}" > "$out"
    chmod 600 "$out"
    echo "[gnm-migrate] Snapshot written: $out"
  else
    echo "[gnm-migrate] ERROR: PostgreSQL container lanalmanac_postgres is not running." >&2
    exit 1
  fi
fi

echo "[gnm-migrate] Pre-flight checks passed. Next step:"
echo "  docker compose -f docker-compose.prod.yml up -d --remove-orphans"


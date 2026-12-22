#!/usr/bin/env bash
set -euo pipefail

NON_INTERACTIVE=false
FORCE=false
SUBNET="192.168.1.0/24"
INTERFACE="eth0"
PORT="8787"
START_STACK=true

usage() {
  cat <<'EOF'
GreatNetworkManager Installer
Usage: ./install.sh [--non-interactive] [--force] [--subnet CIDR] [--interface IFACE] [--port PORT] [--no-start]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --non-interactive) NON_INTERACTIVE=true; shift ;;
    --force) FORCE=true; shift ;;
    --subnet) SUBNET="${2:-192.168.1.0/24}"; shift 2 ;;
    --interface) INTERFACE="${2:-eth0}"; shift 2 ;;
    --port) PORT="${2:-8787}"; shift 2 ;;
    --no-start) START_STACK=false; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; usage; exit 2 ;;
  esac
done

rand_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker is required but was not found on PATH." >&2
  exit 1
fi

if [[ -f ".env" && "$FORCE" != "true" ]]; then
  echo "[gnm-install] Existing .env preserved (pass --force to regenerate)."
else
  if [[ "$NON_INTERACTIVE" != "true" && -t 0 ]]; then
    read -r -p "Primary LAN subnet to monitor [${SUBNET}]: " input_subnet || true
    SUBNET="${input_subnet:-$SUBNET}"
    read -r -p "Host network interface for passive discovery [${INTERFACE}]: " input_iface || true
    INTERFACE="${input_iface:-$INTERFACE}"
    read -r -p "HTTPS UI port [${PORT}]: " input_port || true
    PORT="${input_port:-$PORT}"
  fi

  PG_PW="$(rand_secret)"
  WORKER_SECRET="$(rand_secret)"
  BACKUP_KEY="$(rand_secret)"
  KEYSTORE_PW="$(rand_secret)"

  umask 077
  cat > .env <<EOF
POSTGRES_USER=gnm
POSTGRES_PASSWORD=${PG_PW}
POSTGRES_DB=gnm
GNM_PKG_WORKER_AUTH_SECRET=${WORKER_SECRET}
GNM_PKG_WORKER_REQUIRE_TLS=true
GNM_PKG_WORKER_TLS_MODE=pin
GNM_BACKUP_KEY=${BACKUP_KEY}
GNM_HTTPS_ENABLED=true
GNM_HTTPS_KEYSTORE_PASSWORD=${KEYSTORE_PW}
GNM_SUBNET=${SUBNET}
GNM_LISTEN_INTERFACE=${INTERFACE}
GNM_UI_PORT=${PORT}
EOF
  chmod 600 .env
  echo "[gnm-install] Generated .env with 0600 permissions."
fi

if [[ "$START_STACK" == "true" ]]; then
  echo "[gnm-install] Starting GreatNetworkManager stack..."
  docker compose -f docker-compose.prod.yml up -d
  echo "[gnm-install] Stack started! Open https://localhost:${PORT}"
  echo "[gnm-install] Fetch the one-time initial admin password via: docker logs lanalmanac_app | grep 'generated one-time bootstrap password'"
fi


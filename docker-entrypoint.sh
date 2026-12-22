#!/bin/sh
set -eu

# Load Docker secrets provided via *_FILE environment variables without exposing them in compose env
file_env() {
  var="$1"
  file_var="${var}_FILE"
  eval "file_val=\${${file_var}:-}"
  if [ -n "${file_val}" ] && [ -r "${file_val}" ]; then
    val="$(tr -d '\r\n' < "${file_val}")"
    export "${var}=${val}"
  fi
}

file_env "QUARKUS_DATASOURCE_PASSWORD"
file_env "GNM_PKG_WORKER_AUTH_SECRET"
file_env "GNM_AUTH_LOCAL_PASSWORD"
file_env "GNM_VAULT_PASSWORD"
file_env "GNM_BACKUP_KEY"
file_env "GNM_HTTPS_KEYSTORE_PASSWORD"

KEYS_DIR="${GNM_KEYS_DIR:-/app/keys}"
mkdir -p "${KEYS_DIR}" 2>/dev/null || true
chmod 700 "${KEYS_DIR}" 2>/dev/null || true
if [ ! -w "${KEYS_DIR}" ]; then
  echo "ERROR: ${KEYS_DIR} is not writable by UID $(id -u). On the Docker host, fix volume ownership with: chown -R 10001:10001 <keys-volume-path>" >&2
  exit 1
fi

if [ "${GNM_HTTPS_ENABLED:-false}" = "true" ]; then
  KEYSTORE_PATH="${KEYS_DIR}/lan-https.p12"
  PASS_FILE="${KEYS_DIR}/.https_keystore_pass"
  if [ -n "${GNM_HTTPS_KEYSTORE_PASSWORD:-}" ]; then
    KS_PASS="${GNM_HTTPS_KEYSTORE_PASSWORD}"
  elif [ -f "${PASS_FILE}" ]; then
    KS_PASS="$(cat "${PASS_FILE}")"
  else
    KS_PASS="$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')"
    umask 077
    printf '%s' "${KS_PASS}" > "${PASS_FILE}"
  fi

  if [ ! -f "${KEYSTORE_PATH}" ]; then
    keytool -genkeypair \
      -alias lan-https \
      -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
      -dname "CN=lanalmanac.local" \
      -ext "SAN=DNS:localhost,DNS:lanalmanac.local,IP:127.0.0.1" \
      -validity 825 \
      -storetype PKCS12 \
      -keystore "${KEYSTORE_PATH}" \
      -storepass "${KS_PASS}" >/dev/null 2>&1
    chmod 600 "${KEYSTORE_PATH}" || true
  fi

  export QUARKUS_HTTP_SSL_CERTIFICATE_KEY_STORE_FILE="${KEYSTORE_PATH}"
  export QUARKUS_HTTP_SSL_CERTIFICATE_KEY_STORE_FILE_TYPE="PKCS12"
  export QUARKUS_HTTP_SSL_CERTIFICATE_KEY_STORE_PASSWORD="${KS_PASS}"
fi

# shellcheck disable=SC2086
exec java ${JAVA_OPTS:--XX:MaxRAMPercentage=75.0 -XX:+ExitOnOutOfMemoryError} -jar /app/quarkus-run.jar "$@"


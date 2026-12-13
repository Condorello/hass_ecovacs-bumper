#!/usr/bin/env bash
set -euo pipefail

log()  { echo "[bumper] $*"; }
fail() { echo "[bumper] ERROR: $*" >&2; exit 1; }

# =========================
# PATHS
# (overridable through the environment, mainly to test this script outside HA)
# =========================
OPTIONS_FILE="${OPTIONS_FILE:-/data/options.json}"
HA_CONFIG_MOUNT="${HA_CONFIG_MOUNT:-/homeassistant}"      # Home Assistant config folder (map: homeassistant_config)
CONFIG_ROOT="${CONFIG_ROOT:-${HA_CONFIG_MOUNT}/ecovacs_bumper}"
CERTS_DIR="${CERTS_DIR:-${CONFIG_ROOT}/certs}"
DATA_DIR="${DATA_DIR:-${CONFIG_ROOT}/data}"
BUMPER_BIN="${BUMPER_BIN:-/bumper/.venv/bin/bumper}"
PYTHON_BIN="${PYTHON_BIN:-$(dirname "${BUMPER_BIN}")/python}"
ROUTER_SCRIPT="${ROUTER_SCRIPT:-/sni_router.py}"
LEGACY_TLS_DIR="${LEGACY_TLS_DIR:-/legacy_tls}"
WEB_INTERNAL_PORT="${WEB_INTERNAL_PORT:-8443}"   # Bumper's HTTPS port inside the container, behind the SNI router
ROUTER_PORT="${ROUTER_PORT:-443}"                # published port, shared by HTTPS and MQTT

MARKER="${CONFIG_ROOT}/.bumper-deebotuniverse"
SRV_CRT="${CERTS_DIR}/bumper.crt"

# =========================
# HELPERS
# =========================
# Read an option from options.json. A missing/null key gives the default;
# an explicit `false` is preserved (jq's `//` operator would turn it into the default).
opt() {
  jq -r --arg k "$1" --arg d "$2" \
    'if .[$k] == null then $d else (.[$k] | tostring) end' "${OPTIONS_FILE}"
}

is_true() {
  case "${1,,}" in
    true|1|yes|on) return 0 ;;
    *) return 1 ;;
  esac
}

# Key type of a certificate: "rsa", "ec" or "unknown"
cert_key_type_of() {
  case "$(openssl x509 -in "$1" -noout -text 2>/dev/null | awk -F': ' '/Public Key Algorithm/ {print $2; exit}')" in
    rsaEncryption) echo rsa ;;
    id-ecPublicKey) echo ec ;;
    *) echo unknown ;;
  esac
}

valid_ipv4() {
  local ip="$1" octet
  local -a octets
  [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  IFS=. read -r -a octets <<< "${ip}"
  for octet in "${octets[@]}"; do
    (( 10#${octet} <= 255 )) || return 1
  done
}

# =========================
# OPTIONS
# =========================
log "starting"

[ -f "${OPTIONS_FILE}" ] || fail "options file not found: ${OPTIONS_FILE}"

OPT_LISTEN="$(opt listen "0.0.0.0")"
OPT_ANNOUNCE_IP="$(opt announce_ip "")"
OPT_DEBUG="$(opt debug "false")"
OPT_PROXY_MQTT="$(opt proxy_mqtt "false")"
OPT_PROXY_WEB="$(opt proxy_web "false")"
OPT_CERT_KEY_TYPE="$(opt cert_key_type "rsa")"
OPT_LEGACY_TLS="$(opt legacy_tls "false")"

case "${OPT_CERT_KEY_TYPE}" in
  rsa|ec) ;;
  *) fail "option 'cert_key_type' must be 'rsa' or 'ec' (got '${OPT_CERT_KEY_TYPE}')" ;;
esac

valid_ipv4 "${OPT_LISTEN}" || fail "option 'listen' must be an IPv4 address (got '${OPT_LISTEN}')"

[ -n "${OPT_ANNOUNCE_IP}" ] \
  || fail "option 'announce_ip' is empty: set it to the local IP address of Home Assistant (the robots are told to connect there)"
valid_ipv4 "${OPT_ANNOUNCE_IP}" \
  || fail "option 'announce_ip' must be an IPv4 address (got '${OPT_ANNOUNCE_IP}')"
[ "${OPT_ANNOUNCE_IP}" != "0.0.0.0" ] \
  || fail "option 'announce_ip' cannot be 0.0.0.0: use the local IP address of Home Assistant"

export BUMPER_LISTEN="${OPT_LISTEN}"
export BUMPER_ANNOUNCE_IP="${OPT_ANNOUNCE_IP}"

if is_true "${OPT_DEBUG}"; then export DEBUG_BUMPER_LEVEL=DEBUG; else export DEBUG_BUMPER_LEVEL=INFO; fi
if is_true "${OPT_PROXY_MQTT}"; then export BUMPER_PROXY_MQTT=true; else export BUMPER_PROXY_MQTT=false; fi
if is_true "${OPT_PROXY_WEB}";  then export BUMPER_PROXY_WEB=true;  else export BUMPER_PROXY_WEB=false;  fi

# Certificate key type. The token signature algorithm has to match the key of the server certificate.
export CERT_KEY_TYPE="${OPT_CERT_KEY_TYPE}"
if [ "${OPT_CERT_KEY_TYPE}" = "rsa" ]; then export TOKEN_JWT_ALG=RS256; else export TOKEN_JWT_ALG=ES256; fi

# Bumper's HTTPS server moves to an internal port: port 443 is taken by the SNI router (see below).
export WEB_SERVER_HTTPS_PORT="${WEB_INTERNAL_PORT}"

# Older robot firmware: allow the TLS cipher suites that Python disables by default.
if is_true "${OPT_LEGACY_TLS}"; then
  export PYTHONPATH="${LEGACY_TLS_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
  log "legacy_tls is on: older TLS 1.2 cipher suites (SHA-1, RSA key exchange) are accepted"
fi

log "listen=${BUMPER_LISTEN} announce_ip=${BUMPER_ANNOUNCE_IP} log_level=${DEBUG_BUMPER_LEVEL}"
log "proxy_mqtt=${BUMPER_PROXY_MQTT} proxy_web=${BUMPER_PROXY_WEB} cert_key_type=${OPT_CERT_KEY_TYPE} legacy_tls=${OPT_LEGACY_TLS}"

# =========================
# STORAGE (Home Assistant config folder)
# =========================
[ -d "${HA_CONFIG_MOUNT}" ] \
  || fail "the Home Assistant config folder is not mounted at ${HA_CONFIG_MOUNT}: the add-on needs 'homeassistant_config' in its 'map' setting"
[ -w "${HA_CONFIG_MOUNT}" ] \
  || fail "${HA_CONFIG_MOUNT} is mounted read-only: the add-on needs write access to it"
mkdir -p "${CONFIG_ROOT}"
log "configuration folder: ${CONFIG_ROOT}"

# Versions up to 0.3.x ran a different Bumper (other certificate type, other database). On the first
# start of this version, set their certs/data/logs aside (renamed, never deleted) so that Bumper
# starts clean and generates new certificates. The Ecovacs app must trust the new CA again.
if [ ! -f "${MARKER}" ]; then
  stamp="$(date +%Y%m%d-%H%M%S)"
  for sub in certs data logs; do
    if [ -d "${CONFIG_ROOT}/${sub}" ] && [ -n "$(ls -A "${CONFIG_ROOT}/${sub}" 2>/dev/null)" ]; then
      mv "${CONFIG_ROOT}/${sub}" "${CONFIG_ROOT}/${sub}.old-${stamp}" \
        || fail "could not move ${CONFIG_ROOT}/${sub} out of the way"
      log "moved the files of the previous version: ${sub} -> ${sub}.old-${stamp} (you can delete it)"
    fi
  done
  touch "${MARKER}"
fi

mkdir -p "${CERTS_DIR}" "${DATA_DIR}"
export BUMPER_CERTS="${CERTS_DIR}"
export BUMPER_DATA="${DATA_DIR}"
log "certs: ${BUMPER_CERTS} | data: ${BUMPER_DATA}"

# =========================
# CERTIFICATES
# =========================
# Bumper creates a CA and a server certificate by itself on start, when ca.crt, bumper.crt or
# bumper.key are missing in the certs folder. Files provided by the user are used as they are,
# unless their key type differs from the 'cert_key_type' option: then they are set aside (renamed,
# not deleted) and new ones are generated, because the token signature depends on the key type.
if [ -f "${SRV_CRT}" ] && command -v openssl >/dev/null 2>&1; then
  existing_type="$(cert_key_type_of "${SRV_CRT}")"
  if [ "${existing_type}" != "${OPT_CERT_KEY_TYPE}" ]; then
    stamp="$(date +%Y%m%d-%H%M%S)"
    mv "${CERTS_DIR}" "${CERTS_DIR}.old-${stamp}" || fail "could not move ${CERTS_DIR} out of the way"
    mkdir -p "${CERTS_DIR}"
    log "the existing certificate has a ${existing_type} key but cert_key_type is ${OPT_CERT_KEY_TYPE}: moved it to certs.old-${stamp} and generating new certificates. Import the new ca.crt again on your devices"
  fi
fi

if [ -f "${SRV_CRT}" ] && command -v openssl >/dev/null 2>&1; then
  if ! openssl x509 -checkend 0 -noout -in "${SRV_CRT}" >/dev/null 2>&1; then
    log "WARNING: the server certificate ${SRV_CRT} has expired. To renew it, stop the add-on, empty the certs folder and start it again (a new CA is created, so import ca.crt again on your devices)"
  elif ! openssl x509 -checkend $((30 * 24 * 3600)) -noout -in "${SRV_CRT}" >/dev/null 2>&1; then
    log "WARNING: the server certificate ${SRV_CRT} expires in less than 30 days"
  fi
fi

# =========================
# START
# =========================
[ -x "${BUMPER_BIN}" ] || fail "Bumper executable not found: ${BUMPER_BIN}"
[ -f "${ROUTER_SCRIPT}" ] || fail "SNI router not found: ${ROUTER_SCRIPT}"

# Where the router sends the traffic: Bumper listens on ${OPT_LISTEN} (0.0.0.0 means every interface).
if [ "${OPT_LISTEN}" = "0.0.0.0" ]; then TARGET_HOST=127.0.0.1; else TARGET_HOST="${OPT_LISTEN}"; fi

# Port 443 is shared by two protocols: the robots and the app speak HTTPS there, and some robots speak
# MQTT over TLS. The router reads the server name of each connection and forwards it to Bumper's web
# server (internal port ${WEB_INTERNAL_PORT}) or to its MQTT broker (8883), as upstream's NGINX does.
ROUTER_LISTEN_HOST="${OPT_LISTEN}" ROUTER_LISTEN_PORT="${ROUTER_PORT}" ROUTER_TARGET_HOST="${TARGET_HOST}" \
  ROUTER_WEB_PORT="${WEB_INTERNAL_PORT}" ROUTER_MQTT_PORT=8883 \
  "${PYTHON_BIN}" "${ROUTER_SCRIPT}" &
ROUTER_PID=$!
"${BUMPER_BIN}" &
BUMPER_PID=$!

stop_children() {
  kill -TERM "${ROUTER_PID}" "${BUMPER_PID}" 2>/dev/null || true
  wait "${ROUTER_PID}" "${BUMPER_PID}" 2>/dev/null || true
}
trap 'stop_children; exit 0' TERM INT

# If either process ends, stop the other one too, so that the Supervisor restarts the whole add-on.
set +e
wait -n "${ROUTER_PID}" "${BUMPER_PID}"
status=$?
set -e
if kill -0 "${BUMPER_PID}" 2>/dev/null; then
  log "ERROR: the SNI router stopped (exit code ${status})"
else
  log "ERROR: Bumper stopped (exit code ${status})"
fi
stop_children
exit "${status}"

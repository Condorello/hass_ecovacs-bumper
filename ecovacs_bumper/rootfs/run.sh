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

log "listen=${BUMPER_LISTEN} announce_ip=${BUMPER_ANNOUNCE_IP} log_level=${DEBUG_BUMPER_LEVEL}"
log "proxy_mqtt=${BUMPER_PROXY_MQTT} proxy_web=${BUMPER_PROXY_WEB}"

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
# bumper.key are missing in the certs folder. Files provided by the user are used as they are.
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
exec "${BUMPER_BIN}"

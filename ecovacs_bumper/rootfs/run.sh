#!/usr/bin/env bash
set -euo pipefail

log()  { echo "[bumper] $*"; }
fail() { echo "[bumper] ERROR: $*" >&2; exit 1; }

# =========================
# PATHS
# (overridable through the environment, mainly to test this script outside HA)
# =========================
OPTIONS_FILE="${OPTIONS_FILE:-/data/options.json}"
HA_CONFIG_MOUNT="${HA_CONFIG_MOUNT:-/homeassistant}"           # Home Assistant config folder (map: homeassistant_config)
CONFIG_ROOT="${CONFIG_ROOT:-${HA_CONFIG_MOUNT}/ecovacs_bumper}"
LEGACY_ROOT="${LEGACY_ROOT:-/addon_configs/ecovacs_bumper}"    # location used by versions <= 0.2.0
CERTS_DIR="${CERTS_DIR:-${CONFIG_ROOT}/certs}"
DATA_DIR="${DATA_DIR:-${CONFIG_ROOT}/data}"
LOGS_DIR="${LOGS_DIR:-${CONFIG_ROOT}/logs}"
DATA_LINK="${DATA_LINK:-/bumper/data}"
BUMPER_HOME="${BUMPER_HOME:-/opt/bumper}"
PYTHON_BIN="${PYTHON_BIN:-/opt/venv/bin/python}"

CA_CRT="${CERTS_DIR}/ca.crt"
CA_KEY="${CERTS_DIR}/ca.key"
SRV_CRT="${CERTS_DIR}/bumper.crt"
SRV_KEY="${CERTS_DIR}/bumper.key"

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
OPT_LOG_TO_STDOUT="$(opt log_to_stdout "true")"
OPT_PROXY_MQTT="$(opt proxy_mqtt "false")"
OPT_PROXY_WEB="$(opt proxy_web "false")"
OPT_GENERATE_CERTS="$(opt generate_certs "true")"

valid_ipv4 "${OPT_LISTEN}" || fail "option 'listen' must be an IPv4 address (got '${OPT_LISTEN}')"

[ -n "${OPT_ANNOUNCE_IP}" ] \
  || fail "option 'announce_ip' is empty: set it to the local IP address of Home Assistant (the robots are told to connect there)"
valid_ipv4 "${OPT_ANNOUNCE_IP}" \
  || fail "option 'announce_ip' must be an IPv4 address (got '${OPT_ANNOUNCE_IP}')"
[ "${OPT_ANNOUNCE_IP}" != "0.0.0.0" ] \
  || fail "option 'announce_ip' cannot be 0.0.0.0: use the local IP address of Home Assistant"

export BUMPER_LISTEN="${OPT_LISTEN}"
export BUMPER_ANNOUNCE_IP="${OPT_ANNOUNCE_IP}"

# Bumper treats ANY non-empty value of these variables as "on" (even "false"),
# so they must be exported only when enabled and left unset otherwise.
if is_true "${OPT_DEBUG}";         then export BUMPER_DEBUG=true;       else unset BUMPER_DEBUG;       fi
if is_true "${OPT_LOG_TO_STDOUT}"; then export LOG_TO_STDOUT=true;      else unset LOG_TO_STDOUT;      fi
if is_true "${OPT_PROXY_MQTT}";    then export BUMPER_PROXY_MQTT=true;  else unset BUMPER_PROXY_MQTT;  fi
if is_true "${OPT_PROXY_WEB}";     then export BUMPER_PROXY_WEB=true;   else unset BUMPER_PROXY_WEB;   fi

log "listen=${BUMPER_LISTEN} announce_ip=${BUMPER_ANNOUNCE_IP}"
log "debug=${BUMPER_DEBUG:-false} log_to_stdout=${OPT_LOG_TO_STDOUT} proxy_mqtt=${BUMPER_PROXY_MQTT:-false} proxy_web=${BUMPER_PROXY_WEB:-false}"

# =========================
# STORAGE (Home Assistant config folder)
# =========================
[ -d "${HA_CONFIG_MOUNT}" ] \
  || fail "the Home Assistant config folder is not mounted at ${HA_CONFIG_MOUNT}: the add-on needs 'homeassistant_config' in its 'map' setting"
[ -w "${HA_CONFIG_MOUNT}" ] \
  || fail "${HA_CONFIG_MOUNT} is mounted read-only: the add-on needs write access to it"
mkdir -p "${CONFIG_ROOT}"
log "configuration folder: ${CONFIG_ROOT}"

# One-time copy from the location used by older versions. The old files are left in place.
migrate_legacy() {
  local sub
  [ -d "${LEGACY_ROOT}" ] || return 0
  for sub in certs data; do
    [ -d "${LEGACY_ROOT}/${sub}" ] || continue
    [ -n "$(ls -A "${LEGACY_ROOT}/${sub}" 2>/dev/null)" ] || continue
    if [ -d "${CONFIG_ROOT}/${sub}" ] && [ -n "$(ls -A "${CONFIG_ROOT}/${sub}" 2>/dev/null)" ]; then
      continue   # the new location already has content: never overwrite it
    fi
    mkdir -p "${CONFIG_ROOT}/${sub}"
    cp -a "${LEGACY_ROOT}/${sub}/." "${CONFIG_ROOT}/${sub}/" \
      || fail "could not copy ${LEGACY_ROOT}/${sub} to ${CONFIG_ROOT}/${sub}"
    log "migrated ${sub}: ${LEGACY_ROOT}/${sub} -> ${CONFIG_ROOT}/${sub} (the old copy was left untouched)"
  done
}
migrate_legacy

# =========================
# DATA DIRECTORY
# =========================
mkdir -p "${DATA_DIR}"
mkdir -p "$(dirname "${DATA_LINK}")"
rm -rf "${DATA_LINK}"
ln -s "${DATA_DIR}" "${DATA_LINK}"
export BUMPER_DATA="${DATA_LINK}"
log "BUMPER_DATA=${BUMPER_DATA} -> ${DATA_DIR}"

# =========================
# LOGS
# =========================
# Without LOG_TO_STDOUT, Bumper writes to ./logs (relative to its working directory).
# Point that folder to persistent storage so the files survive restarts and can be read.
if ! is_true "${OPT_LOG_TO_STDOUT}"; then
  mkdir -p "${LOGS_DIR}"
  rm -rf "${BUMPER_HOME}/logs"
  ln -s "${LOGS_DIR}" "${BUMPER_HOME}/logs"
  export BUMPER_LOGS="${LOGS_DIR}"
  log "log files are written to ${LOGS_DIR}"
fi

# =========================
# CERTIFICATES
# =========================
generate_ca() {
  local tmp="$1"
  log "generating a new CA (this can take a while on slow hardware)"

  cat > "${tmp}/csrconfig_ca.txt" <<'EOF'
[ req ]
default_md = sha256
prompt = no
req_extensions = req_ext
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
commonName = Bumper CA
organizationName = Bumper
[ req_ext ]
keyUsage=critical,keyCertSign,cRLSign
basicConstraints=critical,CA:true,pathlen:1
EOF

  cat > "${tmp}/certconfig_ca.txt" <<'EOF'
[ req ]
default_md = sha256
prompt = no
req_extensions = req_ext
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
commonName = Bumper CA
organizationName = Bumper
[ req_ext ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
keyUsage=critical,keyCertSign,cRLSign
basicConstraints=critical,CA:true,pathlen:1
EOF

  openssl genrsa -out "${CA_KEY}" 4096
  openssl req -new -nodes -key "${CA_KEY}" -config "${tmp}/csrconfig_ca.txt" -out "${tmp}/ca.csr"
  openssl req -x509 -nodes -in "${tmp}/ca.csr" -days 3650 -key "${CA_KEY}" \
    -config "${tmp}/certconfig_ca.txt" -extensions req_ext -out "${CA_CRT}"
}

generate_server_cert() {
  local tmp="$1"
  log "generating a new server certificate"

  # Subject Alternative Names for the Ecovacs domains (see Bumper's "Create Certs" docs)
  local alt_names
  alt_names='DNS.0 = ecovacs.com
DNS.1 = *.ecovacs.com
DNS.2 = ecouser.net
DNS.3 = *.ecouser.net
DNS.4 = ecovacs.net
DNS.5 = *.ecovacs.net
DNS.6 = *.ww.ecouser.net
DNS.7 = *.dc-eu.ww.ecouser.net
DNS.8 = *.dc.ww.ecouser.net
DNS.9 = *.area.ww.ecouser.net'

  cat > "${tmp}/csrconfig_bumper.txt" <<EOF
[ req ]
default_md = sha256
prompt = no
req_extensions = req_ext
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
commonName = Bumper Server
organizationName = Bumper
[ req_ext ]
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
basicConstraints=critical,CA:false
subjectAltName = @alt_names
[ alt_names ]
${alt_names}
EOF

  cat > "${tmp}/certconfig_bumper.txt" <<EOF
[ req ]
default_md = sha256
prompt = no
req_extensions = req_ext
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
commonName = Bumper Server
organizationName = Bumper
[ req_ext ]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
basicConstraints=critical,CA:false
subjectAltName = @alt_names
[ alt_names ]
${alt_names}
EOF

  openssl genrsa -out "${SRV_KEY}" 4096
  openssl req -new -nodes -key "${SRV_KEY}" -config "${tmp}/csrconfig_bumper.txt" -out "${tmp}/bumper.csr"
  openssl x509 -req -in "${tmp}/bumper.csr" -days 825 -CA "${CA_CRT}" -CAkey "${CA_KEY}" \
    -extfile "${tmp}/certconfig_bumper.txt" -extensions req_ext -CAcreateserial -out "${SRV_CRT}"
}

generate_certs() {
  command -v openssl >/dev/null 2>&1 || fail "openssl not found: cannot generate certificates"

  local tmp regen_server=false
  tmp="$(mktemp -d)"

  if [ ! -f "${CA_CRT}" ]; then
    generate_ca "${tmp}"
    regen_server=true            # a new CA invalidates any previous server certificate
  elif [ ! -f "${CA_KEY}" ]; then
    rm -rf "${tmp}"
    fail "ca.crt exists but ca.key is missing, so a new server certificate cannot be signed. Provide bumper.crt and bumper.key, or add ca.key to ${CERTS_DIR}"
  fi

  if [ ! -f "${SRV_CRT}" ] || [ ! -f "${SRV_KEY}" ]; then
    regen_server=true
  fi

  if [ "${regen_server}" = true ]; then
    generate_server_cert "${tmp}"
  fi

  chmod 600 "${CA_KEY}" "${SRV_KEY}" 2>/dev/null || true
  rm -rf "${tmp}"
  log "certificates ready. Import ${CA_CRT} on the devices that must trust Bumper (e.g. the Ecovacs app)"
}

mkdir -p "${CERTS_DIR}"
log "certs dir: ${CERTS_DIR}"

export BUMPER_CERTS="${CERTS_DIR}"
export BUMPER_CA="${CA_CRT}"
export BUMPER_CERT="${SRV_CRT}"
export BUMPER_KEY="${SRV_KEY}"

if [ ! -f "${CA_CRT}" ] || [ ! -f "${SRV_CRT}" ] || [ ! -f "${SRV_KEY}" ]; then
  if is_true "${OPT_GENERATE_CERTS}"; then
    log "one or more certificates are missing"
    generate_certs
  else
    missing=""
    [ -f "${CA_CRT}" ]  || missing="${missing} ca.crt"
    [ -f "${SRV_CRT}" ] || missing="${missing} bumper.crt"
    [ -f "${SRV_KEY}" ] || missing="${missing} bumper.key"
    fail "missing in ${CERTS_DIR}:${missing}. Add them, or enable the 'generate_certs' option"
  fi
fi

# Warn (without stopping) when the server certificate is expired or close to expiring
if command -v openssl >/dev/null 2>&1; then
  if ! openssl x509 -checkend 0 -noout -in "${SRV_CRT}" >/dev/null 2>&1; then
    log "WARNING: the server certificate ${SRV_CRT} has expired: clients that check the certificate validity may refuse to connect. To renew it, delete bumper.crt and bumper.key (ca.crt and ca.key must stay) and restart the add-on"
  elif ! openssl x509 -checkend $((30 * 24 * 3600)) -noout -in "${SRV_CRT}" >/dev/null 2>&1; then
    log "WARNING: the server certificate ${SRV_CRT} expires in less than 30 days"
  fi
fi

# =========================
# START
# =========================
cd "${BUMPER_HOME}"
exec "${PYTHON_BIN}" -m bumper

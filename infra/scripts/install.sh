#!/usr/bin/env bash
# Generates this company's own CA, the server certificate, a laptop test client certificate,
# the database password, and the enrollment link (server address + CA fingerprint).
#
# Usage (from anywhere):
#   infra/scripts/install.sh                 # first install; keeps anything that already exists
#   infra/scripts/install.sh --renew-server  # new server certificate, same CA (pins unchanged)
#   infra/scripts/install.sh --force         # NEW CA: every enrolled phone must re-enroll
#
# Env overrides:
#   ORG_NAME="Acme SRL"  SERVER_URL="https://localhost:8443"  SERVER_DNS="localhost"  SERVER_IPS="127.0.0.1"
#
# This script never installs Docker; it only checks that it is present.
set -euo pipefail

INFRA="$(cd "$(dirname "$0")/.." && pwd)"
SECRETS="$INFRA/secrets"
TLS="$SECRETS/tls"

ORG_NAME="${ORG_NAME:-SecureTasks Demo Company}"
SERVER_URL="${SERVER_URL:-https://localhost:8443}"
SERVER_DNS="${SERVER_DNS:-localhost}"     # comma-separated
SERVER_IPS="${SERVER_IPS:-127.0.0.1}"     # comma-separated, may be empty

FORCE=0; RENEW_SERVER=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --renew-server) RENEW_SERVER=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }
if ! command -v docker >/dev/null; then
  echo "Docker not found. This script does not install Docker; install it yourself, then re-run." >&2
  exit 1
fi

umask 077
mkdir -p "$TLS"
chmod 700 "$SECRETS" "$TLS"

serial() { echo "0x$(openssl rand -hex 16)"; }

# ---------------------------------------------------------------- company CA
if [[ -f "$TLS/ca.key" && $FORCE -eq 0 ]]; then
  echo "• Company CA exists; keeping it (use --force to replace it and re-enroll every phone)."
else
  [[ $FORCE -eq 1 ]] && echo "• --force: generating a NEW company CA. Every phone must re-enroll."
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$TLS/ca.key"
  openssl req -x509 -new -key "$TLS/ca.key" -sha256 -days 3650 -set_serial "$(serial)" \
    -subj "/O=$ORG_NAME/CN=$ORG_NAME Company CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out "$TLS/ca.crt"
  RENEW_SERVER=1
  rm -f "$TLS/test-client.crt"
fi

# ---------------------------------------------------------- server certificate
if [[ ! -f "$TLS/server.crt" || $RENEW_SERVER -eq 1 ]]; then
  SAN=""
  IFS=',' read -ra names <<< "$SERVER_DNS"; for n in "${names[@]}"; do SAN+="DNS:$n,"; done
  if [[ -n "$SERVER_IPS" ]]; then IFS=',' read -ra ips <<< "$SERVER_IPS"; for i in "${ips[@]}"; do SAN+="IP:$i,"; done; fi
  SAN="${SAN%,}"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$TLS/server.key"
  openssl req -new -key "$TLS/server.key" -subj "/O=$ORG_NAME/CN=${names[0]}" -out "$TLS/server.csr"
  cat > "$TLS/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$SAN
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
  openssl x509 -req -in "$TLS/server.csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -set_serial "$(serial)" \
    -days 397 -sha256 -extfile "$TLS/server.ext" -out "$TLS/server.crt"
  # Caddy sends leaf + CA so the phone can find the CA it pinned in the chain.
  cat "$TLS/server.crt" "$TLS/ca.crt" > "$TLS/server-chain.crt"
  rm -f "$TLS/server.csr" "$TLS/server.ext"
  echo "• Server certificate issued for: $SAN"
fi

# ---------------------------------- laptop test client (for curl tests only)
if [[ ! -f "$TLS/test-client.crt" ]]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$TLS/test-client.key"
  openssl req -new -key "$TLS/test-client.key" -subj "/O=$ORG_NAME/CN=laptop-test-client" -out "$TLS/test-client.csr"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$TLS/client.ext"
  openssl x509 -req -in "$TLS/test-client.csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -set_serial "$(serial)" \
    -days 90 -sha256 -extfile "$TLS/client.ext" -out "$TLS/test-client.crt"
  rm -f "$TLS/test-client.csr" "$TLS/client.ext"
  echo "• Laptop test client certificate issued (curl tests)."
fi

# ------------------------------------------------------------ DB password
if [[ ! -f "$SECRETS/db_password" ]]; then
  openssl rand -base64 33 | tr -d '/+=\n' > "$SECRETS/db_password"
  echo "• Database password generated."
fi
# The file is mounted into containers whose users differ from yours, so it must be readable
# there; the 700 secrets/ folder is what keeps other laptop users out.
chmod 644 "$SECRETS/db_password" "$TLS/ca.key"
chmod 644 "$TLS/ca.crt" "$TLS/server-chain.crt"
chmod 600 "$TLS/server.key" "$TLS/test-client.key"

# ------------------------------------------- pin + enrollment link
PIN_B64=$(openssl x509 -in "$TLS/ca.crt" -pubkey -noout | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256 -binary | openssl base64 -A)
PIN_B64URL=$(printf '%s' "$PIN_B64" | tr '+/' '-_' | tr -d '=')
SERVER_ENC=$(printf '%s' "$SERVER_URL" | sed -e 's/%/%25/g' -e 's/:/%3A/g' -e 's#/#%2F#g')
LINK="securetasks://enroll?v=1&server=${SERVER_ENC}&ca=${PIN_B64URL}"

cat > "$SECRETS/enrollment.txt" <<EOF
server:      $SERVER_URL
ca pin:      sha256/$PIN_B64
link:        $LINK
EOF
chmod 644 "$SECRETS/enrollment.txt"

echo
echo "Company CA pin : sha256/$PIN_B64"
echo "Enrollment link: $LINK"
echo
echo "Open it on the phone (USB):"
echo "  adb shell \"am start -a android.intent.action.VIEW -d '$LINK'\""
if command -v qrencode >/dev/null; then
  echo; echo "Or scan:"; qrencode -t ANSIUTF8 "$LINK"
fi
echo
echo "Next: infra/scripts/dev-up.sh   (builds the server, starts the stack, runs TLS checks)"

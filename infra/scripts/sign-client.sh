#!/usr/bin/env bash
# Milestone-1 stand-in for enrollment: signs the phone's TLS client CSR with the company CA.
# (Milestone 2 replaces this with the server signing CSRs during registration.)
#
#   infra/scripts/sign-client.sh              # pull CSR from phone over adb, sign, push cert back
#   infra/scripts/sign-client.sh some.csr     # sign a local CSR file (no adb), for testing
set -euo pipefail

INFRA="$(cd "$(dirname "$0")/.." && pwd)"
TLS="$INFRA/secrets/tls"
PKG="${PKG:-dev.securetasks.app}"
PHONE_DIR="/sdcard/Android/data/$PKG/files"
OUT="$INFRA/secrets/clients"
DAYS="${DAYS:-90}"

[[ -f "$TLS/ca.key" ]] || { echo "No company CA. Run infra/scripts/install.sh first." >&2; exit 1; }
umask 077; mkdir -p "$OUT"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

if [[ $# -ge 1 ]]; then
  cp "$1" "$WORK/client.csr"; USE_ADB=0
else
  adb pull "$PHONE_DIR/client.csr" "$WORK/client.csr" >/dev/null; USE_ADB=1
fi

# Checks the CSR's self-signature: proves the phone holds the private key.
openssl req -in "$WORK/client.csr" -noout -verify 2>&1 | grep -q "verify OK" \
  || { echo "CSR signature invalid; refusing to sign." >&2; exit 1; }

ALG=$(openssl req -in "$WORK/client.csr" -noout -text | grep -m1 "Public Key Algorithm" | awk -F': ' '{print $2}')
[[ "$ALG" == "id-ecPublicKey" ]] || { echo "Unexpected key type: $ALG" >&2; exit 1; }

SUBJECT=$(openssl req -in "$WORK/client.csr" -noout -subject | sed 's/^subject=//')
CN=$(printf '%s' "$SUBJECT" | sed -n 's/.*CN *= *\([A-Za-z0-9._-]*\).*/\1/p')
[[ -n "$CN" ]] || { echo "CSR has no usable CN" >&2; exit 1; }
echo "Signing CSR for: $SUBJECT"

printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$WORK/client.ext"
# Subject is set by us (CN only), not copied from the CSR, so the phone can't choose extra fields.
openssl x509 -req -in "$WORK/client.csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" \
  -set_serial "0x$(openssl rand -hex 16)" -subj "/CN=$CN" -days "$DAYS" -sha256 \
  -extfile "$WORK/client.ext" -out "$WORK/leaf.crt"
cat "$WORK/leaf.crt" "$TLS/ca.crt" > "$OUT/$CN.crt"
chmod 644 "$OUT/$CN.crt"
echo "Fingerprint (SHA-256): $(openssl x509 -in "$WORK/leaf.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"

if [[ $USE_ADB -eq 1 ]]; then
  adb push "$OUT/$CN.crt" "$PHONE_DIR/client.crt" >/dev/null
  echo "Pushed. In the app tap \"2 · Import signed certificate\"."
else
  echo "Wrote $OUT/$CN.crt"
fi

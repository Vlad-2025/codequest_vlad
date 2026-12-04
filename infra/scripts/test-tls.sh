#!/usr/bin/env bash
# Positive and negative transport checks against https://localhost:8443 (also good demo material).
set -uo pipefail

INFRA="$(cd "$(dirname "$0")/.." && pwd)"
TLS="$INFRA/secrets/tls"
URL="${URL:-https://localhost:8443}"
CA=(--cacert "$TLS/ca.crt")
CLIENT=(--cert "$TLS/test-client.crt" --key "$TLS/test-client.key")
fail=0

pass() { printf '  \e[32mPASS\e[0m %s\n' "$1"; }
bad()  { printf '  \e[31mFAIL\e[0m %s\n' "$1"; fail=1; }

echo "Transport checks against $URL"

# 1. Valid client cert, company CA -> 200 + JSON
body=$(curl -sS -m 10 "${CA[@]}" "${CLIENT[@]}" "$URL/api/v1/health" 2>&1)
[[ "$body" == *'"apiVersion"'* ]] && pass "health with client cert: $body" || bad "health with client cert: $body"

# 2. whoami returns the fingerprint of the cert we presented (Caddy -> API header path works)
want=$(openssl x509 -in "$TLS/test-client.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
who=$(curl -sS -m 10 "${CA[@]}" "${CLIENT[@]}" "$URL/api/v1/whoami" 2>&1)
[[ "$who" == *"$want"* ]] && pass "whoami matches client cert fingerprint" || bad "whoami: $who (want $want)"

# 3. Forged identity header is overwritten by Caddy
who2=$(curl -sS -m 10 "${CA[@]}" "${CLIENT[@]}" -H "X-Client-Cert-Sha256: deadbeef" "$URL/api/v1/whoami" 2>&1)
[[ "$who2" == *"$want"* && "$who2" != *deadbeef* ]] && pass "forged X-Client-Cert-Sha256 ignored" || bad "forged header: $who2"

# 4. No client cert -> refused
if curl -s -m 10 -o /dev/null "${CA[@]}" "$URL/api/v1/health"; then bad "request WITHOUT client cert succeeded"; else pass "no client cert -> refused"; fi

# 5. TLS 1.2 -> refused
if curl -s -m 10 -o /dev/null --tls-max 1.2 "${CA[@]}" "${CLIENT[@]}" "$URL/api/v1/health"; then bad "TLS 1.2 accepted"; else pass "TLS 1.2 -> refused"; fi

# 6. Client that trusts only public CAs -> refuses our server (it's not a public cert)
if curl -s -m 10 -o /dev/null "${CLIENT[@]}" "$URL/api/v1/health"; then bad "public trust store accepted server"; else pass "public CAs don't vouch for this server"; fi

# 7. Plain HTTP on the TLS port -> no API response
if curl -s -m 10 "http://localhost:8443/api/v1/health" | grep -q apiVersion; then bad "plain HTTP served the API"; else pass "plain HTTP -> no API"; fi

# 8. Nothing else listening on the host for db / api
for p in 5432 8080; do
  if (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; then bad "port $p is reachable from the host"; else pass "port $p not published"; fi
done

exit $fail

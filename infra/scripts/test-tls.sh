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

# 4. No client cert: open routes work (new phones must be able to register), identity routes refuse
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" "$URL/api/v1/health")
[[ "$code" == 200 ]] && pass "no client cert -> /health still open (needed to register)" || bad "no client cert /health: HTTP $code"
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" "$URL/api/v1/whoami")
[[ "$code" == 401 ]] && pass "no client cert -> /whoami refused (401)" || bad "no client cert /whoami: HTTP $code"
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" -H "X-Client-Cert-Sha256: $want" "$URL/api/v1/whoami")
[[ "$code" == 401 ]] && pass "no client cert + forged header -> still 401" || bad "forged header without cert: HTTP $code"
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" "$URL/api/v1/me")
[[ "$code" == 401 ]] && pass "no session -> /me refused (401)" || bad "/me without session: HTTP $code"

# 4b. A certificate from ANOTHER CA is rejected during the TLS handshake
tmp=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=intruder" -days 1 \
  -keyout "$tmp/k" -out "$tmp/c" >/dev/null 2>&1
if curl -s -m 10 -o /dev/null "${CA[@]}" --cert "$tmp/c" --key "$tmp/k" "$URL/api/v1/health"; then bad "foreign client cert accepted"; else pass "client cert from another CA -> refused"; fi
rm -rf "$tmp"

# 5. TLS 1.2 -> refused
if curl -s -m 10 -o /dev/null --tls-max 1.2 "${CA[@]}" "${CLIENT[@]}" "$URL/api/v1/health"; then bad "TLS 1.2 accepted"; else pass "TLS 1.2 -> refused"; fi

# 6. Client that trusts only public CAs -> refuses our server (it's not a public cert)
if curl -s -m 10 -o /dev/null "${CLIENT[@]}" "$URL/api/v1/health"; then bad "public trust store accepted server"; else pass "public CAs don't vouch for this server"; fi

# 7. Plain HTTP on the TLS port -> no API response
if curl -s -m 10 "http://localhost:8443/api/v1/health" | grep -q apiVersion; then bad "plain HTTP served the API"; else pass "plain HTTP -> no API"; fi

# 8. Nothing else listening on the host for db / api / the assistant's model
for p in 5432 8080 11434; do
  if (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; then bad "port $p is reachable from the host"; else pass "port $p not published"; fi
done

# 9. Web dashboard: laptop port only, sign-in required, never via the phone port
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" "${CLIENT[@]}" "$URL/dashboard/api/overview")
[[ "$code" == 404 ]] && pass "dashboard not reachable through the phone port (404)" || bad "dashboard via 8443: HTTP $code"
DASH="${DASH:-https://localhost:8444}"
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" "$DASH/dashboard/api/overview")
[[ "$code" == 401 ]] && pass "dashboard data without sign-in -> 401" || bad "dashboard without sign-in: HTTP $code"
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" -H "X-SecureTasks-Listener: 8444" "$URL/dashboard/api/overview")
[[ "$code" == 404 ]] && pass "forged dashboard header on the phone port -> 404" || bad "forged dashboard header: HTTP $code"
code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "${CA[@]}" "$DASH/api/v1/health")
[[ "$code" == 404 ]] && pass "phone API not reachable through the dashboard port (404)" || bad "API via 8444: HTTP $code"

exit $fail

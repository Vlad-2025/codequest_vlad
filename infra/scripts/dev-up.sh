#!/usr/bin/env bash
# Build the server on the host, start the stack, forward the phone's port, run TLS checks.
# Stops early and prints the cause if the server build or the API container is broken.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
INFRA="$ROOT/infra"
LIB="$ROOT/server/build/install/server/lib"
TLS="$INFRA/secrets/tls"

[[ -f "$TLS/server-chain.crt" ]] || { echo "Run infra/scripts/install.sh first." >&2; exit 1; }
[[ -x "$ROOT/gradlew" && -f "$ROOT/gradle/wrapper/gradle-wrapper.jar" ]] || {
  echo "Gradle wrapper missing: put gradlew in $ROOT and gradle-wrapper.jar in $ROOT/gradle/wrapper/" >&2; exit 1; }

# Web dashboard password (random, created once).
if [[ ! -s "$INFRA/secrets/dashboard_password" ]]; then
  (umask 077; openssl rand -base64 24 | tr -d '/+=\n' > "$INFRA/secrets/dashboard_password")
fi

# Files containers read must be readable by their (different) users; secrets/ itself stays 700.
chmod 644 "$INFRA/secrets/dashboard_password" "$INFRA/secrets/db_password" "$TLS/ca.key" "$TLS/ca.crt" "$TLS/server-chain.crt"

# Google's public attestation root certificates (to check phones' Keystore attestations).
mkdir -p "$INFRA/attestation"
if [[ ! -s "$INFRA/attestation/roots.json" ]]; then
  echo "== Downloading Google's attestation roots"
  curl -fsS -m 20 https://android.googleapis.com/attestation/root -o "$INFRA/attestation/roots.json" \
    || echo "   (couldn't download: device checks will report 'no Google roots'; retry with internet)"
fi
chmod 644 "$INFRA/attestation/roots.json" 2>/dev/null || true

echo "== Building server (host Gradle, no Docker build of Kotlin)"
rm -rf "$ROOT/server/build/install"      # no stale jars from earlier builds
(cd "$ROOT" && ./gradlew --quiet :server:installDist)

missing=0
for jar in kotlin-stdlib ktor-server-core postgresql flyway-core logback-classic bcpkix-jdk18on angus-mail; do
  ls "$LIB"/${jar}-*.jar >/dev/null 2>&1 || { echo "  MISSING: ${jar}*.jar"; missing=1; }
done
if [[ $missing -eq 1 ]]; then
  echo
  echo "== The server's runtime classpath is incomplete. Diagnostics:"
  GUH="${GRADLE_USER_HOME:-$HOME/.gradle}"
  echo "-- stdlib settings in $GUH/gradle.properties and ./gradle.properties:"
  grep -n -i stdlib "$GUH/gradle.properties" "$ROOT/gradle.properties" 2>/dev/null || echo "   (none)"
  echo "-- Gradle init scripts (these can exclude dependencies globally):"
  ls -1 "$GUH"/init.d 2>/dev/null || echo "   (none)"; ls -1 "$GUH"/init.gradle* 2>/dev/null || true
  echo "-- Why kotlin-stdlib is or isn't on the runtime classpath:"
  (cd "$ROOT" && ./gradlew -q :server:dependencyInsight --dependency kotlin-stdlib --configuration runtimeClasspath) || true
  echo
  echo "Paste everything from '== The server's runtime classpath' down."
  exit 1
fi
echo "   runtime jars OK ($(ls "$LIB" | wc -l) jars)"

echo "== Starting containers"
cd "$INFRA"
docker compose up -d --build
# Caddy reads its config at start; restart it so Caddyfile edits always take effect.
docker compose restart caddy >/dev/null

if command -v adb >/dev/null && adb get-state >/dev/null 2>&1; then
  adb reverse tcp:8443 tcp:8443 >/dev/null
  echo "== adb reverse: phone localhost:8443 -> laptop localhost:8443"
else
  echo "== No phone on adb; skipped adb reverse (run: adb reverse tcp:8443 tcp:8443)"
fi

echo "== Waiting for the API (up to 90 s)"
up=0
for _ in $(seq 1 45); do
  if curl -sf -o /dev/null --cacert "$TLS/ca.crt" --cert "$TLS/test-client.crt" --key "$TLS/test-client.key" \
       https://localhost:8443/api/v1/health; then up=1; break; fi
  state=$(docker compose ps -a --format '{{.State}}' api 2>/dev/null || true)
  if [[ "$state" == restarting || "$state" == exited ]]; then break; fi
  sleep 2
done

if [[ $up -ne 1 ]]; then
  echo
  echo "== API is not answering (container state: ${state:-unknown}). Last API log lines:"
  docker compose logs --no-log-prefix --tail=40 api
  echo
  echo "Paste everything from '== API is not answering' down."
  exit 1
fi
echo "   API is up."

"$INFRA/scripts/test-tls.sh"

echo
echo "Setup code (one-time, for the first admin in milestone 2):"
echo "  cd infra && docker compose exec api cat /data/setup-code.txt"
echo "Mailpit: http://127.0.0.1:8025"
if docker compose exec -T ollama ollama list 2>/dev/null | awk '{print $1}' | grep -q '^qwen2.5:3b$'; then
  echo "Assistant: qwen2.5:3b ready"
else
  echo "Assistant: model not installed yet. Run once: infra/scripts/ai-setup.sh"
fi
echo "Web dashboard (read-only, this laptop only): https://localhost:8444"
echo "  password: $(cat "$INFRA/secrets/dashboard_password")"
echo "  browser trust: import infra/secrets/tls/ca.crt once as a certificate authority (see README)"

#!/usr/bin/env bash
# Puts the assistant's model (default qwen2.5:3b) into the server's Ollama container.
# If Ollama on this laptop already has the model, its files are copied (no download);
# otherwise the container downloads it (about 2 GB, once).
set -euo pipefail

INFRA="$(cd "$(dirname "$0")/.." && pwd)"
MODEL="${AI_MODEL:-qwen2.5:3b}"
NAME="${MODEL%%:*}"; TAG="${MODEL#*:}"; [[ "$TAG" == "$MODEL" ]] && TAG=latest
cd "$INFRA"

echo "== Starting the model container"
docker compose up -d ollama >/dev/null
for _ in $(seq 1 30); do docker compose exec -T ollama ollama list >/dev/null 2>&1 && break; sleep 1; done

if docker compose exec -T ollama ollama list 2>/dev/null | awk '{print $1}' | grep -qx "$NAME:$TAG"; then
  echo "== $MODEL is already in the container."
else
  copied=0
  for dir in "$HOME/.ollama/models" /usr/share/ollama/.ollama/models /var/lib/ollama/models; do
    manifest="$dir/manifests/registry.ollama.ai/library/$NAME/$TAG"
    if [[ -r "$manifest" ]]; then
      echo "== Found $MODEL in $dir: copying it into the container (no download)"
      docker compose exec -T ollama mkdir -p "/root/.ollama/models/manifests/registry.ollama.ai/library/$NAME" /root/.ollama/models/blobs
      ok=1
      for digest in $(grep -o 'sha256:[0-9a-f]\{64\}' "$manifest" | sort -u); do
        blob="$dir/blobs/${digest/:/-}"
        if [[ -r "$blob" ]]; then
          docker compose cp "$blob" "ollama:/root/.ollama/models/blobs/${digest/:/-}" >/dev/null
        else
          echo "   can't read $blob"; ok=0; break
        fi
      done
      if [[ $ok -eq 1 ]]; then
        docker compose cp "$manifest" "ollama:/root/.ollama/models/manifests/registry.ollama.ai/library/$NAME/$TAG" >/dev/null
        copied=1
      fi
      break
    fi
  done
  if [[ $copied -eq 0 ]]; then
    echo "== Downloading $MODEL into the container (about 2 GB, once)"
    docker compose exec -T ollama ollama pull "$MODEL"
  fi
fi

echo "== Checking"
docker compose exec -T ollama ollama list
echo "== Warming up the model (first answer is slower)"
docker compose exec -T ollama ollama run "$MODEL" "Say OK." >/dev/null 2>&1 || true
echo "Done. In the app: Assistant tab."

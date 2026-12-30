#!/usr/bin/env bash
# Isolated Quarantined Summarizer (secgraph-summarizer v2.1) — Self-Hosted SGLang
# ZERO tools, ZERO verdict authority, dedicated GPU/node taint, ingress ONLY from Enricher.
set -euo pipefail

MODEL_PATH="${MODEL_PATH:-/models/secgraph-summarizer-v2.1}"
SERVED_MODEL_NAME="${SERVED_MODEL_NAME:-secgraph-summarizer-v2.1.1}"
HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-30001}"

exec python3 -m sglang.launch_server \
  --model-path "${MODEL_PATH}" \
  --load-format safetensors \
  --served-model-name "${SERVED_MODEL_NAME}" \
  --host "${HOST}" \
  --port "${PORT}" \
  --tp-size 1 \
  --context-length 16384 \
  --mem-fraction-static 0.70 \
  --grammar-backend xgrammar \
  --enable-metrics \
  --log-level info

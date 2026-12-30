#!/usr/bin/env bash
# Production Self-Hosted SGLang Serving Blueprint for Inkling-2-Mini-SecGraph (v2.1)
# Pre-flight: verify --reasoning-parser, --tool-call-parser, and speculative flags against published model card.
set -euo pipefail

MODEL_PATH="${MODEL_PATH:-/models/inkling-2-mini-secgraph-v2.1}"
SERVED_MODEL_NAME="${SERVED_MODEL_NAME:-inkling-2-mini-secgraph-v2.1}"
HOST="${HOST:-0.0.0.0}"
PORT="${PORT:-30000}"
MEM_FRACTION_STATIC="${MEM_FRACTION_STATIC:-0.85}"
REASONING_PARSER="${REASONING_PARSER:-deepseek-r1}"
TOOL_CALL_PARSER="${TOOL_CALL_PARSER:-qwen25}"

EXTRA_TLS_ARGS=()
if [[ -f "${SPIFFE_CERT_FILE:-/run/spire/certs/svid.pem}" && -f "${SPIFFE_KEY_FILE:-/run/spire/certs/key.pem}" ]]; then
  EXTRA_TLS_ARGS+=(
    --ssl-certfile "${SPIFFE_CERT_FILE:-/run/spire/certs/svid.pem}"
    --ssl-keyfile "${SPIFFE_KEY_FILE:-/run/spire/certs/key.pem}"
  )
fi

exec python3 -m sglang.launch_server \
  --model-path "${MODEL_PATH}" \
  --load-format safetensors \
  --served-model-name "${SERVED_MODEL_NAME}" \
  --host "${HOST}" \
  --port "${PORT}" \
  --tp-size 1 \
  --context-length 262144 \
  --mem-fraction-static "${MEM_FRACTION_STATIC}" \
  --grammar-backend xgrammar \
  --reasoning-parser "${REASONING_PARSER}" \
  --tool-call-parser "${TOOL_CALL_PARSER}" \
  --enable-metrics \
  --log-level info \
  "${EXTRA_TLS_ARGS[@]}"

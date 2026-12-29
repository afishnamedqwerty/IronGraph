#!/usr/bin/env bash
# Unified 3-Layer LPE LLM Agent Encapsulation Onboarding CLI (IronGraph v4)
#
# Supports both enterprise agent execution planes without running any local RBAC server:
#   1. k8s-spire   — Kubernetes containers enrolled via SPIRE Server + CSI Driver (C2 / M3)
#   2. device-tpm  — On-device OS instances enrolled via MDM + TPM 2.0 / Secure Enclave + RFC 9449 DPoP (C3 / M3)
#   3. audit-env   — Zero-ambient-secret Layer 1 hygiene check for containers & developer hosts
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"

usage() {
  cat >&2 <<'EOF'
Usage:
  onboard_agent.sh k8s-spire \
    --tenant TENANT --agent-name NAME --agent-class CLASS --image IMAGE --out-dir DIR \
    [--trust-domain enterprise.internal] [--namespace agents-prod] [--control-plane-ns irongraph-t0] \
    [--service-account SA] [--replicas 2] [--apply]

  onboard_agent.sh device-tpm \
    --tenant TENANT --device-id UUID --upn USER@DOMAIN \
    --mcp-gateway HTTPS_URL --idp-issuer HTTPS_URL --sts-url HTTPS_URL --out-dir DIR \
    [--cert /path/to/mdm_device.pem --dpop-key-handle pkcs11:... | --rehearsal]

  onboard_agent.sh audit-env
EOF
  exit 2
}

[[ $# -ge 1 ]] || usage
MODE="$1"
shift

case "$MODE" in
  audit-env)
    exec python3 "$DIR/enroll_device_tpm.py" audit-env
    ;;
  k8s-spire)
    APPLY=0
    OUT_DIR=""
    FORWARD=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --apply) APPLY=1; shift ;;
        --out-dir) OUT_DIR="${2:-}"; FORWARD+=("$1" "${2:-}"); shift 2 ;;
        *) FORWARD+=("$1"); shift ;;
      esac
    done
    python3 "$DIR/render_k8s_spire.py" "${FORWARD[@]}"
    if [[ "$APPLY" -eq 1 ]]; then
      [[ -n "$OUT_DIR" ]] || { echo "--apply requires --out-dir" >&2; exit 2; }
      kubectl apply -f "$OUT_DIR/agent-m3-encapsulation.yaml"
    fi
    ;;
  device-tpm)
    exec python3 "$DIR/enroll_device_tpm.py" enroll "$@"
    ;;
  *)
    usage
    ;;
esac

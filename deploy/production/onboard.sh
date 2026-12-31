#!/usr/bin/env bash
# Zero-touch enterprise onboarding for IronGraph v5.1 (NIST FIPS 204 ML-DSA-87):
#   1. Validates toolchain & builds locked release binaries (unless --skip-build)
#   2. Generates 12 separated offline ML-DSA-87 keys, conformance packs, & schema-verified trust.json
#   3. Packages & ML-DSA-87-signs the release bundle (`igctl.py package`)
#   4. Installs into PREFIX with full `igctl.py doctor` verification:
#        - ML-DSA-87 manifest signature & SHA-256 verification
#        - 57 ESR v3 kinds + 11 Cedar v4.1 actions + 8 Frontier Ensemble invariants + 4 symbolic theorems
#        - `hybrid check-config` (tenant, conformance digests, key separation, service roles)
#   5. Validates generated systemd service unit (`service.sh check`)
#
# Never stores offline private signing keys inside PREFIX.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PROD="$ROOT/deploy/production"

TENANT=""
PREFIX=""
BOOTSTRAP_DIR=""
AWS_ACCOUNT="123456789012"
SKIP_BUILD=0

usage() {
  cat >&2 <<'EOF'
Usage: onboard.sh --tenant TENANT --prefix PREFIX --bootstrap-dir DIR [--aws-account 123456789012] [--skip-build]

Example:
  bash deploy/production/onboard.sh \
    --tenant prod-acme \
    --prefix /srv/irongraph \
    --bootstrap-dir /secure-bootstrap/prod-acme \
    --aws-account 123456789012
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --tenant) TENANT="${2:-}"; shift 2 ;;
    --prefix) PREFIX="${2:-}"; shift 2 ;;
    --bootstrap-dir) BOOTSTRAP_DIR="${2:-}"; shift 2 ;;
    --aws-account) AWS_ACCOUNT="${2:-}"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$TENANT" && -n "$PREFIX" && -n "$BOOTSTRAP_DIR" ]] || usage
umask 077

echo "==> [1/5] Checking toolchain & release binaries"
if [[ "$SKIP_BUILD" -eq 0 ]]; then
  if [[ ! -x "$ROOT/target/release/irongraph-server" || ! -x "$ROOT/gatehouse/target/release/ig-receiver" ]]; then
    bash "$PROD/build.sh"
  else
    "$ROOT/target/release/irongraph-server" --contracts-dir "$ROOT/contracts" verify-hybrid
    "$ROOT/target/release/irongraph-server" --contracts-dir "$ROOT/contracts" verify-cedar >/dev/null
  fi
else
  [[ -x "$ROOT/target/release/irongraph-server" && -x "$ROOT/gatehouse/target/release/ig-receiver" ]] || {
    echo "Release binaries missing; omit --skip-build or run deploy/production/build.sh first." >&2
    exit 1
  }
fi

echo "==> [2/5] Generating separated offline ML-DSA-87 (FIPS 204) keys, conformance packs, & trust.json"
python3 "$PROD/bootstrap_tenant.py" \
  --tenant "$TENANT" \
  --bootstrap-dir "$BOOTSTRAP_DIR" \
  --prefix "$PREFIX" \
  --aws-account "$AWS_ACCOUNT" >/dev/null

echo "==> [3/5] Packaging & ML-DSA-87-signing release bundle"
RELEASE_BUNDLE="$BOOTSTRAP_DIR/release-bundle"
python3 "$PROD/igctl.py" package \
  --output "$RELEASE_BUNDLE" \
  --signing-key "$BOOTSTRAP_DIR/keys/release.pem"

echo "==> [4/5] Installing into $PREFIX with full cryptographic & policy assurance checks"
python3 "$PROD/igctl.py" install \
  --prefix "$PREFIX" \
  --release "$RELEASE_BUNDLE" \
  --public-key "$BOOTSTRAP_DIR/keys/release.pub.pem" \
  --trust "$BOOTSTRAP_DIR/config/trust.json" \
  --conformance "$BOOTSTRAP_DIR/config/conformance" \
  --integrations "$BOOTSTRAP_DIR/config/integrations.json"

echo "==> [5/5] Validating installation & systemd unit"
bash "$PROD/service.sh" check "$PREFIX"

cat <<EOF

================================================================================
IronGraph v4 Enterprise Onboarding Complete (Shadow Mode Active)
================================================================================
Tenant:            $TENANT
Runtime Prefix:    $PREFIX
Offline Bootstrap: $BOOTSTRAP_DIR  (KEEP PRIVATE KEYS OFF THE RUNTIME HOST!)

Verified:
  - Signed release manifest + SHA-256 verification
  - 55 ESR v3 semantic kinds + 11 Cedar v4.1 actions + 8 Frontier Ensemble invariants
  - 4 Track A symbolic Cedar theorems + tenant trust/conformance/key-separation checks
  - Unprivileged systemd unit validated

Next Enterprise Rollout Steps:
  1. Move $BOOTSTRAP_DIR/keys/*.pem into HSM/KMS or isolated signer hosts.
  2. Start the unprivileged service:
       bash deploy/production/service.sh enable $PREFIX
  3. Place NGINX mTLS ingress in front of 127.0.0.1:8081:
       deploy/production/nginx.conf.example
  4. Enroll Kubernetes agent workloads in SPIRE + mandatory Envoy MCP PEP:
       kubectl apply -f deploy/k8s/irongraph-t0-isolation.yaml
       kubectl apply -f deploy/k8s/agent-m3-encapsulation.yaml
       deploy/envoy/mcp-pep.yaml
  5. Configure & schedule collectors from starter template:
       $BOOTSTRAP_DIR/config/collector-iam.template.json
       python3 deploy/production/providers.py collect <collector.json>
================================================================================
EOF

#!/usr/bin/env bash
# Use --check to validate an existing toolchain without downloads or writes.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $# -gt 1 || ${1:-} != "" && $1 != "--check" ]]; then
    echo 'Usage: setup.sh [--check]' >&2
    exit 2
fi
for tool in cargo rustc python3 openssl; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done
cargo fmt --version
cargo clippy --version
if [[ ${1:-} != "--check" ]]; then
    python3 -m venv .venv
    source .venv/bin/activate
    python3 -m pip install -r causal_factory/requirements.txt cryptography
    cargo fetch --locked
    cargo fetch --manifest-path gatehouse/Cargo.toml --locked
fi
python3 - <<'PY'
import subprocess, sys
import numpy, yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
if sys.version_info < (3,10):
    raise SystemExit("Python 3.10 or later required")
if not subprocess.check_output(["openssl","version"]).startswith(b"OpenSSL 3."):
    raise SystemExit("Use OpenSSL 3.x for the deployment tools")
version = subprocess.check_output(["rustc","--version"]).decode().split()[1]
if tuple(map(int, version.split(".")[:2])) < (1,89):
    raise SystemExit("Use Rust 1.89 or later")
print("Build and rehearsal tools found")
PY

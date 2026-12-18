#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_NET_OFFLINE=true
bash tests/verify_hybrid.sh
bash deploy/production/build.sh
if command -v systemd-analyze >/dev/null; then
    systemd-analyze verify deploy/production/collector.service deploy/production/collector.timer
    export IG_VERIFY_UNITS=1
fi
python3 tests/production.py

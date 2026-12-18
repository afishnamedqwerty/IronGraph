#!/usr/bin/env bash
# Run as the dedicated, unprivileged service account.
set -euo pipefail
if [[ $# -ne 2 || "$1" != "enable" && "$1" != "check" ]]; then
    echo 'Usage: service.sh check|enable PREFIX' >&2
    exit 2
fi
prefix=$(realpath "$2")
base=$(cd "$(dirname "$0")" && pwd)
python3 "$base/igctl.py" doctor --prefix "$prefix"
systemd-analyze verify "$prefix/irongraph.service"
if [[ "$1" == enable ]]; then
    if [[ $(id -u) -eq 0 ]]; then
        echo "Use a dedicated unprivileged user manager." >&2
        exit 1
    fi
    systemctl --user link "$prefix/irongraph.service"
    systemctl --user daemon-reload
    systemctl --user enable --now irongraph.service
    systemctl --user is-active irongraph.service
fi

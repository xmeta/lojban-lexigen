#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# == 1 && "$1" =~ ^[0-9a-f]{64}$ ]] || exit 2
parent=$(readlink /proc/self/ns/net)
exec timeout --kill-after=5 330 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B -S tools/native_runtime_venv_v3.py --native-child "$parent" "$1"

#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# -eq 1 && $1 =~ ^[a-f0-9]{64}$ ]]
parent=$(readlink /proc/self/ns/net)
exec timeout --kill-after=5 165 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -B -S tools/offline_slice_m_replay.py --native-child "$parent" --host-input-sha256 "$1"

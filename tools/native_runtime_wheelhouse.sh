#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# -eq 0 || ( $# -eq 1 && $1 == --self-test ) || ( $# -eq 2 && $1 == --lock-sha256 && $2 =~ ^[0-9a-f]{64}$ ) ]]
parent=$(readlink /proc/self/ns/net)
exec timeout --kill-after=2 30 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B -S tools/native_runtime_wheelhouse.py --native-child "$parent" "$@"

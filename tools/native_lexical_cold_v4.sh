#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# -eq 3 && $1 =~ ^[0-9]+$ && $2 =~ ^[0-9a-f]{64}$ && $3 =~ ^[0-9a-f]{64}$ ]]
parent=$(readlink /proc/self/ns/net)
exec timeout --kill-after=2 24 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -B -S tools/native_lexical_cold_v4.py --native "$parent" "$1" "$2" "$3"

#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# -eq 1 && $1 =~ ^[0-9a-f]{64}$ ]]
parent=$(readlink /proc/self/ns/net)
printf '%s\n' "$parent"
exec timeout --kill-after=2 105 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -B -S tools/native_lexical_resident.py --native "$parent" "$1"

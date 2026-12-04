#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
[[ $# -eq 2 && $1 =~ ^[0-9a-f]{64}$ && $2 =~ ^e2e-i-v[0-9]+$ ]]
exe=.local-slice-i/linux-target-v4/debug/lexigen
[[ $(sha256sum "$exe" | cut -d' ' -f1) == "$1" ]]
sha256sum -c .local-slice-i/source-sha256.txt
[[ ! -e ".local-slice-i/$2" ]]
available=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
[[ "$available" -ge 3145728 ]]
parent=$(readlink /proc/self/ns/net)
timeout 420 unshare -Urn -- env -i HOME="$HOME" PATH=/usr/bin:/bin LANG=C.UTF-8 \
    python3 -B -S tools/offline_slice_i.py --parent-net "$parent" --exe "$exe" \
    --exe-sha256 "$1" --directory ".local-slice-i/$2"

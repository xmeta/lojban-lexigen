#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
[[ $# -eq 2 && $1 =~ ^[0-9a-f]{64}$ && $2 =~ ^e2e-j-v[0-9]+$ ]]
exe=.local-slice-j/linux-target/debug/lexigen
[[ $(sha256sum "$exe" | cut -d' ' -f1) == "$1" ]]
sha256sum -c .local-slice-j/source-sha256.txt
[[ ! -e ".local-slice-j/$2" ]]
[[ $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) -ge 3145728 ]]
parent=$(readlink /proc/self/ns/net)
timeout 600 unshare -Urn -- env -i HOME="$HOME" PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -B -S tools/offline_slice_j.py --parent-net "$parent" --exe "$exe" --exe-sha256 "$1" --directory ".local-slice-j/$2"

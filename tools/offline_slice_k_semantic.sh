#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
[[ ! -e .local-slice-k/semantic-v1 ]]
[[ $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) -ge 3145728 ]]
sha256sum -c .local-slice-j/source-sha256.txt
parent=$(readlink /proc/self/ns/net)
timeout 180 unshare -Urn -- env -i HOME="$HOME" PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -B -S tools/offline_slice_k_semantic.py --parent-net "$parent" --directory .local-slice-k/semantic-v1

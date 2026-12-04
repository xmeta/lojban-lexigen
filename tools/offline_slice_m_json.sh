#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ ! -e .local-slice-m/json-v3 ]]
sha256sum -c .local-slice-j/source-sha256.txt
parent=$(readlink /proc/self/ns/net)
timeout 60 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -B -S tools/offline_slice_m_json.py --parent-net "$parent"

#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ ! -e .local-slice-l/request-v1 ]]
sha256sum -c .local-slice-j/source-sha256.txt
parent=$(readlink /proc/self/ns/net)
timeout 60 unshare -Urn -- env -i HOME="$HOME" PATH=/usr/bin:/bin LANG=C.UTF-8 python3 -B -S tools/offline_slice_l_request.py --parent-net "$parent"

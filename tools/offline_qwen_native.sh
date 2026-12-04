#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
parent=$(readlink /proc/self/ns/net)
exec timeout --kill-after=5 360 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B tools/offline_qwen_native.py --native-child "$parent"

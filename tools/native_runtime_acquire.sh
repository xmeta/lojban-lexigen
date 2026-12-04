#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# -eq 1 && $1 =~ ^[0-9a-f]{64}$ ]]
exec /usr/bin/timeout --kill-after=5 570 /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B -S tools/native_runtime_acquire.py --child "$1"

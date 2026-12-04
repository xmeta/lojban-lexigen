#!/usr/bin/env bash
set -euo pipefail
# The pinned resume module invokes receipt-v2 on the host after child completion.
cd -- "$(dirname -- "$0")/.."
[[ $# == 2 && "$1" =~ ^[0-9a-f]{64}$ && "$2" =~ ^[0-9a-f]{64}$ ]] || exit 2
parent=$(readlink /proc/self/ns/net)
exec /usr/bin/timeout --kill-after=5 255 /usr/bin/unshare -Urn -- /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B -S tools/native_runtime_audit_resume.py --child "$parent" "$1" "$2"

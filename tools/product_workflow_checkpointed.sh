#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# == 1 && "$1" =~ ^[0-9a-f]{64}$ ]] || exit 2
parent=$(readlink /proc/self/ns/net)
[[ "$parent" =~ ^net:\[[0-9]+\]$ ]] || exit 2
printf '%s\n' "$parent"
exec timeout --kill-after=3 780 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B -S tools/product_workflow_checkpointed.py --child "$parent" "$1"

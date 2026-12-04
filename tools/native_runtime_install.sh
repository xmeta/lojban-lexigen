#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# == 3 && "$1" =~ ^(install|infer)$ && "$2" =~ ^[1-9][0-9]{0,2}$ && "$3" =~ ^[0-9a-f]{64}$ ]] || exit 2
parent=$(readlink /proc/self/ns/net)
exec timeout --kill-after=5 900 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B -S tools/native_runtime_install.py --native-child "$1" "$2" "$parent" "$3"

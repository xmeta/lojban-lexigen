#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# == 3 && "$1" =~ ^[1-9][0-9]{0,2}$ && "$2" =~ ^(inspect|resolve)$ && "$3" =~ ^[0-9a-f]{64}$ ]]
parent=$(readlink /proc/self/ns/net)
printf '%s\n' "$parent"
exec /usr/bin/timeout --kill-after=5 960 /usr/bin/unshare -Urn -- /usr/bin/env -i PATH=/usr/bin:/bin LANG=C.UTF-8 /usr/bin/python3 -B -S tools/product_user_query.py --child "$1" "$2" "$parent" "$3"

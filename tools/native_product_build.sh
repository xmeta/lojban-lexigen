#!/usr/bin/env bash
# Only the explicit, admitted Windows host launcher may start this child.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $# -eq 1 && $1 =~ ^[0-9a-f]{64}$ ]]
parent=$(readlink /proc/self/ns/net)
toolchain="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin"
printf '%s\n' "$parent"
exec timeout --kill-after=5 420 unshare -Urn -- env -i PATH=/usr/bin:/bin LANG=C.UTF-8 PRODUCT_TOOLCHAIN_BIN="$toolchain" python3 -B -S tools/native_product_build.py --native "$parent" "$1"

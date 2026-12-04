#!/usr/bin/env bash
# Native Linux only. Build a pinned local source copy in a fresh target.
# The outer caller must check host CPU, RAM, disk and GPU headroom first.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
work="$root/.local-slice-i"
source_dir="$work/build-source"
if [[ ${1:-} == --inner ]]; then
    parent=${2:?missing parent namespace}
    child=$(readlink /proc/self/ns/net)
    printf 'namespace parent=%s child=%s\n' "$parent" "$child"
    [[ "$parent" == net:\[*\] && "$parent" != "$child" ]]
    # sysfs may still reflect the mount namespace's original network devices.
    python3 -c 'import socket; from pathlib import Path; assert sorted(n for _, n in socket.if_nameindex()) == ["lo"]; assert not [x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")]'
    printf 'parent=%s child=%s interfaces=lo ipv4_routes=0\n' "$parent" "$child"
    export CARGO_HOME="$work/cargo-linux-home"
    export CARGO_TARGET_DIR="$work/linux-target-v4"
    export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
    cd "$source_dir"
    sha256sum -c ../source-sha256.txt
    rustc --version
    cargo --version
    cargo fmt --all -- --check
    cargo test --locked --offline
    cargo clippy --locked --offline --all-targets -- -D warnings
    cargo build --locked --offline
    sha256sum -c ../source-sha256.txt
    sha256sum ../linux-target-v4/debug/lexigen
    exit 0
fi
[[ $# -eq 0 ]]
[[ -d "$source_dir" && -d "$work/cargo-linux-home" && -f "$work/source-sha256.txt" ]]
[[ ! -e "$work/linux-target-v4" ]]
available=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
[[ "$available" -ge 3145728 ]]
(cd "$root" && sha256sum -c "$work/source-sha256.txt")
(cd "$source_dir" && sha256sum -c ../source-sha256.txt)
mkdir "$work/linux-target-v4"
parent=$(readlink /proc/self/ns/net)
# No Windows executable lookup through PATH. Namespace isolation is limited
# to these native commands; it is not a proof for all WSL interop facilities.
timeout 420 unshare -Urn -- env -i HOME="$HOME" PATH="$HOME/.cargo/bin:/usr/bin:/bin" \
    LANG=C.UTF-8 bash "$root/tools/offline_slice_i_build.sh" --inner "$parent"

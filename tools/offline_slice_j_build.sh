#!/usr/bin/env bash
# Native Linux; caller checks host CPU/RAM/GPU/disk before invoking.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
work="$root/.local-slice-j"
source_dir="$work/build-source"
if [[ ${1:-} == --inner ]]; then
    parent=${2:?missing parent namespace}
    child=$(readlink /proc/self/ns/net)
    [[ "$parent" == net:\[*\] && "$parent" != "$child" ]]
    python3 -B -S -c 'import socket; from pathlib import Path; assert sorted(n for _, n in socket.if_nameindex()) == ["lo"]; assert not [x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")]'
    printf 'parent=%s child=%s interfaces=lo ipv4_routes=0\n' "$parent" "$child"
    export CARGO_HOME="$work/cargo-linux-home" CARGO_TARGET_DIR="$work/linux-target"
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
    sha256sum ../linux-target/debug/lexigen
    exit 0
fi
[[ $# -eq 0 && ! -e "$work" ]]
[[ $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) -ge 3145728 ]]
[[ $(df -PB1 "$root" | awk 'END {print $4}') -ge 3221225472 ]]
mkdir "$work" "$source_dir"
cp -a "$root/Cargo.toml" "$root/Cargo.lock" "$root/src" "$root/tests" "$source_dir/"
cp -a "$root/.local-slice-i/cargo-linux-home" "$work/cargo-linux-home"
(cd "$source_dir"; find Cargo.toml Cargo.lock src tests -type f -print0 | sort -z | xargs -0 sha256sum > ../source-sha256.txt)
(cd "$root"; sha256sum -c "$work/source-sha256.txt")
mkdir "$work/linux-target"
parent=$(readlink /proc/self/ns/net)
timeout 420 unshare -Urn -- env -i HOME="$HOME" PATH="$HOME/.cargo/bin:/usr/bin:/bin" LANG=C.UTF-8 bash "$root/tools/offline_slice_j_build.sh" --inner "$parent" > "$work/build.log" 2>&1
sha256sum "$work/source-sha256.txt" "$work/build.log" "$work/linux-target/debug/lexigen"
cat "$work/build.log"

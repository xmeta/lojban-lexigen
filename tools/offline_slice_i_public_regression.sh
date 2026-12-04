#!/usr/bin/env bash
# Re-run the amended public evaluation path, not model inference or private test.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
if [[ ${1:-} == --inner ]]; then
    parent=${2:?missing parent namespace}
    child=$(readlink /proc/self/ns/net)
    [[ "$parent" == net:\[*\] && "$parent" != "$child" ]]
    python3 -B -S -c 'import socket; from pathlib import Path; assert sorted(n for _,n in socket.if_nameindex()) == ["lo"]; assert not [x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")]'
    printf 'parent=%s child=%s interfaces=lo ipv4_routes=0\n' "$parent" "$child"
    files=(tools/public_evaluation_result.py tools/public_evaluation_workflow.py tools/grouped_metric_reference.py tools/dev_evaluation.py tools/curation_workflow.py docs/EVALUATION_PROTOCOL.md)
    before=$(sha256sum "${files[@]}")
    printf '%s\n' "$before"
    for file in "${files[@]:0:5}"; do
        printf 'self-test %s\n' "$file"
        python3 -B -S "$file" --self-test
    done
    [[ $(sha256sum "${files[@]}") == "$before" ]]
    printf 'synthetic_only=true formal_gate=false freeze_allowed=false\n'
    exit 0
fi
[[ $# -eq 1 && $1 =~ ^public-regression-v[0-9]+$ ]]
work="$root/.local-slice-i/$1"
[[ ! -e "$work" ]]
mkdir "$work"
parent=$(readlink /proc/self/ns/net)
timeout 90 unshare -Urn -- env -i HOME="$HOME" PATH=/usr/bin:/bin LANG=C.UTF-8 \
    bash "$root/tools/offline_slice_i_public_regression.sh" --inner "$parent" >"$work/result.log" 2>&1
sha256sum "$work/result.log"
cat "$work/result.log"

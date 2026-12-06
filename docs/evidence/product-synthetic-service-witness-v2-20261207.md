# Fixed synthetic service-internal witness v2 (2026-12-07 JST)

Base: `afe55e243a0c77316f37c35a8c6c90b3027dbecb` (merged #113). Scope: fixed public synthetic fixture only. No production authorization, external identity, protected assets, real model execution or actual dictionary use.

## Source pins

| Path | Git blob SHA1 | SHA256 |
|---|---|---|
| tools/product_synthetic_service_witness_v2.py | 78abf44d2452ea8a86249f166575d3daab84cc2c | 5e0de8b18c58f43570bf315ac0cddacd0ba331eb73d1c0dc4b1d3a05761d9bb6 |
| tools/run_product_synthetic_operation_boundary_v7.py | 609dcca73509fd4cc89993a2976d67ec900749d9 | 90f78447315801eaecf78465c91cce0e82d6bb1c6deb5f91adc459d505592de9 |
| tools/test_product_synthetic_service_witness_v2.py | e0999876a7fb1f4dead923b491701f8f86e7c975 | e145ce4c2380504fdf36fd11813326c5af08ea459109e7dabdfc0edddae1037d |

## Boundary

- v7 preserves the v6 parent witness and independently captures all direct fixed files before dispatch. The new custodian inherits frozen v4 create/read/capsule behavior; apply requires canonical command AND full witness bundle with distinct digests.
- A new pinned harness and service subprocess receive captured source bytes through private pipes. The service checks the full independent witness using the actual v1 recomputation before attaching the synthetic transaction DB. Exact response, command, operation, revision and manifest binding are checked.
- Within frozen v2's BEGIN IMMEDIATE, a private-module census hook first validates the actual v3 journal and compares the exact live history/current bytes to the supplied proof before mutation. The frozen transaction, checkpoint, postcondition, FTS and rollback code remain unchanged.
- Service success includes an explicit witness verification observation and both bundle and command hashes; the harness and owner check these. No caller-supplied DB path or owner exposed through the fixed CLI.
- Parent witness alone cannot authenticate the origin of a fully coherent synthetic false history; the service rejects it by comparing actual state. This does not prove external authorization or hostile same-user OS protection. Legacy direct entrypoints remain physically accessible.

## Windows observations

Standalone v7 CLI lifecycle exit 0: 71.123 s; adopt/edit/revoke revisions 1/2/3, service witness verified on each, exact lookup absent after revoke.

`python -I -B -S tools/test_product_synthetic_service_witness_v2.py`: original 3 tests passed in 144.416 s. The subsequently added fourth test was run separately (24.266 s, OK). No claim that the final four-test file has already been run as a single local suite; hosted CI runs that suite.

1. Actual CLI lifecycle, G0 blocked, all formal flags false.
2. Direct owner missing-proof rejection; resealed missing-root tampering rejected; fully coherent false history (including rebuilt approval/packet/G0/action/runtime/command digests) passes metadata witness but actual service rejects with service_witness_live_state; live state unchanged.
3. Actual after-FTS service exit before commit leaves no history or live word; harness ACK loss after commit leaves one observed revision; replay rejected without a second mutation. Unknown outcomes remain unknown until live owner observation.
4. Actual v7 custodian subprocess commits then exits (77), with no key/capability transferred. Four recovery calls (observations, forged key/MAC/path, duplicate JSON, empty input) reject; owned DB and marker identity, mtime, hashes and directory census remain unchanged. Refusal is not durable recovery.

No previous pinned source changed; CI adds one stdlib-only verification step. G0 remains 0/8, wheel archive/execution/redistribution 0/35, ONNXRuntime root absent, gold_set_count=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. This work is not formal quality acceptance or deployment enforcement. No real dictionary/model payload, private Rust, independent test144, wheel payload, new dependencies, local Cargo, inference, benchmark or rights contact used.


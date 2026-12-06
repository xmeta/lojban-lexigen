# G0/v0.1 — bounded public synthetic workflow, custodian, stage and partial closure (2026-12-06)

Base main: `3458b930a76e57ceedb91f0014adee37045c528e`, tree `67d582e9efcbd77367e236ae57b1e47d83954e5d`. PR #101 independent review 6210906587; main push run 47655424484, job 146100621576, success 147 steps, intentional rights-gate skip 1, failure 0. New PR review/CI/merge are not asserted by this document.

## Added source pins

| Path under tools/ | Git blob | SHA256 |
|---|---|---|
| run_product_v2_synthetic_workflow.py | `89519f278eba2377cae9abbe3f4fe27c4d061f7b` | `dcaf4ffdeb77ccfafb5a28c6dccfa7b9702144fb7d1ff221d54571727c4269ae` |
| test_product_v2_synthetic_workflow.py | `bf8f5d25dae834852ad97804358575117937e4b0` | `043e030f1a0864652f78b9e9a02ef02acd22e03967ccda38286685ef455540d3` |
| product_synthetic_custodian_restart_probe_v4.py | `610079cdfe5615028eeef4d7ca75c2307a52a5b3` | `ded6a133313ed959ca6ce0fcd6f9223b96059a5a8c6cdb21cbcbc76fa5bd0de3` |
| test_product_synthetic_custodian_restart_probe_v4.py | `9a1af9b8ef98e91e6890c9c406b3a1acb0279b5f` | `0a7903c1405abcf6a55cd262b5210e8cc94d8d123cee72a7d446680c04e24b62` |
| build_product_synthetic_stage_v2.py | `d4b0fed9d8cfcbac8f4ea3d2658d0cd4e91bc33d` | `18713d1152234ae5cb2b8eab85ec0086c99288e56a464c5561cf58ed1c3cd41b` |
| product_synthetic_stage_launcher_v2.py | `a4e24c11a06dbb6748607640c19416ab22c5ca52` | `4fa80a0af606f00989019ddfb41b582ae68d4431c6f21171efdcae768119edf2` |
| test_product_synthetic_stage_v2.py | `072ca509e71216a1e8a4a2fb6720843ba8b169e0` | `d7589b1c1d221c5f8a0b059fd24ea5c7f0a947ea4ef04214bbf61a5dd19ee09f` |
| g0_partial_selected_closure_semantics.py | `e50b595ac5019295ffd2ba46d3f1cbd1e2a21a43` | `61b8b1945a73963123272d9fd5cd044963b033fd10bce0745129f743e4796674` |
| test_g0_partial_selected_closure_semantics.py | `fa2d7f4946a47f83d439bbcdaeb478db7e6d6dc4` | `5fc4a983726440604dbaa5332be777f357b781737c64ec6ec425d9157739231b` |

## Executed local observations and verification contract

- Fixed Japanese public-synthetic CLI initial 8/8 tests passed before partial validator integration (185.965 s, Windows). Final source adds an actual admission subprocess test; its exact run is to be recorded from final tests/CI, not inferred from earlier results.
- Independent fixture custodian v4 7/7 passed (18.527 s): separate freshly spawned harness/service, in-memory lease rotation and externally observed prefix, stale/cross-custodian/revoked capsule refusal, commit/ack loss and restart recovery. Custodian must survive. No durable external root, custodian-loss recovery, power-loss certification, detection of unobserved rollback or hostile same-user isolation.
- Stage v2 6/6 passed (6.249 s): exact three-file allowlist, inert pinned transaction source, fixed launcher and manifest, no old direct/import aliases within stage, genuine SQLite adoption/edit/revoke and exact lookup, modified/extra/missing/hardlink/environment rejection. Deterministic manifest SHA256 `1c1a1011367eb2ef493ff1a91e4a1d572d976e63cd15ecce4638107707855c6b`. This is a transaction-only synthetic smoke stage, not a packaged full product, not global OS enforcement, and not distribution authorization.
- Partial selected closure validator 8/8 passed (1.865 s). Fixed Bekko receipt: 34 supplied nodes, 706 marker declarations (43 active version checks, 663 inactive), 29 dormant extra constraints, 5 dormant prerelease constraints, missing fixed onnxruntime, missing selected onnxruntime and psutil, 24 reachable and 10 unreachable. Actual fixed prior semantic primitives verify supplied metadata even after full validator rejects missing roots. New workflow/admission wrapper requires this partial check as well as prior official checks; no partial result is executable. Not a solver, actual install, native link, complete closure, or rights proof.
- Fixed Japanese workflow: actual historical receipt verification from simulated prior captures, fixed existing candidates, explicit complete dismissal and selected candidate, separate fresh consent and execute, real new disposable SQLite service and history/FTS exact lookup, independent process recreation. Historical fixture DB and new service DB are distinct; no real dictionary lookup, free query inference, legitimate morphology/meaning/argument-structure verification, true user identity, or real approved-word DB. Known old repository Python/Rust direct paths remain reachable; staged smoke only excludes them from its own artifact. No general process sandbox.
- Entrypoints: `python -I -B -S tools/run_product_v2_synthetic_workflow.py synthetic-demo`; `... admission --bundle-sha256 PIN` reads only bounded stdin, always denies (exit 2). Separate self-test and CI steps retain prior fixed pins.

## G0

Fixed residual ledger blob `8f6b753a357ff41afa156a68508bbaf4e5143999` unchanged. All 8 gates blocked; gold_set_count=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false; execution and redistribution 0/35, no real artifacts or actual inference or formal evaluation. No protected payload access, dependency download or local Cargo build. No legal permission asserted. See existing residual ledger for gate-specific blockers. #1 and #65 remain OPEN.

Final integration local attempt: 8/9 passed, including actual partial admission. Windows malformed CLI rejection emitted before UTF-8 setup, causing one decoding error. Fixed ordering and rerun required; no success inferred.

Initial PR CI failed at source pin verification (v4 digest transcription omitted two hex characters); corrected using recomputed all-nine local hashes, with new exact-head review/CI required.

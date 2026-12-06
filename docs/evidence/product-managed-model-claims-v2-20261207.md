# Managed model claim intake and competing synthetic proofs

Base d054847d2f8af6a66e17089b051a1c2219bfde9e (#115 merged). Fixed prior source bytes unchanged. Public metadata and owned synthetic fixtures only.

| Path | Git blob | SHA256 |
|---|---|---|
| tools/product_external_model_claim_intake_v1.py | 439a51956b85b31ea0b150a01938a2b9a394e05f | 0a0bd0162cfceb00c75c3d8ea3d5d2a2cce780fbe92eeb9c73eff5c0f2f6390a |
| tools/test_product_external_model_claim_intake_v1.py | b992cc30dfc3cae0c33976e1481c4cb45707f739 | b814eb194f441d3f7a6587d9b5f81ad0d9839fec38131ee487c145aa6d19d4cf |
| tools/run_product_managed_entry_v2.py | 2c8f47f4fca85adc72f5682a80ae30a990abdeef | c67b107f313051d1735cabab8323919aeaa5d401aec0214d18851b1f49c30cff |
| tools/test_product_managed_entry_v2.py | 7e3b6da4f339f1852ab13cade6bbd5603f31dc1b | b4280914b44c3397ca1a560d5df19c649067f40f208ead13d02f05bd4d2b30cf |
| tools/test_product_synthetic_competing_proofs_v1.py | 643026a6b42889ac95feed22b56ff3db28bb3b8a | a63cc3d0614bbbb1ecfaac5c856719bb1413d87f0cf057d67ccfc7c8b3e45db7 |

## Executable model claim route
`python -I -B -S tools/run_product_managed_entry_v2.py model-claim BUNDLE_SHA256 EXPECTED_REQUEST_SHA256 EXPECTED_MANIFEST_SHA256` accepts a bounded canonical metadata bundle from stdin. V2 captures pinned v1 and model intake before compile, uses v1's fixed capsule capture/materialization and target boot, verifies response commitments and flags, rechecks before and after execution. Its inspect reports 165 sources for the model capsule and 9 managed routes. Other routes are delegated to the byte-identical v1 CLI, retaining its admission and actual v7 service checks. No arbitrary route, callback, DB path, payload or caller trust key.

The model intake verifies exact request and manifest via actual G0 v3, fixed Qwen/0.6b and Bekko/a8m selection metadata via actual model rights validator, one execute and one redistribute claim for each configured file. Actual fixed generation and known-root embedding dependency receipts and wheel-rights projection are reconstructed and bound to the manifest. Qwen 8 files / 16 claims / 34 wheels; Bekko 2 files / 4 claims / 25 wheels. Claim decision labels remain unauthenticated; conversion lineage unknown; ONNXRuntime absent, unknown transitive closure. This is metadata consistency, not artifact contents, installed closure, rights, signature or actual execution. Correctly structured input returns BLOCKED, malformed REJECTED; managed exit 2 in both cases. V2 is not OS isolation or global legacy-route enforcement; no production distribution.

## Actual Windows tests
- Model claim 5/5, 17.625 s, exit 0. API/CLI, repinned wrong file/selection/purpose/profile/claimant/kind/census, request/manifest and source tamper. No payload.
- Managed v2 2/2, 41.263 s, exit 0. Actual delegated prepare-external proof drives model claim route; valid metadata denied, coherently repinned wrong file rejected. Inspect, route/DB argument denial, exact existing word priority via delegated v1 review with no mutation.
- Competing proofs 2/2, 130.983 s, exit 0. Distinct edits against live revision 1, distinct nonce/packet/approval/action/runtime/candidate digests. Both actual parent witnesses accept. Shared custodian concurrent requests produce one commit and one service_witness_live_state rejection, retries both rejected. Live revision 2 and row counts commands/history/senses/evidence/FTS 2/2/1/1/1, winner-only FTS, integrity_check ok, foreign_key_check empty, rows unchanged after retries. Actual journal authorization/history/FTS tamper denied with journal_permit_binding/history_command_binding/fts_exact_binding, no further writes; test-only restore verified.

The competing test uses a known pre-service observation stop and trusted test-only session reset to construct two separate proofs. No production recovery or retry path; shared owner RLock serializes service launches, not overlapping database writes or multi-owner concurrency. Historical v7 loss/ACK/rollback tests remain fixed. No old source changes.

All G0 gates remain BLOCKED 0/8; wheel archive/execute/redistribute 0/35; gold=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. No protected assets, downloads, actual inference, benchmarks, independent test144, Cargo builds, license decision or rights contact. Hosted CI and independent review verified separately.

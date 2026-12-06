# Joint operation proof, external dependency claims and managed v5

Exact base: 63891dda021723ae16fe859f0338d3e689675cbe (#118 merge). All previous pinned sources unchanged. No actual assets, acquisition, execution or authorization.

| Path | Git blob SHA1 | SHA256 |
|---|---|---|
| tools/product_external_dependency_claim_intake_v1.py | 54a959c3b6f7944b3125a716030231ab4a4ed4b7 | 4f5caf5f37d90d0cc1858277daa7af7828334c0d467e0c5c73aafd6f74fb2dd1 |
| tools/test_product_external_dependency_claim_intake_v1.py | 593c44f6796e3d2508894c986d2fbc092448e756 | e20e424fac0ca6f8e3af964f37323d98d2ce884abef44d21d3c41bd626fafdda |
| tools/product_joint_external_request_v1.py | 23c0a76d1a4347bb4a126ea8e4092a2a1b1d4b7b | 1402c760b1671df6e4933dabef361614df40d4df5fd578e2ed9efe32829c22ac |
| tools/run_product_managed_entry_v5.py | ff8f3ef6decd8cb549cc58c1ad8ec8828dccfc7a | e10f4efa9c3b730f0a4c235bcb0cfa63e0e79228b4839399cae13eb294432037 |
| tools/test_product_joint_external_request_v1.py | f24bbe7351b36154975756b92d17adf579335456 | 3f1e185c19eb5cb0ff5e6fd81f530559e0f20417bad355c2ad5096535b73c6f3 |

## External dependency metadata semantics

The worker's exact two new files were reused without byte changes. Actual fixed G0 v3.validate, #95 full selected semantics and #110 partial known-root semantics validate the provided external-claim target and receipt; independently reconstructed fixed projections match exactly except evidence_kind. Preserve historical target/receipt encoding. Qwen generation: 34 nodes, 706 marker checks, 43 active version checks. Bekko embedding: 25 nodes, 339 marker checks, 25 active version checks, psutil reachable, onnxruntime absent, unknown ONNX transitive closure, unreachable supplied nodes zero. Only those fixed profiles/targets/known nodes, not a general PEP 440/508 solver or actual installation. Selected dependency metadata, real wheel archive/rights, native/link, SBOM, target/runtime, crypto and formal acceptance are independent; all actual authority false.

## Joint request contract

The new module captures the exact four prior validators before compile. The actual fixed authorization request projection and independent v7 witness verify the synthetic proof, including stage, receipt, candidate, packet, revision, prior history, approval, command and G0. All three external asset bundles must include byte-equal G0 request/manifest from that proof. Actual model, dictionary and dependency intakes independently recompute their semantics and retain all denial flags; model/dependency fixed receipt identities and node/missing-root census are cross-checked. A separately valid dependency claim with a different packet cannot attach to this proof. Separate expected proof, comparison, selection and joint request digests are caller commitments only; origin not independently authenticated.

The new proposed signature subject has distinct domain org.lojban-lexigen.joint-external-operation-assets.v1 and audience lojban-lexigen:joint-operation-assets:v1. It commits the complete evidence bundle, exact prior request/proof/command/nonce/packet/approval/action/candidate/revision/runtime/G0, all three asset bundle hashes, dictionary comparison/selection hashes and fixed validator identities. Intake recomputes the entire subject, rejecting repinned mismatches and old domain. Strict envelope schema checks issuer/key identifier, bounded time interval <=300 seconds, canonical 64-byte Ed25519 signature encoding only. No actual signature verification, issuer/key registry, trusted clock, revocation check, persistent replay ledger, live service authentication or trust root. Nothing is signed here. Valid structure is never authorization; every output BLOCKED or REJECTED. The joint validator never opens a live service DB, invokes mutation or provides resumable operation; witness uses its fixed synthetic in-memory index only. Repeated consistent claims remain denied, not durable replay prevention.

## Managed entry v5

Three new routes, old v4 delegated unchanged:
- `dependency-claim BUNDLE G0_REQUEST G0_MANIFEST`
- `prepare-joint-external BUNDLE PROOF COMPARISON SELECTION`
- `joint-external-authorization BUNDLE PROOF COMPARISON SELECTION JOINT_REQUEST`

Use `python -I -B -S tools/run_product_managed_entry_v5.py ROUTE ...`; bounded canonical JSON stdin. Direct module supports `prepare` and `intake` with corresponding named pin flags. Fixed new source-only capsule inspect: 169 sources / 3,131,597 bytes / 15 routes, binaries and actual payloads zero. Source and capsule recapture before/after child, strict response denial and pin/phase checks. Legacy sources physically reachable; no OS-wide restriction, hostile same-user or formal distribution claim.

## Actual Windows validation

- External dependency worker: 5/5 PASS, 31.100 s, exit 0 (worker's actual retained log, session82422). API/CLI and repinned semantic negatives: wrong target, edge, marker, version, identity, unsupported direct reference, evidence kind, duplicates, missing psutil, invented ONNX, unreachable nodes, order, operation/source pins.
- Joint edit and managed routes: 4/4 PASS, 98.336 s, exit 0. Actual edit preparation following explicitly consented initial synthetic adoption, target DB unchanged. Actual joint prepare/API and managed prepare/intake, separate subject, all three assets, wrong operation and separately valid same-operation different-packet claim rejected, resealed wrong subject and prior domain rejected, dependency route, closed grammar, pre-execution swapped source and duplicate JSON rejected.
- Additional targeted post-capture/actual offline test: 1/1 PASS, 77.322 s. Altered a dependency validator only in a fresh owned temporary capsule after exact capture/compile; final source recapture rejected. Actual isolated CLI-style witness installed offline audit hook; socket construction (no connection, fetch, or external traffic) rejected by PermissionError.
- Additional actual adopt/revoke test: 1/1 PASS, 108.838 s. Adopt request prepared without service DB; revoke after explicitly consented synthetic setup adoption, target DB bytes unchanged. Actual joint API and managed external intake, exact revisions 0/1, nonce and manifest, no authority. All three operations now exercised.
- Initial joint suite 3/4: test fixture Python aliasing changed the proof when intending to change only a nested claim, triggering proof commitment rather than expected cross-operation refusal. Corrected test fixture by canonical serialization/deserialization; added separately valid same-action different-packet negative. Corrected 4/4 passed. Added two targeted tests afterwards. Do not represent these split Windows runs as a single final 6-test suite run; mandatory hosted CI will execute the complete final file. No prior fixed source edits.

Remaining all eight G0 gates BLOCKED. Gold=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. Actual rights, payloads, independent origin, actual native linkage/SBOM/runtime/quality, external signature trust, service recovery and production admission remain unestablished. No protected data, dependency download, Cargo, inference, benchmark, test144, rights contact or user process stop. Independent review and mandatory CI required.

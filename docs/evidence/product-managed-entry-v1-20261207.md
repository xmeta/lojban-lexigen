# Managed public synthetic entry, external authorization intake, prospective G0 assets (v1)

Base: 5be864bb79df73789e7846c09f62c2f1ff1af990. New versioned sources only; frozen v1-v7 remain byte-identical.

## Exact source pins
| Path | Git blob SHA1 | SHA256 |
|---|---|---|
| tools/product_external_operation_authorization_intake_v1.py | 6e93b22c035622e901f8198b7f506e8e667b5abd | 2038059eca7d1aa2b3aba1e5724e7081403f2abc624f60ccde05c7d2f5aa4070 |
| tools/test_product_external_operation_authorization_intake_v1.py | d9ffc7b18726b0694e20c40217421aa48eacaea8 | b4c8505a12d520dbb24c411677c1db0b0d4e0fe188f57151dbddefdda0e1bc7e |
| tools/product_g0_asset_intake_v1.py | 4db826258cff434dda0684f1eabd7d05193d98e1 | dfc2208e4cb492bcadd563c91298926353a5696f29cfe3c7ed2114fdaff9c8b1 |
| tools/product_external_request_prepare_v1.py | 6aad36e6a8fcc93c435848012c36a6ece20d380a | 4368b3a1c6622aa3cd66164f1498b999d40d6b5e8fab915d549a129b150734fa |
| tools/run_product_managed_entry_v1.py | 1d483ecf7540d54c1d680de5bed0b8ed80f71a0a | 6921776f225dfb49c5aeef19c06f44b7393b884be7b9f02d6abdd442b762c653 |
| tools/test_product_managed_entry_v1.py | 514665336bd4bf26e665d6fa5c607a74325db0f9 | 26d5f4386a1a7a965a413eb4875f859ae11132f6fd8f22a5401d76c49751487b |
| docs/evidence/product-managed-source-capsule-v1-20261207.json | 25ba72e431d3038472320ebc4a20f5df4be2778c | 56fa669dd2c793a773057e656e7490c24dc46b9e1e1e2e072c4c6cb2fb611b71 |

The frozen manifest includes 161 public source/evidence files (3,049,223 bytes).
The launcher additionally pins three new modules: 164 files, 3,073,725 bytes.
All inherited bytes are checked against the manifest, with a hash reference chain from v7.
This is a bounded source-only capsule, not a license grant or packaged production distribution.

## Executable routes
Use `python -I -B -S tools/run_product_managed_entry_v1.py` followed by exactly one route:
- `inspect`: capture and inspect fresh temporary source capsule, no child dispatch.
- `review`: exact pinned v7 review-adopt, actual fixed synthetic SQLite service.
- `recover`: exact pinned v7 recovery denial.
- `prepare-external`: actual v7 candidate review, selection, separate consent and execution-intent confirmation; prepare an adopt proof/request, independent witness; emit proof and request, no service or DB.
- `external-authorization BUNDLE_SHA256 EXPECTED_PROOF_SHA256`: canonical proof, request and detached-signature-envelope input on stdin. Recompute actual witness. Structural Ed25519 (64-byte opaque signature), issuer/key labels, domain/audience, interval and request digest are checked. Always BLOCKED on consistent metadata; malformed or mismatched input REJECTED.
- `asset-intake BUNDLE_SHA256 EXPECTED_REQUEST_SHA256`: canonical schema v1, request and manifest, 15 explicit asset/evidence roles. Actual G0 v3 recomputation and known-root semantic validation. Each role may be absent or an unverified metadata commitment; all artifact/rights/execute/redistribution/quality flags remain false. Unknown role/verified claim rejected.
- `g0 REQUEST_SHA256` and `dictionary-claim BUNDLE_SHA256`: actual frozen G0 v3 denial routes.

Managed denial routes return 2 even on malformed input (underlying intake CLI returns 1 for REJECTED).
All managed dispatch targets are closed; no arbitrary file, callback or DB path.
The launcher captures all fixed files before dispatch, materializes only those bytes into a fresh temporary directory, checks the entire directory census and hashes before launch, boots the pinned target with captured bytes and isolated Python, and checks capsule and repository sources again after return. A postlaunch failure cannot prove rollback; outcome is unknown. Interactive review output is streamed.
Legacy Python/shell/Rust and direct service entrypoints remain physically reachable to a local developer. Many legacy source files are required as pinned evidence, and the capsule does not prevent direct invocation or hostile same-user modification. No OS sandbox, globally enforced admission, actual executable distribution or independent trust origin is claimed.

## External request and G0 boundaries
The preparation route is adopt-only, no persistent pending request, no service execution or new DB. It uses real v7 proof construction and independent witness, not a test hook. The synthetic execution route is separate and still uses actual v7 parent and service proof recomputation and live state checks in BEGIN IMMEDIATE. External intake is denial-only, not a real external authorization gate in v7. It never forwards a signed-envelope claim to service. A real deployment requires independent issuer/key registry, signature verification, subject/identity binding, trusted time, revocation, durable replay ledger, operational policy and live-state authentication. No signing or authenticated time/revocation/replay state exists. Repeated envelope submissions remain denied, not claimed replay authentication.
G0 intake recomputes the exact operation-bound prior manifest: actual #108 synthetic dictionary lineage, #110 Bekko known-root partial closure (25 nodes, psutil reachable, missing onnxruntime and unknown transitive dependencies), Qwen 34 selected metadata nodes, fixed public wheel and rights evidence. Arbitrary external root/marker/version semantics and opaque claim contents are not verified. Fifteen role claims commit to metadata/source/execute/redistribute digests only, never actual payloads or authenticated evidence. All eight G0 gates remain BLOCKED; wheel archive/execute/redistribution 0/35; gold 0; formal/freeze flags false. No formal inference/quality/performance.

## Actual Windows evidence
Prior isolated external intake suite: 6/6, 45.812 s (unchanged file).
Initial managed CLI: inspect, G0 malformed denial, recovery denial, review lifecycle exit 0 in 67.544 s; initial 5-test integration suite 109.436 s.
Final combined managed test: `python -I -B -S tools/test_product_managed_entry_v1.py`: 5/5 PASS in 131.860 s, exit 0.
- Real prepare-external route builds a proof and subject; managed external intake checks exact binding and denies, including identical retry and coherently repinned action swap.
- Actual asset metadata intake on the same prepared proof's G0 manifest: 15 role census, 8 blocked gates, exact request; unverified claims remain unverified. Mutated closure, claimed authority, request, unknown/missing roles, nonfinite/duplicate/oversized input rejected.
- Actual review-adopt via managed capsule: adopt/edit/revoke revisions 1/2/3, service witness verified, exact lookup absent after revoke, complete 3-row history.
- Inspect exact 164-source census, no payload/binary; unsupported direct routes, paths and callbacks rejected; recover denial. Test-owned capsule extra file and altered target rejected.
No old protected scratch edits, actual assets, dependency download, Cargo, real inference/benchmark, test144 access or rights contact.
Hosted CI and independent review must be separately verified before merge.

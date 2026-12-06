# Prospective quality plan and selected-wheel SBOM/runtime claims

Bounded metadata-only follow-up to PR #119 exact HEAD 84fa59fc9eec44c427a51660f94535e096b302aa. No actual corpus, test144, wheel, model, native library, runtime or distribution used.

| Path | Git blob SHA1 | SHA256 |
|---|---|---|
| tools/product_external_quality_plan_claim_intake_v1.py | 31399e7ee238f5b84ae11b439ea27b6d8794a563 | 9ea7e4c85674de3dcf0b9e92bbb48efe84bda3f526d29236ab72596f55413aba |
| tools/test_product_external_quality_plan_claim_intake_v1.py | e839d01ed877b94483e25f6568c0af868f58f49e | df7d171091078fc8a217e23e6274c8fd4b07c94c00b8ae4a799c5b564291e059 |
| tools/product_external_sbom_runtime_claim_intake_v1.py | 2208f6176eccf439327a6d2b970ea66a7b261762 | d4a52ee7a9bcb29a52765f9d910f7f49dd19bda029792a130d87df1fffa58759 |
| tools/test_product_external_sbom_runtime_claim_intake_v1.py | 77ede8d6bcdaf1cb34412ac59a778471c56847ec | b010955251f154e0ea7c5c4bd80b72f0bd78c008f57ff9c9ca51a339233096e4 |
| tools/run_product_managed_entry_v6.py | 1a5f4dabb7e33d8f94aa11444c02ea1b44cdeebb | 0f5d4b7f1779ebbda7f6b3ce6e4fe65cbc6c3594153d2638856695f050215b39 |
| tools/test_product_managed_entry_v6.py | 55ae399eec4c935e3fc23ad794b91e0601498b4f | 9c62306ab09b19a3a93a20a9d0d1b05929b43b0ce6e1e14f4fc8446be25283f3 |

## Contract

Quality intake reuses actual fixed preregistration and measurement-plan validators, with the exact evaluation protocol (blob ae45e8d7a15e2777f080ec990630d5af355e1236, SHA256 17d2cd2ba10c8f6571d26e37f94d97598bce95a3a3a070cde05859d32f45b50e). It recomputes actual joint v1 operation proof and its three asset claim bindings. A stable configuration projection is derived from model/dictionary selection and dependency target/receipt, separately from per-operation nonce. Requires lexigen configuration registry match, at least two arms, 96 development / 144 held-out groups, six strata, 10,000 bootstrap resamples and the fixed quality thresholds. Declared 20 cold and 432 warm measurements are a plan, never observed samples. Corpus manifest commitment is distinct from normalized dictionary artifact, with an unauthenticated attachment. No actual corpus equality, independent custody, preregistration acceptance, measurement, quality or freeze established.

SBOM/runtime intake recomputes actual joint v1 proof and bounded dependency semantics, then projects exact selected wheel metadata nodes and active edges (generation 34/43, embedding 25/25). Missing onnxruntime and unknown full closure remain explicit. Each known wheel has an absent or unauthenticated native file manifest and linkage receipt commitment; runtime separately requires exact target and absent or unverified environment, installed SBOM and runtime digests. The selected-wheel graph is NOT an installed SBOM or proof of native membership, linking or execution. Coherently repinned semantic inconsistencies and conflated commitments are rejected.

Both new attachments bind the same joint request digest but are not covered by the existing v1 joint signature subject. No issuer trust, actual signature verification, authority, durable replay protection, live DB mutation or distribution. v6 adds only quality-plan-claim and sbom-runtime-claim, six digest arguments and bounded canonical JSON input; non-new routes delegate to exact v5. Exact protocol Markdown is the only new non-tools path admitted by the v6 capsule extension; v1-v5 remain byte-identical. inspect: 173 fixed sources / 3,182,929 bytes / 17 routes; zero binary and actual payload count. Legacy direct execution remains physically reachable; not OS-wide enforcement.

## Actual Windows validation

- Direct quality plan API/CLI: 3/3 PASS 55.690 s. Actual validators and joint proof, declaration-only plan, false authority/approval/configuration/corpus/threshold mutations rejected.
- Direct selected-wheel SBOM/runtime API/CLI: 3/3 PASS 65.078 s. Actual selected/partial dependency graph, exact wheel and edge projection, missing ONNX, native/runtime commitment consistency, wrong and conflated metadata rejected.
- Managed v6: 2/2 PASS 78.817 s. Actual managed edit proof after explicitly consented synthetic adoption in an owned temporary SQLite fixture; actual joint request followed by both new metadata claim routes, all denied, target unchanged and no dispatch. Inspect, closed route arguments, swapped protocol rejected before execution.
- Actual standalone v6 inspect returned CONSISTENT_SOURCE_ONLY with the census above. Initial inspect failed closed because inherited v1 path grammar excluded Markdown; fixed only v6 with exact protocol-only extension, then reran.

All G0 gates BLOCKED (0/8). gold_set_count=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. No protected inputs, downloads, Cargo, inference, benchmarks, test144 or rights contact. Mandatory hosted CI, independent exact-head approval and prior main regression required before merge.


# Operation-bound external dictionary product claims and managed entry v4

This is a bounded metadata-only follow-up to the fixed managed entry v3 in PR #117 (HEAD aa0c418909c47ff82086d561b7bb0fb5bb3e2f78). No dictionary originals, comparison payloads, actual product snapshot, rights authentication or authorization are used.

| Path | Git blob SHA1 | SHA256 |
|---|---|---|
| tools/product_external_dictionary_claim_intake_v1.py | 57f412cabd7996eed9a75d1f1e3b6f832df336bc | 019f4ab6cd57a06f61f7508b2798f1c096f304508b3cde926fb21a61e148c137 |
| tools/test_product_external_dictionary_claim_intake_v1.py | fb6cd8b78c35e5a74045a49df63ddb9cc7903121 | df9e4307036b90dc8c1fa67c8b741632c08de116e8857160de28e0ae2ffd1def |
| tools/run_product_managed_entry_v4.py | 0da188122a60de16ad14d4a8228cae9494469dc9 | 6b567f8a3efa90f274fa994f4663275683d39f4e0de12516bfa437ce9c4c8175 |
| tools/test_product_managed_entry_v4.py | bb918757740dcb0fa41365b61f0a94221e11020b | ee28b06a231a4f60b1c2b8d9e5e9491f9bc353cfed6ccecae56b860abcdce7a8 |

## Contract

The new intake recomputes actual fixed G0 v3 operation manifest and invokes its actual common-snapshot external comparison metadata validator. A selected-definition external-claim envelope commits to both source-local producer identities, source revision, snapshot and selected projection commitments. The product selection separately binds the lexigen producer and projection, claimed normalization receipt and output digests. It requires the exact four retained fields, nine comparison-only fields excluded from product selection, and four contributor/unknown field exclusions. Eight field/purpose claims (local import/use and redistribution separately) must match the selected source, selection hash, claimed issuer and exact field/purpose. All allow/deny/unknown labels are unauthenticated. The independently supplied digests are byte commitments, not authenticated origins. No claim that external normalization or actual derivation was performed.

The managed CLI `python -I -B -S tools/run_product_managed_entry_v4.py dictionary-product-claim BUNDLE REQUEST MANIFEST COMPARISON SELECTION` takes bounded canonical JSON on stdin. The fixed managed v3 and its prior loaders remain byte-identical. New route materializes exactly 167 fixed public sources (3,106,391 bytes), 12 routes in inspect; no binaries or actual payloads. Response must be BLOCKED or REJECTED, no authority flags set; fixed source/capsule checks before and after. Existing non-new routes delegate to the pinned v3. Legacy direct execution remains physically reachable; no OS-wide enforcement or distribution rights. No arbitrary target, path or callback exposed. 

## Actual Windows validation

- Direct intake: 5/5 PASS, 21.318 s. Actual G0 and comparison validators, valid unauthenticated claims, all-allow/all-deny remain denied, coherent repins of wrong field/purpose/issuer/privacy/source/product selection and comparison claims, missing claims, operation/manifest/pin changes, duplicate JSON and CLI duplicate flags rejected.
- Managed v4: 3/3 PASS, 64.728 s. Actual v3 edit request after explicitly consented synthetic adoption in an owned disposable SQLite fixture; target unchanged and not dispatched. Its actual G0 manifest passed into new route; 13/4/9/8 census and denial. Repinned forbidden field and wrong purpose rejected; inspect, closed route arguments, unchanged review delegation, swapped source rejected before execution.

No actual rights, independent provenance, normalized content, actual comparison, product corpus, external trust, formal evaluation or production execution is established. All G0 gates remain BLOCKED. Gold=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. No protected inputs, downloads, Cargo, inference, benchmark, test144 or rights contact. Mandatory hosted CI and independent review required.

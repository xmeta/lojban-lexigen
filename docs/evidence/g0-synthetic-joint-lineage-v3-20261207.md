# Joint synthetic projection and normalization lineage v3

Base main `1848d6fb8eac5641827e404167e998642f037e38`, tree `fa2ad7f09824192790d0e3cca12a2b416ff772ec`. #104 through #107 merged, independent approvals 6211468393, 6211609226, 6212071817, 6212110570; #107 main CI 47679761793/job146177831155: 158 successful steps, one intentional rights skip, zero failures. Earlier 9+7 tests unchanged.

## Fixed new sources

| File | Git blob | SHA256 |
|---|---|---|
| `tools/g0_synthetic_joint_lineage_v3.py` | `16b64e5e53954b928f0ca8db0cd0fefcfa28ebbe` | `c3fff30150170b24a25c4d746cf339bf460b7b387aabad7aca3409789f0fda3b` |
| `tools/test_g0_synthetic_joint_lineage_v3.py` | `32fae92ba2f5883dd0323bda218d3ada35021c5b` | `34fdb0c5a25dc86abbf038df462273c3adcd870ff88b47e5c31561356e4f490f` |

Six inherited source blobs verified against exact main and captured before any inherited module executes. See PINS in new source; no inherited file changes. This contract does not pretend the v1 normalizer fixture and v2 projection fixture are the same corpus. It takes actual v2 artifact bytes, runs its metadata and content/disposition validation, then calls the actual captured pure normalize() and serializer on exactly those rows, adapting only canonical decimal string IDs to integers. The v1 normalization contract supplies the pinned source/field partition, not a substituted output from its different fixture. The 13 comparison fields and 4 retained source fields are checked against actual fixed schemas. LS-JA is the historical normalizer's output namespace label here, not proof of actual Lensisku origin. For each arm, 4 visible parent rows normalize to 3, selected 2 normalize to 2; undefined row rejected, other sense not selected, one unknown and one rights-excluded count-only observation never converted to invented records. The explicit fixture oracle fixes order and arm-specific selections: ja:1,ja:4 / ja:2,ja:4. Both parent normalized bytes equal. No real producer algorithm or independent producer attestation is established.

Actual normalized output bytes, stage/artifact pins, rights fixture digest, adapted input, parent/selected row content/ID, projection disposition, per-ID normalized row digest or null, counts and fixed source pins are recomputed in one new exact canonical receipt. No caller file path/corpus. Fixture-only CLI under -I -B -S. Trusted Python and repository source environment, not OS isolation. No convert() or destination() calls.

## Local execution

Windows final fixed-byte test: `python -I -B -S tools/test_g0_synthetic_joint_lineage_v3.py`: 9/9 in 3.782s, exit 0. Actual --fixture CLI exit 0. Real pure normalization call arguments are asserted for all four artifacts. Negative cases: old content rejections, selected ordering and arm substitution accepted by older validator but rejected here, repinned normalized output identity/field/content/order/census, repinned receipt/disposition/count-only/cross-arm/authority changes, duplicate JSON, missing stage, bad pin, source substitution before execution and arbitrary path rejection. Existing v1/v2 tests remain unchanged in CI. No new hosted CI or review claimed here.

## Unchanged boundaries

No actual dictionary, actual comparison or derivation, rights or independence authentication, production execution or redistribution. G0 0/8; actual_comparison=null, gold_set_count=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. No prohibited assets, raw dictionary, model/tokenizer, private Rust, wheel payload, dependencies, local Cargo, inference, benchmark, test144 or contact. #1/#65/#61 remain OPEN. The synthetic contract is not formal quality evidence.

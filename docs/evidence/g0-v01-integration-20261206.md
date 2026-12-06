# G0 / v0.1 bounded integration supplement — 2026-12-06

Baseline main: `bda2675a1f63341d378ea9e8c2f60e98bec27938`; prior accepted review/CI records: #93 review 6209948602, main CI 47635635381; #94 review 6210208953, PR CI 47641175220, main CI 47641574160; #95 review 6210252396, PR CI 47642283900, main CI 47642655604. Prior merges verified; this supplement records implementation and local results only, not its own future review or merge.

## Fixed new sources

| File | Git blob | SHA256 |
|---|---|---|
| `tools/g0_model_runtime_rights_receipt.py` | `2a081e971ef58e4fdac055461c4d6659e152be65` | `efdaaafb80a92b9706ed0222c32484983a16927237565987e0f103cec7f741f7` |
| `tools/test_g0_model_runtime_rights_receipt.py` | `3fbc404a7815a9ccb4a3381b640b2fe39a54f83e` | `26c44b4ba1df01fd0c1b81941568e1c50f30177a426f7261d3fc9761c4704e3c` |
| `tools/run_pinned_public_quality_v2.py` | `16db20d4ab25bbdff2392c1d029705aeac17a1f3` | `12bfd8099b1dc2262fe7327e8a5a4c82a0d5b2e9190218e43143a637bf633b1f` |
| `tools/product_user_review_view_v2.py` | `69aed7502baf2c9481e4e8e0a064e1d81e58a696` | `54dd2a1953a2e880319c1f97faf540a38a8952ffacd707c8b542197c5c76d321` |
| `tools/test_product_user_review_view_v2.py` | `101f9a67f9314532944aeafdef49c22ed511575c` | `d34be77db619678ce26d7baddf058ff313832faa9a688ac9a8fe71439d75bb2f` |

## Results and limits

- Model runtime rights receipt: 31/31 local tests PASS; 8 direct fixed source pins; 5 model profiles / 33 references. Reuses actual bounded dependency semantics from #95. Joins all 35 fixed lock / source-rights / PEP 658 / public provenance ledger identities (35 sidecar digests; 241117600 fixed lock bytes); synthetic selection 34 nodes / 706 marker decisions / 43 active. 15 publish-metadata present / 19 missing / 1 external index. Exact public sizes 32, two historical rounded values and one external-index lock size only. Source-build linkage conditional; no archive inclusion, execution, redistribution, independent crypto, installed closure, native/SBOM or runtime verification. Unknown/denied execution claims block the joint receipt. Existing Sigstore checks not rerun or promoted. Existing provenance ledger blob `430690abe20eed972d489563acac266985cc5463`, SHA256 `14af355ac1a9ed6a90bf73b3df1805e799c9c14f45494a5126ecaba8db350a41` is unchanged.
- Guarded regression launcher: `python -I -B -S tools/run_pinned_public_quality_v2.py --self-test` 3 guard and 2 existing joint quality tests PASS; capture exact 68 prior public Python files before project imports, compile captured bytes only, deny unlisted imports/preloaded project modules. `--review-self-test` captures 70 files (two additional fixed view sources) and runs one full three-stage synthetic view regression PASS; `--check-source-pins` and `--quality-help` PASS. Trusted interpreter/launcher, not general sandbox or operational execution path. Existing joint tests retained under guarded invocation; other existing paths unchanged.
- Japanese read-only review CLI: `python -I -B -S tools/product_user_review_view_v2.py --packet PATH --packet-sha256 EXTERNAL_PIN`. Displays candidate/evidence/dismissal and proposal on adoption, before/after revision on edit/revoke. Nested receipt consistency and negative tests; no inferred missing query, no authority to approve or mutate, no claim of full lineage authentication. Same-platform timestamp comparisons address Windows stat/fstat differences. Full operational workflow remains pending.
- Local tests used fixed public sources and synthetic fixtures only. Formal quality measurements 0, no test144 access, no wheel/model/dictionary payload, no local Cargo, dependency downloads, benchmark, rights contact. No formal budget or seed chosen. 10,000 paired bootstrap repetitions unchanged.

## Residual gate state

All eight gates BLOCKED: Project License (owner decision); Private Rust assets (rights); Dictionary rights (actual licensed corpus); Model rights (actual artifact/training/conversion permissions); Dependency/SBOM (real selected environment/native inclusion); Common snapshot (actual corpus); Runtime/performance (authorized runtime and independent preregistration); Wheel rights (actual archive/notice/permissions). Archive/execution/redistribution 0/35; independent crypto formal 0; gold_set_count=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. No existing gate evidence ledger rewritten. #1 and #65 remain OPEN. Final review, exact head/merge and CI evidence belong to GitHub PR and linked issue records after confirmation.

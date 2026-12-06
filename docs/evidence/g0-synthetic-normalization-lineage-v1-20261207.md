# G0 fixed synthetic community normalization lineage v1

Base main `6c25b087a3158e9c972742481ab088fa5df48bc8`, tree `185a6f783657b64134529f32213f8a7d12968efe`.

This is separate from the PR #106 raw-import/selected-definition fixture. The historical normalizer retains all eligible senses, not one selected definition per word. It retains only four original scalar fields; nine further comparison fields are deliberately not carried through. This contract verifies the actual pure normalize() and serializer on fixed constructed data only; it does not reconstruct a full comparison projection or claim any actual source lineage, data rights, selection policy, production authority or redistribution.

| New file | Git blob | SHA-256 |
|---|---|---|
| `tools/g0_synthetic_normalization_lineage_v1.py` | `4baa97f14788eb65f5bb7b57c6497e695d208064` | `3ef415a2fe3aadc99fd0678df777dacab3da5e0897401eed414d5e20c73300c7` |
| `tools/test_g0_synthetic_normalization_lineage_v1.py` | `9276bc0952ab89a435ccc716eac03ba1c284673c` | `79b4310eda9684749d5fcf508c411183a171766da7d60a23faffc01d2fe6f2fa` |

Inherited fixed source: `tools/normalize_community.py` blob `aa739904298e1674a34881b75bc1b76236a2e19e`, SHA256 `17578d1717f0c3aca739a1a2ac987549dacfa4988c0a7e952fc0f5521222ce0f`. Exact blob matches current main; fixed capture before execution and postcheck. No convert(), destination(), raw-original path or arbitrary input corpus. CLI accepts only ja/en fixed constructed fixtures. Independent explicit fixture oracle checks normalized rows and serialized bytes, 6 input/3 retained/3 excluded per language, two senses for melbi, source-local language-qualified identity, 3 rejection reasons, 4 source fields retained, 9 comparison-only fields absent. Each of six original IDs binds its source row digest, disposition, and normalized row digest or null. Exact input, output and receipt bytes are required, not just recomputed hashes.

Windows final local test: `python -I -B -S tools/test_g0_synthetic_normalization_lineage_v1.py`, 7/7 PASS in 0.878s, exit 0. Actual JA/EN CLI, source tampering before execution, altered input rejected before normalizer invocation, coherent semantic output repins, receipt/census/field/rights mutations, cross-language identity, duplicate JSON, fixed pure function without file conversion. Both standalone fixture CLI runs succeeded. No production execution, actual data, comparison, rights, payload or private resources; no dependency download, Cargo, real inference, benchmark, independent test144 or contact. All formal flags false, gold_set_count=0; formal G0 0/8. This new change's hosted CI/review not yet established at authorship.

# Unselected ONNX Runtime candidate metadata delta (2026-12-07 JST)

This is a bounded comparison of two adjacent public releases, not a selected runtime profile, a change to the fixed 35-wheel lock, a solver result, a trusted rights decision, or an admission. The original fixed main was `1d67a48735f1f7da2a288cde2525769e0096bfd1`; the fixed lock SHA256 is `22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab`.

## Actual public metadata observation

Only HTTPS PyPI Simple JSON, version release JSON and the exact PEP 658 `.whl.metadata` endpoints were read (no redirects and no wheel body requests). The Simple and release API agreed on wheel URL, digest and size. The downloaded metadata sidecar bytes matched the published SHA256 and are embedded verbatim as base64 in the canonical evidence JSON. The Simple and release response digests/sizes record the observations; their complete response bodies were not retained, so that part cannot be independently replayed from the evidence alone. The publisher metadata is not an independent signature, payload verification, or legal determination.

| Public candidate | Wheel size declared (bytes) | Sidecar bytes | Active direct dependencies | Missing fixed dependencies |
| --- | ---: | ---: | ---: | --- |
| 1.31.1 | 23,760,988 | 5,839 | 4 | flatbuffers, protobuf |
| 1.32.0 | 27,780,211 | 5,839 | 4 | flatbuffers, protobuf |

Both wheel filenames are CPython 3.12, CPython ABI 3.12, manylinux_2_28_x86_64. Both declare Python >=3.11, MIT License, no License-File headers, and two optional extras. The absence of License-File headers is not evidence of missing notices in the actual wheel. See the exact source URLs and digests in the JSON. No candidate version is selected.

## Offline reconstruction

`tools/g0_onnx_candidate_metadata_delta_v1.py` independently captures the pinned public evidence and actual #110 known-root projection, uses the existing bounded dependency declaration/version primitives and the real fixed 35-row ledger, and reconstructs the 25-node Bekko known-root subset. At the existing synthetic Python 3.12.1 Linux x86_64 target (no requested extras), both candidates declare:

- Active and compatible in the actual selected subset: numpy >=1.21.6 (2.3.5), packaging (26.0).
- Active and absent from the fixed lock: flatbuffers, protobuf >=4.25.8.
- Inactive: sympy (symbolic extra), ml-dtypes (quantization extra).

ONNX Runtime plus the two missing active direct names means at least three additional candidate packages would be needed, if either candidate were later selected. This is only a lower bound, not a resolved transitive closure; their versions, additional metadata, platform/runtime compatibility, native link and installed SBOM remain unverified. 1.32.0 declares 4,019,223 more wheel bytes than 1.31.1; this is not an actual download, memory estimate or benchmark.

## Reproduction and validation

`python -I -B -S tools/test_g0_onnx_candidate_metadata_delta_v1.py` on Windows: 5/5 tests passed (0.618 s). Cases cover actual prior projection and both candidates, coherent evidence resealing rejection, sidecar/field/rights mutation rejection, incompatible fixed version and missing selected node, fixed CLI denial and extra-argument rejection. The standalone validator intentionally exits 2 for consistent blocked metadata and 1 for rejection. It performs no network access, wheel download, install, runtime, private asset access or quality measurement.

| File | Git blob SHA1 | SHA256 |
| --- | --- | --- |
| Canonical evidence JSON | `de5255ac70e4f224652bf4a1cb48cae06b9efcb3` | `439550c45be4a7731d861f47d88ddbeea650cdc44c5780a9ac3cec7018845a26` |
| Validator | `74bc5b0d0d2e0dc9b8d78c0df3cb47988b371dc6` | `f9c05c09db43401dfaec706306c2e6964b16f155e9dc79004b03fae989f9ecb7` |
| Test | `1f19dd05006f1fb069a3c42c89887168afca0577` | `ca16066ceea7dac072be249ad0eb3f927157723bbeffdf11eeebfa7ec28e371a` |

All authority, actual artifact, selected closure, native/runtime/SBOM, quality, execution and redistribution flags remain false; gold count is zero. This evidence cannot satisfy any formal G0 gate.

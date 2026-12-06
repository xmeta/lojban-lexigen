# G0 Bekko known-root partial metadata projection v1 (2026-12-07 JST)

Scope: synthetic Linux x86_64 CPython 3.12.1 metadata target, no operational runtime or authorization. Base main `201d6ff169de3e068e9b84bdf72805567c6b139a`; worker scratch built on `7174b03bf57bd89bd6685d51d87534ff85b51060`, with 11 inherited public blobs checked; all source pins unchanged in the new base.

## Fixed new sources

| Path | Git blob | SHA256 |
| --- | --- | --- |
| tools/g0_bekko_known_root_projection_v1.py | 2be5180a6b781d2dc92029f4d348e1b19c612277 | 1b110cfebbc70dd0ded293b608dc9ae44d598596204897c41f90edfa069c5005 |
| tools/test_g0_bekko_known_root_projection_v1.py | b0db689cb6acf64d4265b1a93986ba3e3c1c12fd | 2359a2abe41ab388a5da43d300a90f6d6243de32835d9e67023fdcd11cc7e289 |

The exact prior partial/semantic/structural sources are captured and pinned before execution. Reconstruct the known-root graph from fixed declarations, applying prior marker/version primitives and actual partial validate to the reconstructed receipt. Existing 34-node companion fixture is unchanged. Known roots numpy, psutil, tokenizers are covered; onnxruntime is absent from the fixed lock, and its dependency graph is unknown. 25 selected, 25 reachable, zero unreachable, 339 markers (25 active and 314 inactive), 25 Requires-Python checks. Reconstructed receipt SHA256 c97b02f63e58e85f25884ce59be17e5a4c1fde6d39d2f886d8a2040a5427abf2; target SHA256 52b65a55cc2db41d866528ba6c49eabe71b1c21163cf1c4aa9d1c7b4ef9e3968.

Actual local command python -I -B -S tools/test_g0_bekko_known_root_projection_v1.py: worker 6/6 2.325s, prime 6/6 2.135s, exit0. Coherently repinned missing psutil and surplus mpmath that prior partial validator accepts are rejected by exact reconstruction. Edge, marker, version, authority, target and source-tamper negatives; operational socket/subprocess/SQLite traps. Hosted CI/independent review for this change not yet claimed at authorship.

No full dependency closure, solver, authenticated target environment, native linking, runtime execution, actual model, artifact verification, independent crypto, rights or formal acceptance. No downloads, archive/payload/private/dictionary/test144 access, inference, benchmark, build, or rights-holder contact. G0 0/8; formal and freeze flags false; gold_set_count=0; #1/#65/#61 OPEN. Prior #108 main 47681666916/job146183900255 SUCCESS (159 success/1 intentional rights skip/0 failure, new 9/9 1.979s); #109 merged `201d6ff169de3e068e9b84bdf72805567c6b139a`, exact HEAD db0798a00cab77d53066ec1284f6a01459f8a3cb, independent APPROVE 6212246672, PR 47682170269/job146185504180 and main 47682746727/job146187319783 SUCCESS (160 success/1 intentional rights skip/0 failure each, new 12/12 PR 27.204s/main 17.487s), 10 issue comments synchronized.

# Public synthetic indexed lexical workflow v4

Base main: `1ad5565eaf1a1a1aeb2ea16e6a20e81e938cf822`, tree `fcbdd0bffb5dab149b04a6f29fd54e5cfe9b1c2c`. PR #104 independent approval 6211468393; PR CI 47666168424, job 146134515413; main push CI 47666612401, job 146135918268. Both 155 successful steps, one intentional rights-gate skip, zero failures. Main FTS tests 6/6 (0.008s) and isolated read-only stage 7/7 (2.327s). Ten issues synchronized. See [prior evidence](g0-synthetic-fts-readonly-stage-20261206.md).

## Fixed new sources

| Path | Git blob SHA1 | SHA256 | Bytes |
|---|---|---|---:|
| tools/run_product_synthetic_indexed_workflow_v4.py | 2a862781bf4998c3558d792a8b6cbcd0b26ab666 | fa7dd4a2e15449c405bc8febc9a84effbc98fd564b4e57a195f624f1ec933c3d | 28540 |
| tools/test_product_synthetic_indexed_workflow_v4.py | 09090a04a1017d5e351764ebae8c24f9d001d168 | 73aa27cdd22f0f90139200a9f17ea4d720f05e128719c64733a8ff21bcfa78e2 | 10001 |

All 154 inherited source/evidence files in the separate scratch tools/src/docs/Cargo.toml census match the merged main Git tree; no inherited application source is changed. The workflow is additive: removing the two new SHA256 pins and the new test/help step recovers exact prior workflow blob 0fc676246061149623153263abe59285128a05d6. The embedded pin map has 89 entries, including both new bytes. No existing rights skip is removed.

## Why a new contract

Finite synthetic compatibility census: 7 known roots or Japanese labels, all ordered pairs, with three separators per language (147 Japanese, 147 ASCII inputs). Japanese: 147 accepted, 99 expanded hit census, 6 reordered only, 42 identical order. ASCII: 98 accepted (50 identical order, 48 reordered only), 49 fail closed on known-substring/FTS census mismatch. This is an exploratory synthetic compatibility check, not formal quality/performance evaluation. For example, 美しい論理 yields melbi, logji, lojbaugri from the indexed search; the previous substring baseline had only melbi and logji. Reusing the prior dismissal or receipt would omit a candidate.

The new v4 repository workbench captures exact prior sources, the fixed FTS snapshot adapter and public Store contract before use. It opens only the constructed eight-row in-memory FTS snapshot for search. Fresh canonical baseline binds ordered hits, each row provenance, snapshot/manifest identity and whole-input components. Exact existing word/gloss wins; composition requires all current nonexact hits to be dismissed. Unknown residual input and census mismatch fail closed. The same baseline is recomputed before receipt generation, command construction and every resolve/compose/adopt/edit/revoke/history/lookup denial diagnostic; operation commitment includes full baseline digest, snapshot/manifest and source pins. G0 individual blocked gates, fixed evidence and partial Bekko dependency diagnostic remain bound. The new packet and separate consent/execute state bind candidate, history, revision, nonce and receipt. Neither old v2 nor v3 receipt is authenticated by this new scope. Actual model use is absent.

The existing disposable custodian/service performs actual synthetic SQLite mutations and readbacks. The FTS retrieval index is distinct from the disposable mutation DB. No caller DB path, external identity or production permission. New recovery entry unconditionally denies without opening or creating a DB. A pinned prior actual process-loss fixture is reused against this new entry only, confirming unchanged DB and marker bytes/identity before and after rejection. This is refusal, not recovery success, power-loss proof or independent rollback detection.

## Actual local verification

Windows final fixed-byte suite: 8/8 in 44.045s, exit 0. The earlier 7/7 trial preceded the new recovery test and is not counted again. Tests: actual indexed adopt/edit/revoke with expanded three-hit census and readback; stale two-hit dismissal and forged consent rejection; exact existing priority and unsupported/FTS syntax inputs; coherent repin of candidate/provenance/snapshot/manifest and rights flags; packet/approval/revision/operation binding and single-use command; real G0 denial with corrupted in-memory index rejection; source tamper before execution and recover refusal; actual custodian exit and refusal against new entry. Help command succeeds. Hosted CI and independent review of this new change are not asserted here.

## Scope and unresolved gates

This is the trusted repository-source workbench, not the eight-file read-only stage, not an isolated full mutation distribution, and not global old-entrypoint enforcement. No actual dictionary, native Rust search, model/tokenizer/weights, true external authentication, real user DB, persistent production vocabulary, independent trust anchor, formal performance/quality or redistribution. Limited synthetic morphology is not formal language-wide validation. The old official dual-profile resolve diagnostic remains denial-only, not historical mutation authorization. All eight G0 gates remain BLOCKED; onnxruntime and psutil missing selected roots, no complete runtime closure, no new wheel rights or independent trust. Archive notice/execution/redistribution 0/35, formal independent crypto 0, gold_set_count=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. No prohibited assets, dependency downloads, local Cargo, inference, benchmark, private data, independent test144, rights-holder contact or existing user DB/process changes.

# Owner-local synthetic proof handoff and managed entry v11

Base: exact PR #124 HEAD `2873f38d015f972034400156ceacfca45efec289`, tree `0a2b2082ae2883cef92abc426f2faf655b228344`. The prior v7 lifecycle and v10 managed entry remain byte-identical. This is synthetic-only evidence, not a release, external authorization, or G0 acceptance.

The new private owner creates its own disposable fixture, captures the actual pinned service and independent witness bytes, verifies the exact proof/command through an isolated offline-audited witness process, and compares proof history/current to actual owner-local reads. The ticket binds owner fixture/root identity, capsule generation and prefix, one random lease ID, exact proof/command digests, operation, revision and nonce. It is MAC-bound AND must equal the retained ticket bytes. No caller DB path, owner injection, arbitrary callback or raw apply command is accepted by the new API. The owner lock serializes issue/read/discard/apply. The ticket is consumed before service launch; discarded and consumed proofs cannot be reissued in that live owner. Any intervening read advances the capsule generation and invalidates an outstanding lease. The real v2 service independently revalidates proof and live state inside its SQLite write transaction. Failure does not create a retry permit.

The explicit v8 lifecycle derives from fixed v7 without replacing the prior source. Proof format and prior scope are preserved so the existing independent witness recomputes the actual stage, receipt, packet, approval, operation-specific blocked G0 manifest and final command. After the pre-owner proof check, the v8 dispatch issues a lease and passes only its exact ticket to the new owner API. It validates the lease response and actual witness and verifies transaction history/FTS readback. The v11 managed entry makes `review` and `review-owner-scoped` run this new lifecycle through a fixed source-only capsule; `recover` denies opening or creating a DB. Prior external admission routes delegate to pinned v10 and remain denied. `inspect` observed 188 sources, 3,369,078 bytes and 26 closed routes.

## Exact new source pins

| Path | Git blob | SHA256 |
|---|---|---|
| tools/product_synthetic_owner_scoped_lease_v1.py | 3cba1c0f3bd58679739bfc4441d644a50575fe26 | f908d226b1d8201ef2e76074378856c8bea758b6b860d167e540bdf2bbc40a86 |
| tools/run_product_synthetic_operation_boundary_v8.py | c0cab3003f94fc27bc7d4f0e8d29408b97f617ca | 680a3ae05f4912c1ebff2295a8bbb1f616ec43ae395da17a917606b40ef498ce |
| tools/run_product_managed_entry_v11.py | 0edb53789d9a6b41822657d735a6e2b86a9613e9 | 94da34dd04936cae26f9b9a0ff1e94d12f6d1c4367930f9c81f206a5997e88b0 |
| tools/test_product_synthetic_owner_scoped_lease_v1.py | dbb6d8be19e443a987a9e91a0ac6beb62bdeae8c | 969c3e79e7f1fbbdfa192f459903cc4eb4d59bff44da977254e0b78a1960b86b |
| tools/test_product_managed_owner_lifecycle_v1.py | da8d613864c7a47b268293ce3aed564f9f7db91f | 883efd3c731b16938feef16259d66069a41b05bff5ceb2fb4a5039bc2ae13cc0 |
| tools/test_product_owner_lease_failure_boundary_v1.py | 62f444978bd8632fe2903bb57d0ff6321a53c500 | ca9dd50359fd88943b3e5a70d22e86be2eddffb47111452aa828fd1aa3428b97 |

## Windows actual test observations

All commands use existing Python stdlib and SQLite with `-I -B -S`. No downloads, real payloads, inference, benchmark, test144 or private assets.

- Owner-local lease suite: 2/2, 43.760 s, after response validation hardening (supersedes initial 48.593 s run). Foreign, tampered, stale and consumed tickets rejected; exactly one own transaction; two independent owned fixtures; actual harness ACK loss consumes ticket, durable readback, reissue and closed-owner rejection.
- Managed lifecycle suite: 2/2, 116.717 s. Real v11 default review from Japanese query to explicit dismissal, melnau selection, separate consent/execute; adopt/edit/revoke revision 1/2/3, three consumed leases and service witnesses, six history/exact readbacks, revoked lookup empty. Source-only census, arbitrary route/DB/trust arguments, source swap, refusal of consent and recovery denial.
- Additional failure boundary suite: 2/2, 65.662 s. Rehashed false proof rejected by actual independent witness; MAC-valid but nonretained ticket denied before service launch (test-only local-key access). Actual after-history service exit yields unknown outcome then empty history/lookup and unchanged DB/marker; original ticket and proof not reusable. Fresh independent proof can be explicitly issued after readback, actual after-commit service exit yields unknown outcome then exactly one durable command in history and revision-1 lookup. Consumed ticket/proof denied; journal absent after the successful commit. No manual journal deletion.
- Total final-version Windows tests: 6/6, sum of suite durations 226.139 s; not a product performance benchmark. Linux CI pending at evidence creation.

## Threat model and unresolved boundaries

This is a trusted local Python caller and a single live disposable owner. Separate owners may independently issue the same raw synthetic proof; tickets cannot transfer. A test with local key access demonstrates retained-byte checking, not resistance to arbitrary same-user Python introspection or key theft. The owner-local issued set is in memory, not an external persistent replay ledger; lost owner cannot be recovered. Same-DB multi-custodian coordination, OS-wide isolation, real production recovery, external principals, authenticated issuer/key registry, independent trust root, signature verification, trusted clock, revocation, production adapter, and a real operation-specific external admission workflow remain unestablished. The isolated witness CLI applies the existing Python audit hook; this is not OS network sandboxing. Existing source-only v1-v10 and old v7/raw service remain physically directly reachable. No global execution enforcement or distribution certification is claimed. The additional independent checks are deliberately conservative and add work; actual low-resource runtime is unmeasured.

G0 remains 0/8 accepted, actual archive notices/execution rights/redistribution rights 0/35, formal independent crypto 0, actual payloads 0, gold_set_count=0, freeze=false, freeze_allowed=false, formal_gate=false, formal_g0_accepted=false. Public metadata and synthetic outcomes are not production authority. Existing fixed lock and candidate graph unchanged.

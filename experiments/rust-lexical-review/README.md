# Rust lexical review gate candidate

Addresses the nonexact-dismissal gap in the synthetic D1 native Japanese
session (#133) and the Rust-first orchestration work (#134). The existing
session rejects composition whenever a lexical hit exists, even if every
hit is nonexact and the user finds them all unsuitable.

The standalone Rust module provides a typed, one-shot review decision:

- Complete zero-hit search: an explicit composition request can consume
  the current view once.
- Complete search with nonexact hits: every candidate ID must be explicitly
  dismissed. Partial, duplicate, or unknown IDs fail closed.
- Exact word, exact gloss, or normalized exact evidence blocks this path.
- An incomplete scan or omitted candidates cannot qualify. In particular,
  dismissing a displayed top 20 is insufficient if more candidates exist.
- Session identity, monotonic sequence, view digest and current DB digest
  bind the decision. A new search, selection, cancel, DB change, invalid
  request or use of the decision must invalidate the prior state.

`ReviewGate` is deliberately independent of I/O. The CI-only v2 native
session adapter supplies fresh session randomness, verifies view/DB digests
and the lexical census, and invalidates its own one-use review token on
selection, cancellation, failed commands and other state changes. Its Rust
helper is a one-shot subprocess, so cross-request freshness is enforced by
the session, not by a persistent helper process. The decision only
permits proceeding to morphological review; it is not a grant to execute
models, compose against an unauthorized dictionary, or modify a DB. The
existing separate operation consent, live admission, morphology checks,
and transaction/recovery requirements remain mandatory. No exact-match
dismissal or pagination policy is introduced here.

Local synthetic verification, with no Cargo dependency or real assets:

```sh
rustc --edition=2021 -D warnings --test experiments/rust-lexical-review/review_gate_cli.rs -o review_gate_test
./review_gate_test
rustc --edition=2021 -D warnings experiments/rust-lexical-review/review_gate_cli.rs -o review_gate_cli
python3 -I -B -S tools/test_product_ja_native_session_v2.py --review-gate ./review_gate_cli
```

The standalone Windows/Linux workflow uses the same Rust tests. The
existing Rust baseline CI also invokes the v2 session against its already
built native CLI and public test-only morphology bridge. A separate reviewed
composition command checks every supplied row against actual SQLite rows,
rejects raw exact matches, independently checks all native FTS hits up to
21 (rejecting truncation), and rejects existing generated-word collisions.
The original no-hit-only command is unchanged. The v2 adapter requires a
complete Japanese lexical scan, blocks normalized exact matches and omitted
rows, binds reviewed generation to the separate adoption packet, and
preserves the existing per-operation G0 synthetic assessment and consent.

This is a disposable synthetic integration under ADR 0005, not a production
entrypoint or a real user database. The ordinary v13 entry is unchanged;
the v2 test-only bridge cannot be selected through it. The product Rust
source, Cargo manifest/lock, historical evidence and G0 admission rules
remain unchanged. Native full lifecycle is a required CI test, not a local
test claim. Formal quality, actual corpus/model rights, performance and
distribution remain unverified.

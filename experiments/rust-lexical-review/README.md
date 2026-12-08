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

`ReviewGate` is deliberately independent of I/O. The future trusted
adapter must supply fresh session randomness, verify view/DB digests and
the actual census and evidence classification, and call `invalidate()`
on selection, cancellation and other invalidations. The decision only
permits proceeding to morphological review; it is not a grant to execute
models, compose against an unauthorized dictionary, or modify a DB. The
existing separate operation consent, live admission, morphology checks,
and transaction/recovery requirements remain mandatory. No exact-match
dismissal or pagination policy is introduced here.

Local synthetic verification, with no Cargo dependency or real assets:

```sh
rustc --edition=2021 -D warnings --test experiments/rust-lexical-review/review_gate.rs -o review_gate_test
./review_gate_test
```

The standalone Windows/Linux workflow uses the same tests. This is an
isolated, unselected candidate under ADR 0005. The current Python session,
product source pins, Cargo manifest/lock, historical evidence and G0
admission rules are unchanged. Integration with a real native corpus and
the typed product entrypoint, production authorization, quality, latency,
and distribution remain unverified.

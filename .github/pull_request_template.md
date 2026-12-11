## Change

<!-- What changed and why. -->

## ADR 0006 checklist

- [ ] No file in the frozen evidence set was modified or deleted (`gate / guard` is green).
- [ ] Source, Cargo or tools changes update `docs/evidence/product-live-closure-v2.json` (`tools/verify_live_closure.py --update`) and the diff of that file is reviewed.
- [ ] Any changed expectation lives in the live closure or a new versioned evidence file, not in a frozen file.
- [ ] Editing `tools/native_product_build.py` or `tools/product_native_decision_replay.py` is a lineage change and is called out here.
- [ ] CI is green on the latest head (`live`, `guard`, `frozen-gate`); skipped, pending or failed checks are not counted as success.

## Review

- Independent reviewer: <!-- account; developer self-approval is not independent review -->
- AI review (if any): <!-- model, what it checked, what it did not check; not a substitute for human review -->
- Unverified items: <!-- list, or "none known" -->

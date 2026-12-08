# D1 native Japanese lexical session v1

This increment follows #132. It preserves the original Rust core, historical
hashes, v1 ranker, old G0 validators/ledgers, and the selected D0 runtime
and dictionary paths. The new managed v13 entry adds a **disposable synthetic
native** search session, not a production route. Actual dictionary SQLite
import, actual model inference, and mutation of a user's DB remain blocked.

## Search

The new ranker scans the supplied selected corpus before its own top-20 cut.
For Japanese, contiguous normalized phrases, content spans, kana folding and
a small explicit set of inflection hypotheses supplement legacy lexical hits.
Exact word identity has priority; content-bearing reviewed/synthetic rows
precede unreviewed draft echoes. Ties have a stable source-local identity
order after legacy rank. Non-Japanese queries preserve the native order.
Weak legacy hits are not evidence of semantic equivalence. No-hit is not
proof of language absence, and omitted candidate counts are reported.

The native session owns its fresh synthetic DB. Native import, lookup,
index-input and local approved export establish the bounded fixture census.
Newly recovered candidates are cross-checked against native exact-word
lookup and carry its source/approval evidence. A missing native proof
(including an exact-word lookup limit) rejects the result; it is not silently
invented. The source authenticity claim remains false; none of these
fixtures is a real reviewed dictionary. The selected-rights v3 validator
checks a synthetic-only source census, never an actual rights grant.

## Local and CI entry

The ordinary v13 local route accepts only the previously fixed public-core
Windows development executable, at its recorded scratch location, with
SHA256 `62bb983087590f0870b34ed80a621c71904680ac17a6b0da56f56d3a42a7736a`.
This intentionally narrow route is not a portable distribution.

```sh
python -I -B -S tools/run_product_managed_entry_v13.py native-ja-fixture --binary PATH_TO_FIXED_WINDOWS_BINARY
```

Send one UTF-8 JSON object per line, e.g.
`{"op":"search","query":"木が生えている"}`, then
`{"op":"select","candidate_id":"...","view_sha256":"..."}`.
The native DB is created in a temporary directory and never supplied by a
caller. The entry rejects empty/unknown commands, production routes,
unselected assets and inconsistent DB/source bytes. Local selection cannot
authorize composition or mutation. Prior runtime/dictionary dispatch still
uses unchanged v12. No actual model or wheel payload is required.

CI uses the existing separately compiled public morphology test bridge with
the same session dispatch API. An explicit compose request is accepted only
after a no-hit review; existing hits (including weak hits) block composition.
Selection of a generated candidate creates a pending synthetic operation,
not consent. A separate confirmation binds the exact operation and current
DB/view, a random session identity, and a monotonically increasing operation
sequence. Identical preparations cannot reissue a previous confirmation.
Cancel, a new query, invalid command, session loss or changed DB
invalidates the pending operation. Native approval/edit/revoke/history and
re-search are exercised only on the temporary synthetic DB; the test
confirmation is not actual user approval. The ordinary local entry cannot
invoke the test bridge. Nonexact dismissal and the actual authorized
production route remain future integration work.

## Observed development results

- Eight local regression groups: candidate omission/draft echo, kana and
  bounded inflection, grammatical noise, deterministic ties and legacy order,
  invalid/unselected/duplicate rows, selection/tampering, and CI harness path
  contract, plus cancellation/repreparation/cross-session consent freshness.
  Independent review identified that the original packet could reissue an
  identical hash. The added regression reproduced 1 distinct hash instead
  of 4; session identity and operation sequence fixed it (8/8 local).
  CI additionally exercises rejection on the actual disposable native DB.
- Fixed local native executable: 59 synthetic rows. The separate
  `水生動物` counterexample recovered the expected sense absent from
  the native top 20 and placed it first, with native manifest evidence.
  Legacy candidates 20, combined matching rows 21, returned 20,
  omitted 1, newly recovered 1. The tree query also ranked its expected word
  first despite an unreviewed draft echo.
- Final local observed run: tree lookup + full scan + proof 102.107 ms;
  recovery query 105.956 ms. These include subprocess/hash overhead on a
  small synthetic corpus; they are not formal offline/performance results.
- Managed v13 subprocess: actual native lookup, empty and production command
  rejection; native selection preserves DB bytes. Unselected source,
  manifest alteration and DB tampering rejected on disposable fixtures.
- Initial stacked PR CI run 47979370048: inherited v1 tests and native
  lifecycle passed; new tests 6/6 passed, then the new session refused the
  test harness path. The actual Cargo log identified the
  `target/debug/build/lexigen/<hash>/out/product_public_fixture-<hash>`
  layout. Accept this exact layout as well as `target/debug/deps` only
  for the existing Cargo-selected public test executable; negative layout
  tests reject other paths. No CI test is disabled.
- Existing D0 LLG morphology read-only development probe: the fixed license,
  gismu and rafsi sources and 14 pinned source files matched. For explicitly
  chosen 2–6 roots, 378/378 returned candidates uniquely round-tripped
  (6/12/36/108/216). Existing-word priority, unknown-root and malformed
  morphology rejection, synthetic DB unchanged. Local evidence SHA256
  `daaed380923eecb700caa4c891f3bc79208abf51ddd0a902db554c5337959b1e`.
  No real dictionary import or native model inference.

These are exposed development observations, not independent dev96/test144
quality, production morphology coverage, or formal latency. The new managed
synthetic write lifecycle requires the CI-built test-only bridge; not locally
executed. No G0 gate is promoted, and formal_g0_accepted / freeze_allowed
remain false. No new dependency or real asset is introduced.

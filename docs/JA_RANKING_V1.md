# D1 Japanese lexical ranking v1

This optional development presentation layer consumes a native lexical
`lookup` response. It does not replace the pinned native core, expand the
native top-20 candidate census, validate source authenticity, infer semantic
equivalence, or grant admission. It preserves all candidates, source-local
identities, and provenance; it never auto-selects or deletes a hit.

```sh
# Run only with an already authorized development lookup result.
python -I -B -S tools/product_ja_ranking_v1.py < lookup.json
# Supply the same lookup bytes and an explicit review choice:
python -I -B -S tools/product_ja_ranking_v1.py --select CANDIDATE_ID --expected-view-sha256 VIEW_SHA256 < lookup.json
```

The second command binds a review selection to the exact view; it does not
perform or authorize composition, adoption, SQLite mutation, or external
dispatch. Existing admission and separate user consent remain required.
No-hit and weak-hit outcomes both require review. Non-Japanese queries
retain their legacy order; Japanese exact word/gloss matches outrank
heuristic content anchors. Earlier contiguous anchors are a topic proxy,
not a parser; modifier order, synonyms, kana spelling, ambiguous senses
and candidates absent from the native top 20 remain limitations.

## Verification

```sh
python -I -B -S tools/test_product_ja_ranking_v1.py
python -I -B -S tools/test_product_ja_ranking_v1.py --binary target/debug/lexigen --fixture-harness PATH_TO_CI_PUBLIC_FIXTURE
```

The native test uses a fresh synthetic DB; the existing test-only fixture
bridge supplies synthetic morphology. Explicit synthetic approval flags are
test inputs, not decisions by actual users. The new test is added to the
existing Rust baseline workflow without modifying earlier tests or source pins.

## Development-only observation (2026-12-08)

Fixed LLG English 1,342 rows and 24 locally authored, unreviewed Japanese
drafts (not a formally adopted corpus) were compared in a volatile SQLite
port of the legacy query. All 12 previously exposed top-five lists were
reproduced, and all candidates in the legacy top 20 were preserved.

| Exposed observations | Legacy | Reranked |
| --- | ---: | ---: |
| At least one expected word at rank 1 | 11/12 | 12/12 |
| All expected words within top 5 | 12/12 | 12/12 |
| Exact draft word at rank 1 | 24/24 | 24/24 |

The additional ranking operation took median 0.662 ms, max 2.660 ms in
that one development run (not end-to-end latency, not formal performance).
The known erroneous top hit for a tree query moved below the expected word.
The earlier top-five lists remain unchanged as historical evidence.

- LLG normalized SHA256: `8ed9bb118efc9a632acfa9428614f57e1e53f17818b325ccf16638559f4eadb9`
- Local Japanese draft rows SHA256: `d33837a8367746f1bc68ae24cafea0f9756f559752e15f205ca7231e31e91ba4`
- Ranker SHA256: `81521a26e6edeb3419a3bcdf9e2612524b20a9c5c05960baf3f5dc9ac505856b`
- Local-only aggregate/detail evidence file: `.local-llg-ja-draft-20261208/rank-probe-v1.json`, SHA256 `d6d288e979a7f2bf63969f9faa571a1cc53758287727eb3f8479cd0a758a9789`.

The dataset, drafts, exposed queries and local evidence payload are not
published here. The observations are not independent gold or a dev96/test144
evaluation. No real dictionary was imported into the native CLI; no user
database was changed, no actual model ran and no formal G0, release, freeze,
quality or performance gate was met.

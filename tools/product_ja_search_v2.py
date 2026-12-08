"""D1 complete-census Japanese lexical search, independent of legacy top 20.

The caller must supply an already authorized, coherent corpus and provenance.
This pure ranking API cannot read files, operate a DB, authenticate sources or
authorize generation/mutation. The managed synthetic route exercises it with
the real native CLI on a disposable fixture; production admission is separate.
"""
import hashlib
import json
import re
import unicodedata

FIELDS = ("source_id", "sense_id", "word", "language", "kind", "gloss")
MAX_ROWS = 100000
MAX_QUERY = 256
MAX_GLOSS = 16384
LIMIT = 20
JAPANESE = re.compile(r"[\u3041-\u30fa\u30fc\u3400-\u9fff\uf900-\ufaff]")
KANJI = re.compile(r"[\u3400-\u9fff\uf900-\ufaff]+")
KATAKANA = re.compile(r"[\u30a1-\u30fa\u30fc]+")
HIRAGANA = re.compile(r"[\u3041-\u3096]+")
# Deliberately small inflection rules; no claim of full Japanese morphology.
VERB_ENDINGS = (
    ("っている", ("う", "つ", "る")), ("いている", ("く",)),
    ("いでいる", ("ぐ",)), ("んでいる", ("む", "ぶ", "ぬ")),
    ("している", ("す",)), ("ている", ("る",)),
    ("った", ("う", "つ", "る")), ("いた", ("く",)),
    ("いだ", ("ぐ",)), ("んだ", ("む", "ぶ", "ぬ")),
    ("した", ("す",)), ("た", ("る",)),
)
WEAK = frozenset(("ている", "である", "している", "する", "いる", "ある",
                  "のこと", "こと", "もの", "について", "です", "ます",
                  "の", "を", "が", "に", "と", "は", "で", "も"))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def text(value, limit):
    return (type(value) is str and 0 < len(value) <= limit and bool(value.strip())
            and not any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF
                        or c == "\ufffd" for c in value))


def normalized(value):
    return unicodedata.normalize("NFKC", value).casefold()


def kana_fold(value):
    return "".join(chr(ord(c) - 0x60) if "\u30a1" <= c <= "\u30f6" else c
                   for c in normalized(value))


def stable_unique(values):
    return tuple(dict.fromkeys(values))


def query_features(query):
    q = normalized(query)
    # Match original spans in source order, not "all kanji then katakana".
    anchors = stable_unique(m.group() for m in
        re.finditer(r"[\u3400-\u9fff\uf900-\ufaff]+|[\u30a1-\u30fa\u30fc]+", q))
    folded = kana_fold(q)
    kana = stable_unique(p for p in HIRAGANA.findall(folded)
                         if len(p) >= 2 and p not in WEAK)
    # Require a lexical prefix and a resulting form of at least two code
    # points, never a grammar-only suffix.
    variants = []
    for phrase in re.findall(r"[\u3041-\u3096\u3400-\u9fff]+", folded):
        for suffix, endings in VERB_ENDINGS:
            if phrase.endswith(suffix) and len(phrase) - len(suffix) >= 1:
                prefix = phrase[:-len(suffix)]
                for end in endings:
                    candidate = prefix + end
                    if len(candidate) >= 2 and candidate not in WEAK:
                        variants.append(candidate)
                break
    return q, folded, anchors, kana, stable_unique(variants)


def lexical_features(query, row, features=None):
    q, folded, anchors, kana, variants = features or query_features(query)
    word, gloss = normalized(row["word"]), normalized(row["gloss"])
    fgloss = kana_fold(row["gloss"])
    if row["word"] == query:
        return (6, 0, 0, 0, 0), "exact_word"
    if row["gloss"] == query:
        return (5, 0, 0, 0, 0), "exact_gloss"
    if word == q or gloss == q:
        return (4, 0, 0, 0, 0), "normalized_exact"
    if not JAPANESE.search(q):
        # The caller uses legacy native search for non-Japanese queries.
        return (0, 0, 0, 0, 0), "no_japanese_evidence"
    if folded == fgloss or (len(folded) >= 2 and folded not in WEAK and folded in fgloss):
        return (3, len(folded), 0, 0, 0), "contiguous_phrase"
    full = [a for a in anchors if kana_fold(a) in fgloss]
    stem = max((len(v) for v in variants if v in fgloss), default=0)
    kana_match = max((len(p) for p in kana if p in fgloss), default=0)
    if full:
        # Earlier content span is a topic proxy, not a semantic parse.
        first = len(anchors) - anchors.index(full[0])
        return (2, first, sum(len(a) ** 2 for a in full), stem, kana_match), "content_anchor"
    if stem:
        return (2, 0, 0, stem, kana_match), "bounded_inflection"
    if kana_match:
        return (1, kana_match, 0, 0, 0), "kana_phrase"
    return (0, 0, 0, 0, 0), "weak_or_absent"


def key(row):
    return row["source_id"], row["sense_id"]


def prepare(rows, source_states):
    require(type(rows) is list and 0 < len(rows) <= MAX_ROWS, "corpus census")
    require(type(source_states) is dict and bool(source_states)
            and all(text(k, 256) and v in ("reviewed", "unreviewed_draft", "synthetic", "local_approved")
                    for k, v in source_states.items()), "selected source states")
    seen = set()
    result = []
    for row in rows:
        require(type(row) is dict and set(row) == set(FIELDS)
                and all(text(row[f], MAX_GLOSS if f == "gloss" else 256) for f in FIELDS),
                "row schema")
        require(row["source_id"] in source_states and key(row) not in seen
                and row["kind"] in ("gismu", "lujvo", "fu'ivla"), "unselected/duplicate/unsupported row")
        state = source_states[row["source_id"]]
        require((row["source_id"] == "approved") == (state == "local_approved"),
                "local approval source mismatch")
        seen.add(key(row))
        result.append(row)
    require({row["source_id"] for row in result} == set(source_states),
            "selected source census mismatch")
    return sorted(result, key=key)


def search(query, rows, source_states, legacy_keys=()):
    require(text(query, MAX_QUERY), "empty or invalid query")
    rows = prepare(rows, source_states)
    require(type(legacy_keys) in (tuple, list)
            and all(type(k) is tuple and len(k) == 2 for k in legacy_keys)
            and len(set(legacy_keys)) == len(legacy_keys) <= LIMIT, "legacy candidate census")
    legacy = {k: i for i, k in enumerate(legacy_keys)}
    require(set(legacy) <= {key(row) for row in rows}, "legacy source mismatch")
    features = query_features(query)
    jp = bool(JAPANESE.search(features[0]))
    hits = []
    for row in rows:
        score, why = lexical_features(query, row, features)
        old = legacy.get(key(row))
        if not jp:
            if old is None:
                continue
            score, why = (0, 0, 0, 0, 0), "legacy_non_japanese"
        elif score[0] == 0 and old is None:
            continue
        state = source_states[row["source_id"]]
        # Drafts cannot displace an equally evidenced reviewed/approved row.
        # They may still be shown as explicitly unreviewed lexical evidence.
        draft = int(state == "unreviewed_draft")
        hits.append((row, score, why, draft, old, state))
    def order(item):
        row, score, _, draft, old, _ = item
        if not jp:
            return (old,)
        # Exact word identity is absolute. Among other meaningful hits,
        # an unreviewed draft cannot displace a content-bearing reviewed
        # hit just because its generated gloss echoes the query verbatim.
        tier = 0 if score[0] == 6 else (1 + draft if score[0] else 3)
        return (tier, tuple(-n for n in score), old if old is not None else LIMIT, key(row))
    hits.sort(key=order)
    corpus_sha = digest(rows)
    view_basis = digest(dict(query=query, corpus_sha256=corpus_sha, source_states=source_states))
    candidates = [dict(candidate_id="j2-" + digest([view_basis, *key(row)]), row=row,
                       score=list(score), evidence=why, source_state=state,
                       legacy_rank=None if old is None else old + 1,
                       rank=i, review_required=True)
                  for i, (row, score, why, _, old, state) in enumerate(hits[:LIMIT], 1)]
    return dict(schema=2, query=query, corpus_sha256=corpus_sha, corpus_rows=len(rows),
                matching_rows=len(hits), returned_rows=len(candidates), omitted_rows=max(0, len(hits)-LIMIT),
                legacy_candidate_count=len(legacy), new_candidate_count=sum(x["legacy_rank"] is None for x in candidates),
                candidates=candidates, review_required=True,
                candidate_scan_complete=jp, semantic_retrieval_complete=False,
                source_authenticity_verified=False, semantic_status="unknown",
                place_status="unknown", syntax_status="unknown", approval_status="unapproved",
                composition_authorized=False, sqlite_mutation_authorized=False,
                external_dispatch_authorized=False, formal_quality_verified=False,
                formal_g0_accepted=False, freeze_allowed=False,
                outcome="review_existing" if candidates else "review_no_lexical_hits")


def select(view, candidate_id, expected_view_sha256):
    require(digest(view) == expected_view_sha256, "view changed")
    matches = [x for x in view["candidates"] if x["candidate_id"] == candidate_id]
    require(len(matches) == 1, "unknown candidate")
    return dict(candidate=matches[0], view_sha256=expected_view_sha256,
                approval_status="unapproved", separate_operation_approval_required=True,
                sqlite_mutation_authorized=False, composition_authorized=False,
                external_dispatch_authorized=False, formal_g0_accepted=False, freeze_allowed=False)

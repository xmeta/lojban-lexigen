"""Versioned, read-only Japanese ranking of an existing lexical lookup response.

This is a development presentation adapter, not an admission path. It does
not execute a binary, open a dictionary, infer semantics, discard candidates,
generate words, or authorize operations. The native candidate limit still
applies. Historical lexical results and source pins remain unchanged.
"""
import argparse
import hashlib
import json
import re
import sys
import unicodedata

MAX_INPUT = 4 * 1024 * 1024
FIELDS = {"source_id", "sense_id", "word", "language", "kind", "gloss"}
LOOKUP_FIELDS = {"outcome", "query", "candidates", "provenance", "sources",
                 "retrieval", "semantic_status", "place_status", "reason"}
ANCHOR = re.compile(r"[\u3400-\u9fff\uf900-\ufaff]+|[\u30a1-\u30fa\u30fc]+")
JAPANESE = re.compile(r"[\u3041-\u30fa\u30fc\u3400-\u9fff\uf900-\ufaff]")
KANA = re.compile(r"[\u3041-\u3096]+")
# Only grammatical tails. Do not claim a morphological segmentation or
# treat a missing dictionary candidate as evidence of language absence.
WEAK_KANA = frozenset(("ている", "でいる", "てある", "である", "している",
                       "される", "する", "いる", "ある", "こと", "もの",
                       "のこと", "という", "です", "ます", "について"))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def unique(items):
    out = {}
    for k, v in items:
        require(k not in out, "duplicate JSON key")
        out[k] = v
    return out


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT, "input bound")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def valid_text(value, max_chars=4096):
    return (type(value) is str and 0 < len(value) <= max_chars
            and bool(value.strip()) and not any(
                ord(c) == 0 or 0xD800 <= ord(c) <= 0xDFFF for c in value))


def key(row):
    return row["source_id"], row["sense_id"]


def validate(doc):
    require(type(doc) is dict and set(doc) == LOOKUP_FIELDS, "lookup envelope")
    require(valid_text(doc["query"], 1024) and valid_text(doc["reason"])
            and doc["retrieval"] == "lexical_only"
            and doc["semantic_status"] == doc["place_status"] == "unknown",
            "lookup scope")
    rows, provenance, sources = doc["candidates"], doc["provenance"], doc["sources"]
    require(type(rows) is list and len(rows) <= 20 and type(provenance) is list
            and len(provenance) == len(rows) and type(sources) is list
            and doc["outcome"] == ("ambiguous" if rows else "abstain"), "lookup census")
    require(all(type(m) is dict for m in sources), "manifest shape")
    seen = set()
    for row, proof in zip(rows, provenance):
        require(type(row) is dict and set(row) == FIELDS
                and all(valid_text(v) for v in row.values()), "candidate row")
        require(key(row) not in seen, "duplicate candidate identity")
        seen.add(key(row))
        require(type(proof) is dict
                and set(proof) == {"source_id", "sense_id", "manifests", "approval"}
                and key(proof) == key(row) and type(proof["manifests"]) is list,
                "candidate provenance mismatch")
        require(all(type(m) is dict and m in sources and m.get("source_id") == row["source_id"]
                    for m in proof["manifests"]), "candidate manifest mismatch")
        if row["source_id"] == "approved":
            require(type(proof["approval"]) is dict, "approval evidence missing")
        else:
            require(bool(proof["manifests"]) and proof["approval"] is None,
                    "source evidence missing")
    return rows, provenance


def normalize(text):
    return unicodedata.normalize("NFKC", text).casefold()


def spans(query):
    # Separate content anchors from ubiquitous grammatical hiragana.
    # Character overlap is only lexical evidence, never semantic validation.
    return tuple(dict.fromkeys(ANCHOR.findall(normalize(query))))


def lexical_score(query, row):
    q, word, gloss = map(normalize, (query, row["word"], row["gloss"]))
    if row["word"] == query:
        return (5, 0, 0, 0), "exact_word"
    if row["gloss"] == query:
        return (4, 0, 0, 0), "exact_gloss"
    if q == word or q == gloss:
        return (3, 0, 0, 0), "normalized_exact"
    if not JAPANESE.search(q):
        return (0, 0, 0, 0), "legacy_non_japanese"
    anchors = spans(q)
    if anchors:
        chars = tuple(dict.fromkeys("".join(anchors)))
        coverage = sum(c in gloss for c in chars)
        whole = sum(len(a) ** 2 for a in anchors if a in gloss)
        # Match a content phrase contiguously where possible. A single
        # shared grammatical kana cannot displace a content-bearing hit.
        # Earlier complete anchors are a modest, deterministic topic proxy.
        # It is not a Japanese dependency parser and can misread modifiers.
        prefix = next((len(anchors) - i for i, a in enumerate(anchors) if a in gloss), 0)
        if coverage:
            return (2, prefix, coverage, whole), "content_anchor"
    else:
        # Kana-only inputs retain their full lexical phrase (not every
        # individual kana), without claiming stemming or sense equivalence.
        phrases = tuple(p for p in KANA.findall(q) if len(p) >= 2 and p not in WEAK_KANA)
        match = max((len(p) for p in phrases if p in gloss), default=0)
        if match:
            return (1, match, 0, 0), "kana_phrase"
    return (0, 0, 0, 0), "weak_legacy_overlap"


def rank(doc):
    rows, provenance = validate(doc)
    items = []
    lookup_sha = digest(doc)
    japanese = bool(JAPANESE.search(normalize(doc["query"])))
    for i, (row, proof) in enumerate(zip(rows, provenance), 1):
        score, evidence = lexical_score(doc["query"], row)
        items.append(dict(candidate_id="j-" + digest([lookup_sha, *key(row)]),
                          legacy_rank=i, row=row, provenance=proof,
                          evidence=evidence, score=list(score)))
    if japanese:
        items.sort(key=lambda x: (tuple(-n for n in x["score"]), x["legacy_rank"]))
    for i, item in enumerate(items, 1):
        item["rank"] = i
    return dict(schema=1, scope="development lexical presentation; no admission",
                lookup_sha256=lookup_sha, query=doc["query"],
                candidates=items, sources=doc["sources"],
                candidate_limit=20, candidate_census=len(items),
                candidate_limit_reached=len(items) == 20,
                retrieval_complete=False, source_authenticity_verified=False,
                review_required=True,
                outcome="review_existing" if items else "review_no_lexical_hits",
                semantic_status="unknown", place_status="unknown", syntax_status="unknown",
                approval_status="unapproved", composition_authorized=False,
                sqlite_mutation_authorized=False, external_dispatch_authorized=False,
                formal_quality_verified=False, formal_g0_accepted=False, freeze_allowed=False)


def select(view, candidate_id, expected_view_sha256):
    """Bind a review selection to this precise view; it is not consent."""
    require(digest(view) == expected_view_sha256, "view identity changed")
    require(type(candidate_id) is str, "candidate identity")
    hits = [x for x in view["candidates"] if x["candidate_id"] == candidate_id]
    require(len(hits) == 1, "unknown candidate")
    return dict(schema=1, scope="development candidate selection; no operation",
                view_sha256=expected_view_sha256, lookup_sha256=view["lookup_sha256"],
                candidate=hits[0], approval_status="unapproved",
                separate_operation_approval_required=True, source_authenticity_verified=False,
                composition_authorized=False, sqlite_mutation_authorized=False,
                external_dispatch_authorized=False, formal_g0_accepted=False,
                freeze_allowed=False)


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("use python -I -B -S")
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--select")
    p.add_argument("--expected-view-sha256")
    a = p.parse_args()
    if (a.select is None) != (a.expected_view_sha256 is None):
        p.error("selection requires a view digest")
    try:
        view = rank(decode(sys.stdin.buffer.read(MAX_INPUT + 1)))
        result = (select(view, a.select, a.expected_view_sha256) if a.select is not None
                  else {"view": view, "view_sha256": digest(view)})
        sys.stdout.buffer.write(canonical(result) + b"\n")
        return 0
    except (ValueError, KeyError, TypeError, UnicodeError, OSError):
        print("REJECTED: invalid lexical presentation input", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

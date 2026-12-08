"""Synthetic regression of Japanese lexical presentation and native CLI parity."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile
import unittest

RANKER = Path(__file__).with_name("product_ja_ranking_v1.py")
r = runpy.run_path(str(RANKER))
SOURCE = "public-ja-ranking-fixture-v1"
ROWS = [
    ("sipna", "眠っている。"),
    ("tricu", "木。植物の種類、品種、個体などを指す。樹木である。"),
    ("blanu", "青色。"),
    ("xunre", "赤色。"),
    ("cipni", "鳥。生きている鳥。"),
    ("mlatu", "猫。ねこ。"),
    ("bajra", "走る。走っている。"),
    ("pelxu", "黄色。"),
]


def rows():
    return [dict(source_id=SOURCE, sense_id="fixture:" + word, word=word,
                 language="ja", kind="gismu", gloss=gloss) for word, gloss in ROWS]


def manifest(items):
    return dict(schema_version=1, sha256=hashlib.sha256(r["canonical"](items)).hexdigest(),
                row_count=len(items), source_id=SOURCE, language="ja",
                canonical_url="https://example.invalid/public-synthetic",
                revision="synthetic-v1", license_status="local_use_permitted")


def envelope(query, items=None):
    items = rows() if items is None else items
    m = manifest(rows())
    return dict(query=query, candidates=items,
                provenance=[dict(source_id=x["source_id"], sense_id=x["sense_id"],
                                 manifests=[m], approval=None) for x in items],
                sources=[m], retrieval="lexical_only", semantic_status="unknown",
                place_status="unknown", outcome="ambiguous" if items else "abstain",
                reason="synthetic lexical evidence")


def word_order(view):
    return [item["row"]["word"] for item in view["candidates"]]


def tokens(s):
    # Bounded port of the existing Rust tokenizer for these fixture strings.
    out, current = [], ""
    for ch in s.lower():
        cp = ord(ch)
        if 0x3040 <= cp <= 0x30ff or 0x3400 <= cp <= 0x9fff or 0xf900 <= cp <= 0xfaff:
            if current:
                out.append(current)
                current = ""
            out.append(ch)
        elif ch.isalnum():
            current += ch
        elif current:
            out.append(current)
            current = ""
    if current:
        out.append(current)
    return out


def sql_lookup(query):
    """Reproduce legacy OR/BM25 in a private volatile synthetic database."""
    items = rows()
    db = sqlite3.connect(":memory:")
    try:
        db.executescript("CREATE VIRTUAL TABLE search_fts USING fts5(tokens);")
        for i, row in enumerate(items, 1):
            db.execute("INSERT INTO search_fts(rowid,tokens) VALUES(?,?)",
                       (i, " ".join(tokens(row["word"] + " " + row["gloss"]))))
        expr = " OR ".join('"' + t + '"' for t in tokens(query))
        hits = db.execute("SELECT rowid,bm25(search_fts) AS score FROM search_fts "
                          "WHERE search_fts MATCH ? ORDER BY score,rowid", (expr,)).fetchall()
        return envelope(query, [items[i - 1] for i, _ in hits])
    finally:
        db.close()


class Tests(unittest.TestCase):
    def test_or_noise_reproduction(self):
        doc = sql_lookup("木が生えている")
        order = [x["word"] for x in doc["candidates"]]
        self.assertIn("tricu", order)
        self.assertLess(order.index("cipni"), order.index("tricu"))
        view = r["rank"](doc)
        self.assertEqual(word_order(view)[0], "tricu")
        self.assertEqual(set(word_order(view)), set(order))
        self.assertEqual(view["candidates"][0]["evidence"], "content_anchor")

    def test_content_and_kana(self):
        for query, expected in (("青い色", "blanu"), ("鳥の種類", "cipni"),
                                ("ねこ", "mlatu"), ("赤色", "xunre")):
            self.assertEqual(word_order(r["rank"](envelope(query)))[0], expected)
        view = r["rank"](envelope("ている"))
        self.assertTrue(all(x["evidence"] == "weak_legacy_overlap" for x in view["candidates"]))
        self.assertEqual(view["outcome"], "review_existing")

    def test_legacy_exact_and_provenance(self):
        for q in ("tricu", "TRICU", "unknown"):
            doc = envelope(q)
            view = r["rank"](doc)
            self.assertEqual(word_order(view), [x["word"] for x in doc["candidates"]])
        doc = envelope("青色")
        view = r["rank"](doc)
        self.assertEqual(word_order(view)[0], "blanu")
        for item in view["candidates"]:
            i = item["legacy_rank"] - 1
            self.assertEqual(item["row"], doc["candidates"][i])
            self.assertEqual(item["provenance"], doc["provenance"][i])
        self.assertEqual(view["lookup_sha256"], r["digest"](doc))

    def test_no_hits_and_candidate_limit(self):
        v = r["rank"](envelope("未知概念", []))
        self.assertEqual(v["outcome"], "review_no_lexical_hits")
        self.assertFalse(v["composition_authorized"])
        items = [dict(rows()[0], sense_id="fixture:" + str(i)) for i in range(20)]
        v = r["rank"](envelope("眠る", items))
        self.assertTrue(v["candidate_limit_reached"])
        self.assertFalse(v["retrieval_complete"])

    def test_fail_closed(self):
        doc = envelope("木が生えている")
        for corrupt in (
            dict(doc, semantic_status="verified"), dict(doc, outcome="abstain"),
            dict(doc, provenance=doc["provenance"][1:]), dict(doc, sources=[]),
            dict(doc, candidates=doc["candidates"] * 3),
        ):
            with self.assertRaises(ValueError):
                r["rank"](corrupt)
        bad = copy.deepcopy(doc)
        bad["provenance"][0]["sense_id"] = "wrong"
        with self.assertRaises(ValueError):
            r["rank"](bad)
        with self.assertRaises(ValueError):
            r["decode"](b'{"query":"a","query":"b"}')

    def test_selection_not_approval(self):
        view = r["rank"](envelope("木が生えている"))
        pin = r["digest"](view)
        ident = view["candidates"][0]["candidate_id"]
        selected = r["select"](view, ident, pin)
        self.assertEqual(selected["candidate"]["row"]["word"], "tricu")
        for field in ("composition_authorized", "sqlite_mutation_authorized",
                      "external_dispatch_authorized", "formal_g0_accepted", "freeze_allowed"):
            self.assertIs(selected[field], False)
        self.assertTrue(selected["separate_operation_approval_required"])
        with self.assertRaises(ValueError):
            r["select"](view, ident, "0" * 64)
        with self.assertRaises(ValueError):
            r["select"](r["rank"](envelope("猫")), ident,
                        r["digest"](r["rank"](envelope("猫"))))

    def test_approved_word_evidence_preserved_not_new_approval(self):
        doc = envelope("青色", rows()[2:4])
        approved = dict(source_id="approved", sense_id="local-1", word="blanyxunre",
                        language="ja", kind="lujvo", gloss="青色")
        proof = dict(source_id="approved", sense_id="local-1", manifests=[],
                     approval={"synthetic": "existing stored evidence"})
        doc["candidates"].insert(0, approved)
        doc["provenance"].insert(0, proof)
        view = r["rank"](doc)
        match = next(x for x in view["candidates"] if x["row"] == approved)
        self.assertEqual(match["provenance"], proof)
        self.assertEqual(match["evidence"], "exact_gloss")
        self.assertFalse(view["source_authenticity_verified"])
        self.assertEqual(view["approval_status"], "unapproved")
        self.assertFalse(r["select"](view, match["candidate_id"], r["digest"](view))["sqlite_mutation_authorized"])
        doc["provenance"][0]["approval"] = None
        with self.assertRaises(ValueError):
            r["rank"](doc)


def native_smoke(binary, harness=None):
    """Use only a new synthetic DB with the CI-built native CLI."""
    binary = binary.resolve(strict=True)
    items = rows()
    with tempfile.TemporaryDirectory(prefix="lexigen-ja-ranking-") as tmp:
        folder = Path(tmp)
        db, row_file, mf = folder / "fixture.sqlite", folder / "rows.json", folder / "manifest.json"
        row_file.write_bytes(r["canonical"](items))
        mf.write_bytes(r["canonical"](manifest(items)))

        def invoke(*args):
            p = subprocess.run([str(binary), *map(str, args)], cwd=folder,
                               capture_output=True, check=True, timeout=30)
            return r["decode"](p.stdout)

        assert invoke("import", db, mf, row_file)["imported"] == len(items)
        before = hashlib.sha256(db.read_bytes()).hexdigest()
        doc = invoke("lookup", db, "木が生えている")
        order = [x["word"] for x in doc["candidates"]]
        assert order.index("cipni") < order.index("tricu"), order
        view = r["rank"](doc)
        assert word_order(view)[0] == "tricu", word_order(view)
        for q, expected in (("青い色", "blanu"), ("ねこ", "mlatu"), ("tricu", "tricu")):
            assert word_order(r["rank"](invoke("lookup", db, q)))[0] == expected
        assert r["rank"](invoke("lookup", db, "非存在概念"))["outcome"] == "review_no_lexical_hits"
        # Exercise the actual versioned CLI and explicit, non-authorizing
        # candidate selection with bytes from a genuine native lookup.
        def present(*args):
            p = subprocess.run([sys.executable, "-I", "-B", "-S", str(RANKER), *args],
                               input=r["canonical"](doc), capture_output=True, check=True,
                               cwd=folder, timeout=30)
            return r["decode"](p.stdout)
        rendered = present()
        assert rendered["view"] == view
        chosen = present("--select", view["candidates"][0]["candidate_id"],
                         "--expected-view-sha256", rendered["view_sha256"])
        assert chosen["candidate"]["row"]["word"] == "tricu"
        assert chosen["sqlite_mutation_authorized"] is False
        assert hashlib.sha256(db.read_bytes()).hexdigest() == before
        print("Native synthetic import -> legacy lookup -> Japanese ranking -> explicit review selection: PASS")
        if harness is not None:
            fixture_lifecycle(binary, harness, folder, db, invoke)


def fixture_lifecycle(binary, harness, folder, db, invoke):
    """Existing public morphology fixture bridge, not actual user consent.

    No real gismu/rafsi payload, model or user database. The separate harness
    supplies only the test lexicon; the native CLI performs lookup, edit,
    revoke and history on this temporary DB.
    """
    harness = harness.resolve(strict=True)
    assert harness != binary
    g, rf = folder / "fixture-gismu.txt", folder / "fixture-rafsi.txt"
    g.write_bytes(b"melbi\nnanmu\nnamcu")
    rf.write_bytes(b"mel melbi\nnau nanmu\nna'u namcu")

    def fixture(*args, ok=True):
        env = dict(os.environ, LEXIGEN_PUBLIC_FIXTURE_ARGS=r["canonical"](list(map(str, args))).decode("utf-8"))
        p = subprocess.run([str(harness), "--exact", "public_fixture_bridge", "--nocapture"],
                           cwd=folder, env=env, stdin=subprocess.DEVNULL,
                           capture_output=True, check=True, timeout=30)
        prefix = b"PUBLIC_FIXTURE_RESPONSE "
        lines = [x[len(prefix):] for x in p.stdout.splitlines() if x.startswith(prefix)]
        assert len(lines) == 1 and not p.stderr
        result = r["decode"](lines[0])
        assert result["ok"] is ok
        return result["value"]

    def deny(*args):
        pin = hashlib.sha256(db.read_bytes()).hexdigest()
        p = subprocess.run([str(binary), *map(str, args)], cwd=folder,
                           capture_output=True, timeout=30)
        assert p.returncode != 0
        assert hashlib.sha256(db.read_bytes()).hexdigest() == pin

    # Existing candidates still suppress composition in the old native
    # morphology contract. Absence is only a review trigger in the adapter.
    existing = fixture("compose-multi", db, g, rf, "青色", "melbi", "nanmu")
    assert existing["outcome"] == "ambiguous"
    query = "zzsyntheticunmatched"
    no_hit = r["rank"](invoke("lookup", db, query))
    assert no_hit["outcome"] == "review_no_lexical_hits" and not no_hit["composition_authorized"]
    composed = fixture("compose-multi", db, g, rf, query, "melbi", "nanmu")
    candidate = next(x for x in composed["candidates"] if x["word"] == "melnau")
    assert candidate["components"] == ["melbi", "nanmu"]
    assert fixture("decompose-multi", g, rf, "melnau")["candidates"] == [candidate]
    assert fixture("decompose-multi", g, rf, "melyynau")["candidates"] == []
    fixture("compose-multi", db, g, rf, query, "unknown", "nanmu", ok=False)
    sense = "ja-rank-fixture-1"
    args = ("approve-multi", db, g, rf, "melnau", "合成試験用語義", sense, "melbi", "nanmu")
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    fixture(*args, ok=False)
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before
    # Explicit test-only approval flag: this is not an actual user decision.
    approval = fixture(*args, "--approve")
    assert approval["approval_status"] == "approved_local_only"
    exact = r["rank"](invoke("lookup", db, "melnau"))
    assert exact["candidates"][0]["row"]["source_id"] == "approved"
    assert exact["candidates"][0]["provenance"]["approval"] == approval["evidence"]
    assert not exact["sqlite_mutation_authorized"]
    deny("edit-approved", db, sense, "1", "編集済み合成語義")
    edit = invoke("edit-approved", db, sense, "1", "編集済み合成語義", "--approve")
    assert edit["revision"] == 2
    view = r["rank"](invoke("lookup", db, "melnau"))
    assert view["candidates"][0]["row"]["gloss"] == "編集済み合成語義"
    deny("revoke-approved", db, sense, "2")
    assert invoke("revoke-approved", db, sense, "2", "--revoke")["revision"] == 3
    assert not any(x["row"]["word"] == "melnau" for x in
                   r["rank"](invoke("lookup", db, "melnau"))["candidates"])
    assert [x["action"] for x in invoke("history", db, sense)["history"]] == ["approved", "edited", "revoked"]
    print("Native + test-only morphology fixture: existing priority, generation/decomposition, rejected unapproved operations, approval/edit/revoke/history and exact re-search PASS")


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--binary", type=Path)
    p.add_argument("--fixture-harness", type=Path)
    args = p.parse_args()
    if args.fixture_harness and not args.binary:
        p.error("--fixture-harness requires --binary")
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    if not result.wasSuccessful():
        return 1
    if args.binary:
        native_smoke(args.binary, args.fixture_harness)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

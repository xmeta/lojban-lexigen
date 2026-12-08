"""Prepare locally authored Japanese draft glosses for the existing Store import.

This is a D1 corpus preparation tool, not translation certification, a rights
grant, a release exporter, or a database writer. Input annotations must be
project-authored (or separately cleared) local drafts, not a community export.
Use the resulting snapshots only in a new, explicitly chosen development
dictionary. The English source remains separate and unchanged.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
LLG_SHA = "8ed9bb118efc9a632acfa9428614f57e1e53f17818b325ccf16638559f4eadb9"
LLG_URL = "https://www.lojban.org/publications/wordlists/gismu.txt"
LLG_LICENSE = "https://www.lojban.org/publications/wordlists/public_domain.txt"
SOURCE = "LLG-JA-DRAFT"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def unique(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = val
    return result


def load(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def bounded(path, max_bytes):
    if not path.is_file() or path.is_symlink():
        raise ValueError("ordinary input file required")
    with path.open("rb") as f:
        raw = f.read(max_bytes + 1)
    if not raw or len(raw) > max_bytes:
        raise ValueError("input size")
    return raw


def project(source_rows, annotations):
    if type(source_rows) is not list or type(annotations) is not list or not annotations:
        raise ValueError("expected nonempty annotation list")
    by_word = {}
    for row in source_rows:
        if (type(row) is not dict or set(row) !=
                {"source_id", "sense_id", "word", "language", "kind", "gloss"}):
            raise ValueError("source row schema")
        word = row["word"]
        if (type(word) is not str or not re.fullmatch("[a-z]{5}", word)
                or word in by_word or row["source_id"] != "LLG-G"
                or row["sense_id"] != "gismu:" + word or row["language"] != "en"
                or row["kind"] != "gismu" or type(row["gloss"]) is not str
                or not row["gloss"].strip()):
            raise ValueError("source row identity")
        by_word[word] = row
    translated = {}
    for entry in annotations:
        if type(entry) is not dict or set(entry) != {"word", "gloss"}:
            raise ValueError("annotation schema")
        word, gloss = entry["word"], entry["gloss"]
        if type(word) is not str or word not in by_word or word in translated:
            raise ValueError("unknown or duplicate annotated gismu")
        if (type(gloss) is not str or not gloss.strip() or len(gloss) > 2000
                or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF or c == "\ufffd" for c in gloss)
                or not re.search(r"[\u3040-\u30ff\u3400-\u9fff]", gloss)):
            raise ValueError("invalid Japanese gloss")
        translated[word] = gloss
    rows, links = [], []
    for word, gloss in sorted(translated.items()):
        original = by_word[word]
        sense = "gismu:" + word
        rows.append(dict(source_id=SOURCE, sense_id=sense, word=word,
                         language="ja", kind="gismu", gloss=gloss))
        links.append(dict(sense_id=sense, original_source_id="LLG-G",
                          original_sense_id=original["sense_id"],
                          original_gloss_sha256=sha(original["gloss"].encode("utf-8")),
                          review_status="unreviewed"))
    return rows, links


def manifest_for(row_bytes, row_count, draft_digest):
    return dict(schema_version=1, sha256=sha(row_bytes), row_count=row_count,
                source_id=SOURCE, language="ja", canonical_url=LLG_URL,
                revision="1994-09-26 LLG; local unreviewed Japanese drafts " + draft_digest,
                license_status="local_use_permitted")


def prepare(source, annotations, output, *, authored_local):
    # The source is the existing D0 normalized LLG snapshot, not a new source
    # format or another rights workflow. The caller supplies authored drafts.
    if authored_local is not True:
        raise ValueError("local author scope must be explicitly declared")
    source_raw = bounded(source, 2 * 1024**2)
    if sha(source_raw) != LLG_SHA:
        raise ValueError("expected fixed normalized LLG snapshot")
    source_rows = load(source_raw)
    if len(source_rows) != 1342:
        raise ValueError("unexpected LLG row count")
    draft_raw = bounded(annotations, 4 * 1024**2)
    rows, links = project(source_rows, load(draft_raw))
    row_bytes = encode(rows)
    draft_digest = sha(draft_raw)
    manifest = manifest_for(row_bytes, len(rows), draft_digest)
    audit = dict(scope="locally authored unreviewed draft; D1 development only",
                 caller_declares_local_authorship=True, independent_authorship_verified=False,
                 source_sha256=LLG_SHA, draft_sha256=draft_digest,
                 normalized_sha256=manifest["sha256"], source_url=LLG_URL,
                 source_license_url=LLG_LICENSE,
                 attribution="Derived from preliminary language definition materials of The Logical Language Group, Inc.",
                 source_rows=len(source_rows), draft_rows=len(rows), links=links,
                 translation_quality_verified=False, sqlite_import_performed=False,
                 sqlite_mutation_authorized=False, redistribution_authorized=False,
                 formal_g0_accepted=False, freeze_allowed=False)
    output.mkdir(mode=0o700, exist_ok=False)
    for name, raw in (("rows.json", row_bytes), ("manifest.json", encode(manifest)),
                      ("draft-provenance.json", encode(audit))):
        with (output / name).open("xb") as f:
            f.write(raw)
    return {k: v for k, v in audit.items() if k != "links"}


class Tests(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(source_id="LLG-G", sense_id="gismu:blanu",
                          word="blanu", language="en", kind="gismu", gloss="blue"),
                     dict(source_id="LLG-G", sense_id="gismu:pelxu",
                          word="pelxu", language="en", kind="gismu", gloss="yellow")]
        self.drafts = [dict(word="pelxu", gloss="黄色"), dict(word="blanu", gloss="青色")]

    def test_determinism_and_provenance(self):
        rows, links = project(self.rows, self.drafts)
        self.assertEqual((rows, links), project(list(reversed(self.rows)), list(reversed(self.drafts))))
        self.assertEqual([x["word"] for x in rows], ["blanu", "pelxu"])
        self.assertEqual(rows[0]["source_id"], SOURCE)
        self.assertEqual(links[0]["original_gloss_sha256"], sha(b"blue"))
        self.assertEqual(links[0]["review_status"], "unreviewed")

    def test_unknown_duplicate_and_invalid(self):
        for draft in ([], [dict(word="xxxxx", gloss="未知")], self.drafts * 2,
                      [dict(word="blanu", gloss="blue")], [dict(word="blanu", gloss="青\0")],
                      [dict(word="blanu", gloss="青", approved=True)]):
            with self.assertRaises(ValueError):
                project(self.rows, draft)

    def test_source_identity_and_json(self):
        for bad in (self.rows * 2, [dict(self.rows[0], source_id="LS-JA")],
                    [dict(self.rows[0], sense_id="other")]):
            with self.assertRaises(ValueError):
                project(bad, self.drafts)
        with self.assertRaises(ValueError):
            load(b'{"word":"blanu","word":"pelxu"}')

    def test_author_scope_before_read(self):
        with self.assertRaisesRegex(ValueError, "author scope"):
            prepare(Path("missing"), Path("missing"), Path("missing"), authored_local=False)


def native_smoke(binary):
    """CI-only synthetic corpus; exercises the existing native import/lookup."""
    binary = binary.resolve(strict=True)
    fixture = [dict(source_id="LLG-G", sense_id="gismu:blanu",
                    word="blanu", language="en", kind="gismu", gloss="blue"),
               dict(source_id="LLG-G", sense_id="gismu:pelxu",
                    word="pelxu", language="en", kind="gismu", gloss="yellow")]
    annotations = [dict(word="blanu", gloss="青い色"), dict(word="pelxu", gloss="黄色")]
    rows, _ = project(fixture, annotations)
    raw = encode(rows)
    manifest = manifest_for(raw, len(rows), sha(encode(annotations)))
    with tempfile.TemporaryDirectory(prefix="lexigen-ja-draft-fixture-") as tmp:
        folder = Path(tmp)
        row_file, manifest_file, db = folder / "rows.json", folder / "manifest.json", folder / "fixture.sqlite"
        row_file.write_bytes(raw)
        manifest_file.write_bytes(encode(manifest))

        def invoke(*args):
            completed = subprocess.run([str(binary), *map(str, args)], check=True,
                                       capture_output=True, timeout=30, cwd=folder)
            return load(completed.stdout)

        if invoke("import", db, manifest_file, row_file)["imported"] != 2:
            raise ValueError("synthetic native import count")
        for query in ("青い色", "blanu"):
            result = invoke("lookup", db, query)
            candidates = result["candidates"]
            if (not candidates or candidates[0]["word"] != "blanu"
                    or candidates[0]["source_id"] != SOURCE
                    or result["semantic_status"] != "unknown"
                    or result["outcome"] != "ambiguous"):
                raise ValueError("draft native lookup mismatch")
            if not any(m["sha256"] == manifest["sha256"] for m in result["sources"]):
                raise ValueError("draft provenance absent")
        if invoke("lookup", db, "非存在概念")["candidates"]:
            raise ValueError("unexpected unrelated synthetic candidate")
        print("Synthetic native draft import/lookup: 2 rows, Japanese/exact/absent queries PASS; no user DB")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--source", type=Path)
    p.add_argument("--drafts", type=Path)
    p.add_argument("--output")
    p.add_argument("--binary", type=Path, help="with --self-test: CI-supplied native CLI")
    p.add_argument("--authored-local", action="store_true",
                   help="declare annotations are local project-authored drafts, not third-party data")
    args = p.parse_args()
    if args.self_test:
        if any((args.source, args.drafts, args.output, args.authored_local)):
            p.error("--self-test takes no input files")
        if not unittest.TextTestRunner(verbosity=2).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful():
            return 1
        if args.binary:
            native_smoke(args.binary)
        return 0
    if args.binary:
        p.error("--binary requires --self-test")
    if not args.source or not args.drafts or not args.output or not args.authored_local:
        p.error("--source, --drafts, --output, and --authored-local required")
    if not re.fullmatch(r"\.local-llg-ja-draft-[A-Za-z0-9_-]{1,80}", args.output):
        p.error("new local development directory required")
    # Local annotations must be authored/cleared for development by the caller.
    # No mutation of any existing SQLite dictionary is performed.
    result = prepare(args.source, args.drafts, ROOT / args.output, authored_local=args.authored_local)
    print(json.dumps(result, sort_keys=True, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

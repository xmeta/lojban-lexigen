"""Offline, local-use-only normalization of pinned community dictionaries.

No networking. No raw or normalized dictionary content is printed.
Only the definition and lexical identity fields are retained; optional
gloss keywords are deliberately excluded to minimize retained data.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
EN_REV = "de47055c68141c283841b1035cd7425bb32bf6ca"
SOURCES = {
    "ja": dict(filename="lensisku-ja.json", source_id="LS-JA", count=2493,
               sha256="9c8d8443c9506752fe6815f0e11f721367069f862df7b0435aa28c7dbbd686b5",
               canonical_url="https://lensisku.lojban.org/api/export/cached/ja/json",
               revision=None),
    "en": dict(filename="la-lojban-en.json", source_id="LL-EN", count=17056,
               sha256="861e71f66173b383298f6b1823e3ee1ed76db4b9c3fb97e7177de1fd7b667d35",
               canonical_url=f"https://raw.githubusercontent.com/La-Lojban/lojban/{EN_REV}/assets/dumps/en.json",
               revision=EN_REV),
}
KINDS = frozenset(("gismu", "lujvo", "fu'ivla"))
# Conservative single-word lexical filter, not a morphology validator.
WORD = re.compile(r"[abcdefgijklmnoprstuvxyz]+(?:'[abcdefgijklmnoprstuvxyz]+)*", re.ASCII)
ROW_KEYS = frozenset(("source_id","sense_id","word","language","kind","gloss"))
TERMS = ["https://lensisku.lojban.org/valsi/jaudje", "https://jbovlaste.lojban.org/"]
SOURCE_AUDIT = "https://github.com/xmeta/lojban-lexigen/blob/main/docs/SOURCES.md"
SOURCE_AUDIT_BLOB = "096f7a813962d1525fc4dae9b6bdc784d8f69561"

def sha(data):
    return hashlib.sha256(data).hexdigest()

def json_bytes(data):
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result

def reject_constant(_):
    raise ValueError("non-finite JSON constant")

def read_json(raw):
    return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)

def valid_definition(text):
    return (isinstance(text, str) and bool(text.strip()) and "\ufffd" not in text
            and not any(ord(ch) < 32 and ch not in "\n\r\t" or 0xD800 <= ord(ch) <= 0xDFFF for ch in text))

def normalize(data, language):
    source_id = SOURCES[language]["source_id"]
    if not isinstance(data, list):
        raise ValueError("expected JSON array")
    ids = set()
    counts = Counter()
    rejected = Counter()
    rows = []
    for item in data:
        if not isinstance(item, dict):
            raise ValueError("non-object dictionary entry")
        ident = item.get("definition_id")
        # Validate identity across the entire source, including excluded types.
        if type(ident) is not int or ident <= 0 or ident in ids:
            raise ValueError("missing, invalid or duplicate definition ID")
        ids.add(ident)
        kind = item.get("word_type")
        if not isinstance(kind, str):
            raise ValueError("invalid word type")
        if kind not in KINDS:
            rejected["excluded_word_type"] += 1
            continue
        word = item.get("word")
        definition = item.get("definition")
        if (not isinstance(word, str) or not WORD.fullmatch(word)
                or len(word) < 5 or word[-1] not in "aeiou"
                or word[0] not in "bcdfgjklmnprstvxz"):
            rejected["conservative_word_shape"] += 1
            continue
        if not valid_definition(definition):
            rejected["invalid_definition"] += 1
            continue
        # Construct from allowlisted scalars only; never copy or merge source records.
        rows.append(dict(source_id=source_id, sense_id=f"{language}:{ident}", word=word,
                         language=language, kind=kind, gloss=definition.strip()))
        counts[kind] += 1
    if not rows:
        raise ValueError("no eligible rows")
    audit = dict(input_count=len(data), unique_definition_ids=len(ids),
                 accepted_count=len(rows), accepted_by_kind=dict(sorted(counts.items())),
                 rejected_count=sum(rejected.values()), rejection_reasons=dict(sorted(rejected.items())))
    return rows, audit

def destination(name):
    if name.lower() in {".local-source-audit", ".local-models"} or not re.fullmatch(r"\.local-[A-Za-z0-9_-]+", name):
        raise ValueError("output must be a direct .local- directory name")
    target = ROOT / name
    if target.exists() or target.is_symlink():
        raise ValueError("output already exists")
    return target

def convert(language, output, confirm):
    if not confirm:
        raise ValueError("explicit --confirm-local-use is required")
    target = destination(output)
    source = SOURCES[language]
    raw = (ROOT / ".local-source-audit" / source["filename"]).read_bytes()
    if sha(raw) != source["sha256"]:
        raise ValueError("pinned source hash mismatch")
    data = read_json(raw)
    if not isinstance(data, list) or len(data) != source["count"]:
        raise ValueError("pinned source count mismatch")
    rows, counts = normalize(data, language)
    payload = json_bytes(rows)
    manifest = dict(schema_version=1, sha256=sha(payload), row_count=len(rows),
                    source_id=source["source_id"], language=language,
                    canonical_url=source["canonical_url"], revision=source["revision"],
                    license_status="local_use_permitted")
    audit = dict(source_id=source["source_id"], language=language,
                 canonical_url=source["canonical_url"], revision=source["revision"],
                 revision_semantics="repository commit, not dictionary export date" if language == "en" else "unknown cache revision",
                 raw_sha256=sha(raw), raw_bytes=len(raw), normalized_sha256=sha(payload),
                 normalized_bytes=len(payload), counts=counts,
                 source_audit_url=SOURCE_AUDIT, source_audit_blob=SOURCE_AUDIT_BLOB,
                 terms_evidence_urls=TERMS,
                 terms_evidence_status="public-domain posting terms previously checked by project; not a blanket export or redistribution license",
                 local_use_explicitly_confirmed=True,
                 local_use_decision="operator confirms local processing only; no publication or redistribution authorized by this workflow",
                 redistribution_verified=False, redistribution_allowed_in_workflow=False,
                 en_code_license_applied_to_data=False,
                 en_origin="repository README reports Lensisku origin; data license scope and export date unresolved" if language == "en" else None,
                 retained_fields=["word","word_type","definition_id","definition"],
                 omitted_fields="all other fields, including user, notes, gloss_keywords, place_keywords, score, rafsi, jargon, etymology, selmaho",
                 limitations=["single-word ASCII screen only, not morphology certification",
                              "source definition text retained; no guarantee of semantic accuracy or absence of incidental personal information in free text",
                              "structured place information and keyword fields omitted",
                              "source-local language-qualified IDs; no cross-language identity assumed"])
    target.mkdir()
    for filename, content in (("rows.json",payload),("manifest.json",json_bytes(manifest)),("audit.json",json_bytes(audit))):
        with (target / filename).open("xb") as handle:
            handle.write(content)
    print(json.dumps(dict(source_id=source["source_id"], raw_sha256=sha(raw),
                          normalized_sha256=sha(payload), **counts), sort_keys=True), flush=True)

class Tests(unittest.TestCase):
    def fixture(self, **updates):
        return dict(word="melbi",word_type="gismu",definition_id=123,definition="x1 is beautiful",
                    user={"name":"private-fixture"},notes="private-note",gloss_keywords=[{"word":"secret","meaning":"secret"}]) | updates
    def test_allowlist_and_language(self):
        ja,_=normalize([self.fixture()],"ja")
        en,_=normalize([self.fixture()],"en")
        self.assertEqual(set(ja[0]),ROW_KEYS)
        self.assertEqual(ja[0]["gloss"],"x1 is beautiful")
        self.assertNotEqual(ja[0]["sense_id"],en[0]["sense_id"])
        self.assertNotIn(b"private",json_bytes(ja))
        self.assertNotIn(b"secret",json_bytes(ja))
    def test_exclusions(self):
        items=[self.fixture(),self.fixture(definition_id=2,word_type="experimental gismu"),
               self.fixture(definition_id=3,word="bad word"),self.fixture(definition_id=4,definition="\x00")]
        rows,audit=normalize(items,"ja")
        self.assertEqual(len(rows),1)
        self.assertEqual(audit["rejection_reasons"],{"excluded_word_type":1,"conservative_word_shape":1,"invalid_definition":1})
    def test_identity_and_json(self):
        for ident in (123,True,0,None):
            with self.assertRaises(ValueError):
                normalize([self.fixture(),self.fixture(definition_id=ident,word_type="cmavo")],"en")
        with self.assertRaises(ValueError):
            read_json(b'{"word":"a","word":"b"}')
        with self.assertRaises(ValueError):
            read_json(b'[NaN]')
    def test_local_guard(self):
        with self.assertRaises(ValueError):
            convert("ja",".local-unused-community-fixture",False)
        for name in ("../.local-escape","tools",".local-../x",".local-source-audit",".local-models",".local-SOURCE-AUDIT"):
            with self.assertRaises(ValueError):
                destination(name)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",choices=SOURCES)
    parser.add_argument("--output")
    parser.add_argument("--confirm-local-use",action="store_true")
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not args.source:
        parser.error("--source required")
    try:
        convert(args.source,args.output or f".local-community-{args.source}",args.confirm_local_use)
    except (ValueError,OSError,UnicodeError):
        # Do not echo raw parser input, paths or source data.
        print("Community normalization refused: input, permission or output validation failed",file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":
    sys.exit(main())

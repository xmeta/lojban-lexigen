"""Offline conversion of the pinned 1994 LLG gismu list (Python stdlib only).

Columns are zero-based, half-open: word [1:6], rafsi [7:19],
English keyword [20:40], secondary gloss [41:61], definition [62:158],
classification/frequency [159:165], notes [169:].
The store's single gloss combines keyword, secondary gloss and definition
with labels; place expressions remain textual, not structured assertions.
Notes, rafsi and classification/frequency are omitted from Row. No claim
of current dictionary completeness, semantic equivalence or redistribution.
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
GISM_HASH = "f2fc4cff4f265ad02717d56733b4627ffa78c616db78dcaa44caab694e1dd5b7"
LICENSE_HASH = "9fb2ae1345252ba30999523a0980e1ae69795f5940d2fd9cea8a56c67be18a55"
SOURCE = "LLG-G"
URL = "https://www.lojban.org/publications/wordlists/gismu.txt"
LICENSE_URL = "https://www.lojban.org/publications/wordlists/public_domain.txt"
WORD = re.compile(r"[a-z]{5}")
GISMU = re.compile(r"(?:[bcdfgjklmnprstvxz][aeiou][bcdfgjklmnprstvxz]{2}[aeiou]|[bcdfgjklmnprstvxz]{2}[aeiou][bcdfgjklmnprstvxz][aeiou])")

def digest(data):
    return hashlib.sha256(data).hexdigest()

def pinned(path, expected):
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError("fixed input SHA-256 mismatch")
    return data

def parse(data):
    rows, rejected = [], Counter()
    stats = Counter()
    seen = set()
    for line_no, line in enumerate(data.decode("ascii", errors="strict").splitlines(), 1):
        stats["input_lines"] += 1
        if line_no == 1 and re.match(r"^ [0-9]{5} Lojban", line):
            rejected["header"] += 1
            continue
        token = line.split(maxsplit=1)[0] if line.strip() else ""
        if not WORD.fullmatch(token):
            rejected["non_five_letter_entry"] += 1
            continue
        stats["five_letter_candidates"] += 1
        if not GISMU.fullmatch(token):
            rejected["non_gismu_shape"] += 1
            continue
        if len(line) >= 166 and len(line) < 169:
            stats["short_no_notes_lines"] += 1
            line = line.ljust(169)
        if (len(line) < 169 or line[1:6] != token
                or any(line[i] != " " for i in (0,6,10,14,19,40,61,158,165,166,167,168))
                or not line[20:40].strip() or not line[62:158].strip()
                or not line[159:165].strip()):
            rejected["malformed_fixed_width"] += 1
            continue
        keyword = line[20:40].strip()
        secondary = line[41:61].strip()
        definition = line[62:158].strip()
        if token in seen:
            raise ValueError("duplicate accepted gismu word; cannot assign stable sense ID")
        seen.add(token)
        stats["with_secondary_gloss"] += bool(secondary)
        stats["with_notes_omitted"] += bool(line[169:].strip())
        stats["with_rafsi_omitted"] += bool(line[7:19].strip())
        stats["definition_starts_x1"] += definition.startswith("x1")
        stats["definition_other_start"] += not definition.startswith("x1")
        parts = [f"Keyword: {keyword}"]
        if secondary:
            parts.append(f"Secondary gloss: {secondary}")
        parts.append(f"Definition: {definition}")
        rows.append({"source_id":SOURCE,"sense_id":f"gismu:{token}","word":token,
                     "language":"en","kind":"gismu","gloss":"; ".join(parts)})
    stats["accepted"] = len(rows)
    stats["rejected"] = sum(rejected.values())
    return rows, dict(stats), dict(sorted(rejected.items()))

def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)+"\n").encode("utf-8")

def checked_output(name):
    # A new direct child of the project only. Existing outputs are never replaced.
    if name.lower() in {".local-source-audit", ".local-models"} or not re.fullmatch(r"\.local-[A-Za-z0-9_-]+", name):
        raise ValueError("output must be a direct .local- directory name")
    target = ROOT / name
    if target.exists() or target.is_symlink():
        raise ValueError("output directory already exists")
    return target

def convert(output_name, confirm):
    if not confirm:
        raise ValueError("explicit --confirm-local-use is required")
    target = checked_output(output_name)
    raw = pinned(ROOT / ".local-source-audit/gismu.txt", GISM_HASH)
    license_data = pinned(ROOT / ".local-source-audit/public_domain.txt", LICENSE_HASH)
    if b"placed irrevocably in the public domain" not in license_data:
        raise ValueError("expected LLG declaration absent")
    rows, counts, reasons = parse(raw)
    if (counts.get("input_lines") != 1437 or counts.get("five_letter_candidates") != 1342
            or not rows or reasons.get("malformed_fixed_width",0)):
        raise ValueError("pinned snapshot layout/count invariant failed")
    payload = json_bytes(rows)
    manifest = {"schema_version":1,"sha256":digest(payload),"row_count":len(rows),
                "source_id":SOURCE,"language":"en","canonical_url":URL,
                "revision":"1994-09-26 draft rebaseline","license_status":"local_use_permitted"}
    audit = {"source_url":URL,"source_sha256":digest(raw),"source_bytes":len(raw),
             "license_url":LICENSE_URL,"license_sha256":digest(license_data),
             "local_use_explicitly_confirmed":True,
             "license_evidence":"Pinned LLG public-domain declaration; local use only in this workflow.",
             "attribution":"Derived from preliminary Lojban language definition materials of The Logical Language Group, Inc.; contact information in pinned public_domain.txt.",
             "latest_version_verified":False,"redistribution_verified":False,
             "columns_zero_based":{"word":[1,6],"rafsi":[7,19],"keyword":[20,40],
                                    "secondary_gloss":[41,61],"definition":[62,158],
                                    "classification_frequency":[159,165],"notes":[169,None]},
             "sense_id_policy":"One source-local gismu:<word> ID per accepted row; not an official semantic ID.",
             "losses":["The Row schema has one gloss field: English keyword, secondary gloss and definition are combined with labels.",
                       "Place xN expressions remain verbatim text inside the definition; structured roles, arity and semantic validation are not produced.",
                       "Rafsi, classification/frequency, notes and original padding are omitted; notes may contain additional place information.",
                       "Five-letter shape alone does not certify official status or morphology; the pinned draft is not a complete current dictionary."],
             "counts":counts,"rejection_reasons":reasons,"normalized_sha256":digest(payload)}
    target.mkdir()
    for filename, value in (("rows.json",payload),("manifest.json",json_bytes(manifest)),("audit.json",json_bytes(audit))):
        with (target / filename).open("xb") as handle:
            handle.write(value)
    # Print aggregate data only.
    print(json.dumps({"counts":counts,"rejection_reasons":reasons,"normalized_sha256":digest(payload)},sort_keys=True))

class Tests(unittest.TestCase):
    @staticmethod
    def fixture(word="melbi", definition="x1 is beautiful to x2"):
        return f" {word} {'':12} {'beauty':20} {'pretty':20} {definition:96} {'1h  12':6}    omitted note"
    def test_fixed_width(self):
        rows, counts, reasons = parse((self.fixture()+"\n coi hello\n").encode("ascii"))
        self.assertEqual(counts["accepted"],1)
        self.assertEqual(reasons,{"non_five_letter_entry":1})
        self.assertEqual(rows[0]["sense_id"],"gismu:melbi")
        self.assertIn("x2",rows[0]["gloss"])
        self.assertNotIn("omitted note",rows[0]["gloss"])
    def test_reject_bad_boundary(self):
        s=self.fixture()
        _, counts, reasons=parse((s[:61]+"!"+s[62:]).encode("ascii"))
        self.assertEqual(counts["accepted"],0)
        self.assertEqual(reasons,{"malformed_fixed_width":1})
    def test_duplicate(self):
        with self.assertRaises(ValueError):
            parse((self.fixture()+"\n"+self.fixture()).encode("ascii"))
    def test_short_no_notes(self):
        rows, counts, reasons = parse(self.fixture()[:166].encode("ascii"))
        self.assertEqual(len(rows),1)
        self.assertEqual(counts["short_no_notes_lines"],1)
        self.assertFalse(reasons)
    def test_permissions_and_output(self):
        with self.assertRaises(ValueError):
            convert(".local-unused-fixture",False)
        for bad in ("../.local-escape","tools",".local-../x",".local-source-audit",".local-models",".local-SOURCE-AUDIT"):
            with self.assertRaises(ValueError):
                checked_output(bad)
    def test_non_ascii(self):
        with self.assertRaises(UnicodeDecodeError):
            parse(b"\xff")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--confirm-local-use",action="store_true")
    p.add_argument("--output",default=".local-llg-normalized")
    p.add_argument("--self-test",action="store_true")
    args=p.parse_args()
    if args.self_test:
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        return 0 if unittest.TextTestRunner().run(suite).wasSuccessful() else 1
    try:
        convert(args.output,args.confirm_local_use)
    except (ValueError,OSError) as exc:
        print(f"Conversion refused: {exc}",file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())

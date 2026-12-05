#!/usr/bin/env python3
"""Compare two externally authorized, pre-screened projections; emit counts only.

No source retrieval, original dictionary access, DB writes, or permission grant.
The operator must independently verify the rights receipt and the provenance of
both projections. Hash equality binds bytes, not authenticity or permission.
"""
import argparse
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest

FIELDS = (
    "definition_id", "word", "word_type", "definition", "notes", "score",
    "gloss_keywords", "place_keywords", "etymology", "jargon", "selmaho",
    "rafsi", "experimental_rafsi",
)
REQUIRED = set(FIELDS[:4])
HEADER = {"schema", "arm", "projection_stage", "producer_revision", "source_id", "language",
          "snapshot_sha256", "rights_receipt_sha256", "source_row_count",
          "excluded_counts", "unknown_count", "rows"}
STAGES = {"raw-import", "selected-definition"}
EXCLUSIONS = {"non_word", "unsupported_kind", "malformed", "rights_excluded"}
SELECTED_EXCLUSIONS = {"undefined", "not_selected"}
# Pinned jbotci WordType serde names (a331d2de, dictionary/src/lib.rs).
JBOTCI_WORD_TYPES = {
    "gismu", "experimental gismu", "lujvo", "zei-lujvo", "obsolete zei-lujvo",
    "cmavo", "experimental cmavo", "obsolete cmavo", "cmavo-compound",
    "fu'ivla", "obsolete fu'ivla", "cmevla", "obsolete cmevla",
    "bu-letteral", "phrase", "nalvla",
}
JBOTCI_PROVISIONAL_WORD_TYPES = {
    "experimental gismu", "experimental cmavo", "obsolete zei-lujvo",
    "obsolete cmavo", "obsolete fu'ivla", "obsolete cmevla", "nalvla",
}
# Pinned dictionary lookup's documented Latin cases. The full upstream
# converter includes other scripts; do not guess their equivalence.
LATIN_LOOKUP_FOLD = str.maketrans({
    **dict(zip("áéíóúýÁÉÍÓÚÝ", "aeiouyaeiouy")),
    **dict.fromkeys("hH\u2019\u02bc\ua78b\ua78c\u02bb\u02bf\u02b0\u02d2", "'"),
})
LIMIT = 32 * 1024 * 1024
MAX_ROWS = 100_000


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hex_pin(value, length=64):
    return isinstance(value, str) and bool(re.fullmatch(
        "[0-9a-f]{" + str(length) + "}", value))


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def invalid_constant(_):
    raise ValueError("non-finite number")


def text_field(value):
    return (isinstance(value, str) and len(value) <= 65_536
            and not any(0xD800 <= ord(ch) <= 0xDFFF or ch == "\ufffd"
                        or (ord(ch) < 32 and ch not in "\r\n\t") for ch in value))


def entry_id(value):
    require(isinstance(value, str) and bool(re.fullmatch(r"[1-9][0-9]{0,19}", value))
            and int(value) < 2**64, "invalid definition ID")
    return value


def validate_row(row):
    require(isinstance(row, dict) and REQUIRED <= row.keys()
            and row.keys() <= set(FIELDS), "row field set")
    identifier = entry_id(row["definition_id"])
    for key in ("word", "word_type", "definition"):
        require(text_field(row[key]), "invalid required text")
    require(bool(row["word"] and row["word_type"]), "empty word identity")
    for key in ("notes", "etymology", "jargon", "selmaho"):
        require(row.get(key) is None or text_field(row[key]), "invalid optional text")
    score = row.get("score")
    require(score is None or (type(score) is int or
            (type(score) is Decimal and score.is_finite())), "invalid score")
    for key in ("gloss_keywords", "place_keywords"):
        value = row.get(key)
        require(value is None or (isinstance(value, list) and len(value) <= 4096
                and all(isinstance(x, dict) and "word" in x
                        and x.keys() <= {"word", "meaning"}
                        and text_field(x["word"])
                        and (x.get("meaning") is None or text_field(x["meaning"]))
                        for x in value)), "invalid keyword projection")
    for key in ("rafsi", "experimental_rafsi"):
        value = row.get(key)
        require(value is None or (isinstance(value, list) and len(value) <= 4096
                and all(text_field(x) and x for x in value)), "invalid rafsi projection")
    return identifier


def jbotci_latin_rafsi_key(form):
    folded = form.translate(LATIN_LOOKUP_FOLD)
    require(bool(re.fullmatch(r"[a-pr-vx-zA-PR-VX-Z0-9',. \t\r\n]+", folded)),
            "unsupported jbotci lookup spelling; custodian verification required")
    parts = re.split(r"[. \t\r\n]+", folded.lower())
    key = " ".join(part.replace(",", "") for part in parts if part.replace(",", ""))
    require(bool(key), "empty jbotci lookup key")
    return key


def validate_jbotci_rafsi(row):
    official = row.get("rafsi") or []
    experimental = row.get("experimental_rafsi") or []
    require(not official or row["word_type"] not in JBOTCI_PROVISIONAL_WORD_TYPES,
            "jbotci rafsi standing mismatch")
    # This is a row-local importer invariant, not a cross-row conflict rule.
    if official and experimental:
        require(not (set(official) & set(experimental)), "jbotci rafsi listed twice")
        require(not ({jbotci_latin_rafsi_key(x) for x in official} &
                     {jbotci_latin_rafsi_key(x) for x in experimental}),
                "jbotci rafsi listed twice after lookup normalization")


def parse_projection(raw, digest, arm, revision, source, language, snapshot, rights,
                     source_count, stage):
    require(len(raw) <= LIMIT and hex_pin(digest) and sha(raw) == digest,
            "projection hash or size mismatch")
    require(hex_pin(revision, 40) and hex_pin(snapshot) and hex_pin(rights),
            "invalid external pin")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                     parse_float=Decimal, parse_constant=invalid_constant)
    require(isinstance(doc, dict) and set(doc) == HEADER
            and type(doc["schema"]) is int and doc["schema"] == 2, "projection header")
    require(stage in STAGES and doc["projection_stage"] == stage, "projection stage binding")
    require((doc["arm"], doc["producer_revision"], doc["source_id"], doc["language"],
             doc["snapshot_sha256"], doc["rights_receipt_sha256"]) ==
            (arm, revision, source, language, snapshot, rights), "projection binding")
    rows = doc["rows"]
    unknown = doc["unknown_count"]
    excluded = doc["excluded_counts"]
    require(type(source_count) is int and 0 < source_count <= MAX_ROWS
            and type(doc["source_row_count"]) is int
            and doc["source_row_count"] == source_count, "source census binding")
    allowed_exclusions = EXCLUSIONS | (SELECTED_EXCLUSIONS if stage == "selected-definition" else set())
    require(isinstance(excluded, dict) and excluded.keys() <= allowed_exclusions
            and all(type(n) is int and 0 < n <= source_count for n in excluded.values()),
            "invalid exclusion counts")
    require(isinstance(rows, list) and type(unknown) is int
            and 0 <= unknown <= source_count
            and len(rows) + unknown + sum(excluded.values()) == source_count,
            "projection census")
    indexed = {}
    selected_words = set()
    for row in rows:
        identifier = validate_row(row)
        require(identifier not in indexed, "duplicate definition ID")
        if arm == "jbotci":
            require(row["word_type"] in JBOTCI_WORD_TYPES, "invalid jbotci word type")
            validate_jbotci_rafsi(row)
            if stage == "selected-definition":
                require(bool(row["definition"]), "undefined selected jbotci row")
                require(row["word"] not in selected_words, "duplicate selected jbotci word")
                selected_words.add(row["word"])
        indexed[identifier] = row
    return indexed, unknown, excluded


def claim_index(rows):
    out = defaultdict(set)
    absent = Counter()
    for row in rows.values():
        for key, standing in (("rafsi", "official"), ("experimental_rafsi", "experimental")):
            if key not in row:
                absent[key + "_absent"] += 1
            elif row[key] is None:
                absent[key + "_null"] += 1
            else:
                for form in row[key]:
                    out[form].add((row["word"], standing))
    return out, dict(absent)


def compare(left, right, source_count):
    a, ua, ea = left
    b, ub, eb = right
    known_ids = a.keys() | b.keys()
    require(type(source_count) is int and 0 < source_count <= MAX_ROWS
            and len(known_ids) <= source_count, "combined ID census")
    counts = dict(equal=0, missing_right=0, right_only=0, conflict=0,
                  provenance_unknown=ua + ub)
    field_diffs = Counter()
    for identifier in known_ids:
        if identifier not in a:
            counts["right_only"] += 1
        elif identifier not in b:
            counts["missing_right"] += 1
        elif a[identifier] == b[identifier]:
            counts["equal"] += 1
        else:
            counts["conflict"] += 1
            for key in FIELDS:
                x, y = a[identifier], b[identifier]
                if (key in x) != (key in y) or (key in x and x[key] != y[key]):
                    field_diffs[key] += 1
    claims_a, absent_a = claim_index(a)
    claims_b, absent_b = claim_index(b)
    claim_counts = dict(equal=0, missing_left=0, missing_right=0,
                        owner_conflict=0, standing_conflict=0, both_conflict=0)
    for form in claims_a.keys() | claims_b.keys():
        first, second = claims_a.get(form, set()), claims_b.get(form, set())
        union = first | second
        owner_conflict = len({owner for owner, _ in union}) > 1
        standing_conflict = len({standing for _, standing in union}) > 1
        if owner_conflict and standing_conflict:
            claim_counts["both_conflict"] += 1
        elif owner_conflict:
            claim_counts["owner_conflict"] += 1
        elif standing_conflict:
            claim_counts["standing_conflict"] += 1
        elif not first:
            claim_counts["missing_left"] += 1
        elif not second:
            claim_counts["missing_right"] += 1
        else:
            claim_counts["equal"] += 1
    return dict(scope="authorized-projection-comparison-only",
                known_id_union_count=len(known_ids), provenance_unknown_unit="arm-observations",
                left_known=len(a), right_known=len(b), left_unknown=ua, right_unknown=ub,
                left_excluded_counts=ea, right_excluded_counts=eb,
                sense_counts=counts, field_difference_counts=dict(field_diffs),
                rafsi_counts=claim_counts, left_rafsi_missing_fields=absent_a,
                right_rafsi_missing_fields=absent_b,
                rafsi_fields_complete_for_known_rows=not (absent_a or absent_b),
                rights_verified=False, provenance_authenticated=False,
                formal_g0_accepted=False)


def read_bounded(path):
    with Path(path).open("rb") as handle:
        raw = handle.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "projection too large")
    return raw


class Tests(unittest.TestCase):
    def projection(self, arm, rows, unknown=0, **changes):
        doc = dict(schema=2, arm=arm, projection_stage="raw-import",
                   producer_revision="a"*40, source_id="fixture",
                   language="ja", snapshot_sha256="b"*64, rights_receipt_sha256="c"*64,
                   rows=rows, unknown_count=unknown, source_row_count=4,
                   excluded_counts=({"unsupported_kind":4-len(rows)-unknown}
                                    if len(rows)+unknown < 4 else {}))
        doc.update(changes)
        return json.dumps(doc).encode()

    def parse(self, raw, arm, digest=None, stage="raw-import"):
        return parse_projection(raw, digest or sha(raw), arm, "a"*40,
                                "fixture", "ja", "b"*64, "c"*64, 4, stage)

    def row(self, identifier, word="fixture", **fields):
        return dict(definition_id=str(identifier), word=word, word_type="gismu",
                    definition="synthetic", **fields)

    def test_senses_and_missing_fields(self):
        a = self.parse(self.projection("lexigen", [self.row(1), self.row(2),
                                                  self.row(3, notes=None)]), "lexigen")
        b = self.parse(self.projection("jbotci", [self.row(1), self.row(3, notes=""),
                                                  self.row(4)], 1), "jbotci")
        result = compare(a, b, 4)
        self.assertEqual(result["sense_counts"], dict(equal=1, missing_right=1,
                          right_only=1, conflict=1, provenance_unknown=1))
        self.assertEqual(result["field_difference_counts"], {"notes": 1})
        self.assertEqual(result["known_id_union_count"], 4)
        self.assertEqual(result["provenance_unknown_unit"], "arm-observations")
        self.assertFalse(result["rafsi_fields_complete_for_known_rows"])
        self.assertEqual(result["left_excluded_counts"], {"unsupported_kind":1})
        self.assertFalse(result["formal_g0_accepted"])
        self.assertFalse(result["rights_verified"])

    def test_rafsi_conflict_axes_and_duplicate_claims(self):
        a = self.parse(self.projection("lexigen", [
            self.row(1, "x", rafsi=["a", "b", "c", "d"], experimental_rafsi=[]),
            self.row(2, "x", rafsi=["a"], experimental_rafsi=[])]), "lexigen")
        b = self.parse(self.projection("jbotci", [
            self.row(1, "x", rafsi=["a"], experimental_rafsi=["d"]),
            self.row(2, "y", rafsi=["c"], experimental_rafsi=[])]), "jbotci")
        result = compare(a, b, 4)
        self.assertTrue(result["rafsi_fields_complete_for_known_rows"])
        self.assertEqual(result["rafsi_counts"], dict(equal=1, missing_left=0,
                         missing_right=1, owner_conflict=1, standing_conflict=1,
                         both_conflict=0))

    def test_pin_and_cross_arm_rejected(self):
        raw = self.projection("lexigen", [self.row(1)])
        with self.assertRaises(ValueError):
            self.parse(raw, "lexigen", "0"*64)
        with self.assertRaises(ValueError):
            self.parse(raw, "jbotci")
        for field, value in (("snapshot_sha256", "0"*64), ("language", "en"),
                             ("rights_receipt_sha256", "0"*64)):
            with self.assertRaises(ValueError):
                self.parse(self.projection("lexigen", [self.row(1)], **{field: value}), "lexigen")

    def test_unknown_keys_and_duplicate_ids_rejected(self):
        for rows in ([self.row(1), self.row(1)],
                     [self.row(1, user={"username": "synthetic"})],
                     [self.row(1, place_keywords=[{"word":"x", "meaning":None, "user":"x"}])],
                     [self.row(1, score=True)], [self.row(0)]):
            with self.assertRaises(ValueError):
                self.parse(self.projection("lexigen", rows), "lexigen")

    def test_duplicate_json_key_and_nonfinite_rejected(self):
        raw = self.projection("lexigen", [self.row(1)])
        with self.assertRaises(ValueError):
            self.parse(raw.replace(b'"schema": 2', b'"schema": 2, "schema": 2'), "lexigen")
        with self.assertRaises(ValueError):
            self.parse(self.projection("lexigen", [self.row(1, score=float("nan"))]), "lexigen")

    def test_absent_null_and_empty_distinct(self):
        a = self.parse(self.projection("lexigen", [self.row(1)]), "lexigen")
        for notes in (None, ""):
            b = self.parse(self.projection("jbotci", [self.row(1, notes=notes)]), "jbotci")
            self.assertEqual(compare(a, b, 4)["field_difference_counts"], {"notes": 1})

    def test_census_rejects_unaccounted_or_unknown_exclusions(self):
        for changes in ({"source_row_count":5}, {"excluded_counts":{}},
                        {"excluded_counts":{"invented":3}},
                        {"excluded_counts":{"malformed":True}}):
            with self.assertRaises(ValueError):
                self.parse(self.projection("lexigen", [self.row(1)], **changes), "lexigen")

    def test_combined_id_census_rejected(self):
        a = self.parse(self.projection("lexigen", [self.row(i) for i in range(1, 5)]),
                       "lexigen")
        b = self.parse(self.projection("jbotci", [self.row(i) for i in range(5, 9)]),
                       "jbotci")
        with self.assertRaisesRegex(ValueError, "combined ID census"):
            compare(a, b, 4)

    def test_stage_and_selection_exclusion_bound(self):
        raw = self.projection("lexigen", [self.row(1)])
        selected = self.projection("jbotci", [self.row(1)],
                                   projection_stage="selected-definition",
                                   excluded_counts={"not_selected": 3})
        with self.assertRaisesRegex(ValueError, "projection stage binding"):
            self.parse(selected, "jbotci")
        with self.assertRaisesRegex(ValueError, "projection stage binding"):
            self.parse(raw, "lexigen", stage="selected-definition")
        with self.assertRaisesRegex(ValueError, "invalid exclusion counts"):
            self.parse(self.projection("lexigen", [self.row(1)],
                                       excluded_counts={"not_selected": 3}), "lexigen")
        accepted = self.parse(selected, "jbotci", stage="selected-definition")
        self.assertEqual(accepted[2], {"not_selected": 3})
        with self.assertRaisesRegex(ValueError, "projection header"):
            self.parse(self.projection("lexigen", [self.row(1)], schema=1), "lexigen")
    def test_jbotci_stage_invariants(self):
        for kind in ("wiki", "invented"):
            row = self.row(1)
            row["word_type"] = kind
            for stage in STAGES:
                with self.assertRaisesRegex(ValueError, "invalid jbotci word type"):
                    self.parse(self.projection("jbotci", [row], projection_stage=stage),
                               "jbotci", stage=stage)
        empty = self.row(1)
        empty["definition"] = ""
        self.parse(self.projection("jbotci", [empty]), "jbotci")
        for rows, reason in (([empty], "undefined selected"),
                             ([self.row(1), self.row(2)], "duplicate selected")):
            with self.assertRaisesRegex(ValueError, reason):
                self.parse(self.projection("jbotci", rows, projection_stage="selected-definition"),
                           "jbotci", stage="selected-definition")
        # Exact spellings, not lookup-normalized spellings, are compared.
        rows = [self.row(1, "broda"), self.row(2, "Broda")]
        self.parse(self.projection("jbotci", rows, projection_stage="selected-definition"),
                   "jbotci", stage="selected-definition")
        self.parse(self.projection("jbotci", [self.row(1), self.row(2)]), "jbotci")

    def test_undefined_and_ranked_out_census(self):
        exclusions = {"undefined": 1, "not_selected": 2}
        for arm in ("lexigen", "jbotci"):
            raw = self.projection(arm, [self.row(1)], excluded_counts=exclusions)
            with self.assertRaisesRegex(ValueError, "invalid exclusion counts"):
                self.parse(raw, arm)
            selected = self.projection(arm, [self.row(1)],
                                       projection_stage="selected-definition",
                                       excluded_counts=exclusions)
            self.assertEqual(self.parse(selected, arm, stage="selected-definition")[2],
                             exclusions)

    def test_keyword_meaning_presence(self):
        for key in ("gloss_keywords", "place_keywords"):
            left = self.parse(self.projection("lexigen", [
                self.row(1, **{key: [{"word": "fixture"}]})]), "lexigen")
            for meaning in (None, ""):
                right = self.parse(self.projection("jbotci", [
                    self.row(1, **{key: [{"word": "fixture", "meaning": meaning}]})]), "jbotci")
                self.assertEqual(compare(left, right, 4)["field_difference_counts"], {key: 1})
            for invalid in ({"meaning": None}, {"word": "x", "user": "x"},
                            {"word": "x", "meaning": False}):
                with self.assertRaises(ValueError):
                    self.parse(self.projection("jbotci", [
                        self.row(1, **{key: [invalid]})]), "jbotci")

    def test_jbotci_rafsi_standing_and_row_local_overlap(self):
        for stage in STAGES:
            def parse(rows, arm="jbotci"):
                return self.parse(self.projection(arm, rows, projection_stage=stage),
                                  arm, stage=stage)
            for kind in JBOTCI_PROVISIONAL_WORD_TYPES:
                row = self.row(1, rafsi=["bad"])
                row["word_type"] = kind
                with self.assertRaisesRegex(ValueError, "standing mismatch"):
                    parse([row])
                parse([row], "lexigen")
                row["experimental_rafsi"] = row.pop("rafsi")
                parse([row])
            for a, b in (("bad", "bad"), ("ma'z", "mahz"),
                         ("ma'z", "ma’z"), ("maz", "ma,z"),
                         ("maz", "MÁZ")):
                with self.assertRaisesRegex(ValueError, "listed twice"):
                    parse([self.row(1, rafsi=[a], experimental_rafsi=[b])])
            for alias in "hH\u2019\u02bc\ua78b\ua78c\u02bb\u02bf\u02b0\u02d2":
                with self.assertRaisesRegex(ValueError, "listed twice"):
                    parse([self.row(1, rafsi=["ma'z"], experimental_rafsi=["ma"+alias+"z"])])
            parse([self.row(1, rafsi=["bad"], experimental_rafsi=["baz"])])
            with self.assertRaisesRegex(ValueError, "unsupported jbotci lookup"):
                parse([self.row(1, rafsi=["bad"], experimental_rafsi=["бад"])])
            # Keep cross-row conflict observations; the importer checks per row.
            rows = [self.row(1, "broda", rafsi=["bad"]),
                    self.row(2, "brode", experimental_rafsi=["bad"])]
            parsed = parse(rows)
            self.assertEqual(compare(parsed, parsed, 4)["rafsi_counts"]["both_conflict"], 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--confirm-authorized-local-projections", action="store_true")
    for key in ("left", "right", "left-sha256", "right-sha256", "left-revision",
                "right-revision", "source", "language", "snapshot-sha256",
                "rights-receipt-sha256"):
        parser.add_argument("--" + key)
    parser.add_argument("--source-row-count", type=int)
    parser.add_argument("--stage", choices=sorted(STAGES))
    args = parser.parse_args()
    if args.self_test:
        require(not any(v for k, v in vars(args).items() if k != "self_test"),
                "self-test mode only")
        unittest.main(argv=["g0_snapshot_audit"], exit=True)
    require(args.confirm_authorized_local_projections and all(
        v for k, v in vars(args).items() if k != "self_test"), "explicit authorization and pins required")
    require(bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args.source))
            and bool(re.fullmatch(r"[a-z]{2,8}", args.language)), "source identity")
    common = (args.source, args.language, args.snapshot_sha256, args.rights_receipt_sha256,
              args.source_row_count, args.stage)
    left = parse_projection(read_bounded(args.left), args.left_sha256,
                            "lexigen", args.left_revision, *common)
    right = parse_projection(read_bounded(args.right), args.right_sha256,
                             "jbotci", args.right_revision, *common)
    result = compare(left, right, args.source_row_count)
    result.update(left_sha256=args.left_sha256, right_sha256=args.right_sha256,
                  snapshot_sha256=args.snapshot_sha256, rights_receipt_sha256=args.rights_receipt_sha256,
                  left_revision=args.left_revision, right_revision=args.right_revision,
                  source_row_count=args.source_row_count, source_id=args.source,
                  language=args.language, projection_stage=args.stage, projection_schema=2)
    print(json.dumps(result, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, RecursionError, InvalidOperation, OverflowError):
        # Never echo path, row, source text, or exception details from input.
        print("G0 projection audit rejected input", file=sys.stderr)
        sys.exit(2)

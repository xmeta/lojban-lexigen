#!/usr/bin/env python3
"""G0 synthetic-only dictionary mapping check; no file/network/DB access.

This is not a production importer, a privacy filter for arbitrary text, or
evidence of an actual Lensisku snapshot comparison.
"""
from copy import deepcopy
import unittest

FIELDS = (
    "definition_id", "word", "word_type", "definition", "notes", "score",
    "gloss_keywords", "place_keywords", "etymology", "jargon", "selmaho",
    "rafsi", "experimental_rafsi",
)


def project(row):
    # Only the already-authorized synthetic projection. Presence is encoded by
    # keys, so absent, null and empty are distinguishable. No contributor field.
    return {key: deepcopy(row[key]) for key in FIELDS if key in row}


def index(rows, source, snapshot):
    """Fixture rows use explicit provenance, never match by spelling alone."""
    known, unknown = {}, 0
    for record in rows:
        if record.get("source") != source or record.get("snapshot") != snapshot:
            unknown += 1
            continue
        data = project(record["entry"])
        identifier = data["definition_id"]
        if type(identifier) is not int or not 0 <= identifier < 2**64:
            raise ValueError("invalid definition ID")
        key = (source, str(identifier))
        if key in known:
            raise ValueError("duplicate definition ID")
        known[key] = data
    return known, unknown


def compare(left, right, source, snapshot):
    a, unknown_a = index(left, source, snapshot)
    b, unknown_b = index(right, source, snapshot)
    counts = dict(equal=0, missing_right=0, conflict=0, right_only=0,
                  provenance_unknown=unknown_a + unknown_b)
    for key in a.keys() | b.keys():
        if key not in a:
            counts["right_only"] += 1
        elif key not in b:
            counts["missing_right"] += 1
        elif a[key] == b[key]:
            counts["equal"] += 1
        else:
            counts["conflict"] += 1
    return counts


def rafsi_diff(left, right):
    """Compare form -> set of (owner, standing) on a synthetic common snapshot."""
    def grouped(claims):
        out = {}
        for form, owner, standing in claims:
            if standing not in {"official", "experimental"}:
                raise ValueError("unknown standing")
            out.setdefault(form, set()).add((owner, standing))
        return out

    a, b = grouped(left), grouped(right)
    result = dict(equal=0, missing=0, owner_conflict=0, standing_conflict=0)
    for form in a.keys() | b.keys():
        first, second = a.get(form, set()), b.get(form, set())
        both = first | second
        if len({owner for owner, _ in both}) > 1:
            result["owner_conflict"] += 1
        elif len({standing for _, standing in both}) > 1:
            result["standing_conflict"] += 1
        elif first != second:
            result["missing"] += 1
        else:
            result["equal"] += 1
    return result


def fixture(identifier, word="fixture-word", definition="synthetic meaning",
            snapshot="fixture-A"):
    return {
        "source": "fixture-ja", "snapshot": snapshot,
        "entry": {
            "definition_id": identifier, "word": word, "word_type": "gismu",
            "definition": definition, "notes": None, "score": 0.0,
            "gloss_keywords": [{"word": "synthetic", "meaning": None}],
            "place_keywords": [], "rafsi": [], "experimental_rafsi": [],
            "user": {"username": "synthetic-user", "realname": "synthetic-name"},
            "unrecognized": "synthetic-unknown",
        },
    }


class FixtureTests(unittest.TestCase):
    def test_projection_roundtrip_and_exclusion(self):
        row = fixture(1)["entry"]
        expected = {
            "definition_id": 1, "word": "fixture-word", "word_type": "gismu",
            "definition": "synthetic meaning", "notes": None, "score": 0.0,
            "gloss_keywords": [{"word": "synthetic", "meaning": None}],
            "place_keywords": [], "rafsi": [], "experimental_rafsi": [],
        }
        projected = project(row)
        self.assertEqual(projected, expected)
        self.assertEqual(project(projected), expected)
        self.assertNotIn("etymology", projected)
        row["gloss_keywords"][0]["word"] = "changed"
        self.assertEqual(projected, expected)

    def test_same_word_distinct_ids_and_diff_counts(self):
        left = [fixture(1), fixture(2), fixture(3, word="fixture-other")]
        right = [fixture(1), fixture(3, word="fixture-other",
                                   definition="different"),
                 fixture(4), fixture(5, snapshot="unverified")]
        self.assertEqual(compare(left, right, "fixture-ja", "fixture-A"), {
            "equal": 1, "missing_right": 1, "conflict": 1,
            "right_only": 1, "provenance_unknown": 1,
        })

    def test_duplicate_id_and_invalid_id_rejected(self):
        with self.assertRaises(ValueError):
            index([fixture(1), fixture(1)], "fixture-ja", "fixture-A")
        for identifier in (True, -1, 2**64, "1"):
            with self.assertRaises(ValueError):
                index([fixture(identifier)], "fixture-ja", "fixture-A")

    def test_absent_null_empty_are_not_equivalent(self):
        a, b = fixture(1), fixture(1)
        del b["entry"]["notes"]
        self.assertEqual(compare([a], [b], "fixture-ja", "fixture-A")["conflict"], 1)
        b["entry"]["notes"] = ""
        self.assertEqual(compare([a], [b], "fixture-ja", "fixture-A")["conflict"], 1)

    def test_rafsi_claims(self):
        left = [("a", "owner-1", "official"), ("b", "owner-1", "official"),
                ("c", "owner-1", "official"), ("d", "owner-1", "official")]
        right = [("a", "owner-1", "official"), ("c", "owner-2", "official"),
                 ("d", "owner-1", "experimental")]
        self.assertEqual(rafsi_diff(left, right), {
            "equal": 1, "missing": 1, "owner_conflict": 1, "standing_conflict": 1,
        })
        # Intra-arm conflict remains visible even when both arms agree.
        self.assertEqual(rafsi_diff(left + [("d", "owner-1", "experimental")],
                                    left)["standing_conflict"], 1)
        with self.assertRaises(ValueError):
            rafsi_diff([("a", "owner-1", "unknown")], [])


if __name__ == "__main__":
    unittest.main()

"""Recorded public history regression tests; no upstream network access."""
import copy
import json
import unittest

import verify_g0_cpython16_historical_ref as v


class Tests(unittest.TestCase):
    def setUp(self):
        self.raw = v.read_fixed(v.DELTA)
        self.baseline = v.read_fixed(v.BASELINE)
        self.delta = v.decode(self.raw)

    def test_exact(self):
        result = v.validate(self.raw, self.baseline)
        self.assertEqual(result["recorded_public_text_pins"], 2)
        self.assertEqual(result["recorded_exact_ref_404_observations"], 3)
        for key, value in result.items():
            if type(value) is bool:
                self.assertIs(value, key == "recorded_metadata_consistent")

    def test_raw_pins(self):
        with self.assertRaisesRegex(ValueError, "byte pin"):
            v.validate(self.raw + b" ", self.baseline)
        with self.assertRaisesRegex(ValueError, "byte pin"):
            v.validate(self.raw, self.baseline + b" ")

    def test_strict_json(self):
        for raw in (b'{"schema":1,"schema":1}', b'{"schema":NaN}',
                    b'{"schema":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                v.validate(raw, self.baseline)

    def test_false_promotions(self):
        for key in ("historical_revision_verified", "regex_inherited_code_mapping_verified",
                    "archive_notice_verified", "source_archive_accessed", "wheel_payload_accessed",
                    "execution_authorized", "redistribution_authorized", "formal_g0_accepted"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "canonical delta"):
                d = dict(self.delta, **{key: True})
                v.validate_document(d, self.baseline)

    def test_historical_tag_not_git_revision(self):
        mutations = [dict(self.delta, historical_git_revision="a" * 40),
                     dict(self.delta, historical_release=dict(self.delta["historical_release"],
                          historical_vcs="Git")),
                     dict(self.delta, historical_release=dict(self.delta["historical_release"],
                          final_tag="r16b1")),
                     dict(self.delta, historical_release=dict(self.delta["historical_release"],
                          registry_reports_no_branch_or_tag=False))]
        for d in mutations:
            with self.assertRaisesRegex(ValueError, "canonical delta"):
                v.validate_document(d, self.baseline)

    def test_nested_pins_and_observations(self):
        for change in ("source", "license", "ref", "type", "unknown"):
            d = copy.deepcopy(self.delta)
            if change == "source":
                d["publisher_sources"]["files"][0]["sha256"] = "a" * 64
            elif change == "license":
                d["baseline"]["final_license_handle"] = "1895.22/1011"
            elif change == "ref":
                d["bounded_current_ref_observations"]["refs"][0]["http_status"] = 200
            elif change == "type":
                d["schema"] = True
            else:
                d["publisher_sources"]["files"][0]["unverified_extra"] = True
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "canonical delta"):
                v.validate_document(d, self.baseline)

    def test_reserialized(self):
        raw = json.dumps(self.delta, separators=(",", ":")).encode()
        with self.assertRaisesRegex(ValueError, "byte pin"):
            v.validate(raw, self.baseline)


if __name__ == "__main__":
    unittest.main()

import copy
import json
import unittest
import g0_selected_rights_v3 as v


def fixture():
    asset = dict(id="selected-numpy", kind="wheel", version="2.3.5",
                 source_url="https://example.invalid/selected.whl",
                 filename="selected.whl", sha256="1" * 64)
    row = dict(identity=asset.copy(), license="BSD-3-Clause", applicability="established",
               basis=[dict(url="https://example.invalid/license", sha256="2" * 64)],
               decisions={op: dict(status="allow" if op != "redistribute" else "unknown",
                                   conditions=["synthetic local-use condition"])
                          for op in v.OPERATIONS})
    return dict(schema=3, evidence_kind="synthetic", assets=[row]), [asset]


def run(doc, selected, op="execute"):
    raw = json.dumps(doc).encode("utf8")
    return v.validate_operation(review_bytes=raw, review_sha256=v.digest(raw),
                                operation=op, expected_assets=selected)


class Tests(unittest.TestCase):
    def test_selected_only(self):
        doc, selected = fixture()
        result = run(doc, selected)
        self.assertEqual(result["selected_asset_count"], 1)
        self.assertTrue(result["rights_assessment_allows"])
        for key in ("operational_authorized", "artifact_bytes_verified", "review_authenticity_verified",
                    "redistribution_authorized", "formal_g0_accepted", "freeze_allowed"):
            self.assertIs(result[key], False)

    def test_separate_redistribution(self):
        doc, selected = fixture()
        self.assertFalse(run(doc, selected, "redistribute")["rights_assessment_allows"])

    def test_missing_license(self):
        doc, selected = fixture()
        doc["assets"][0]["license"] = None
        with self.assertRaises(ValueError):
            run(doc, selected)

    def test_unknown_scope(self):
        doc, selected = fixture()
        doc["assets"][0]["applicability"] = "unknown"
        with self.assertRaises(ValueError):
            run(doc, selected)

    def test_missing_evidence(self):
        doc, selected = fixture()
        doc["assets"][0]["basis"] = []
        with self.assertRaises(ValueError):
            run(doc, selected)

    def test_missing_conditions(self):
        doc, selected = fixture()
        doc["assets"][0]["decisions"]["execute"]["conditions"] = []
        with self.assertRaises(ValueError):
            run(doc, selected)

    def test_wrong_asset(self):
        doc, selected = fixture()
        doc["assets"][0]["identity"]["sha256"] = "3" * 64
        with self.assertRaises(ValueError):
            run(doc, selected)

    def test_missing_asset(self):
        doc, selected = fixture()
        doc["assets"] = []
        with self.assertRaises(ValueError):
            run(doc, selected)

    def test_extra_asset(self):
        doc, selected = fixture()
        other = copy.deepcopy(doc["assets"][0])
        other["identity"]["id"] = "unselected"
        doc["assets"].append(other)
        with self.assertRaises(ValueError):
            run(doc, selected)

    def test_duplicate_asset(self):
        doc, selected = fixture()
        doc["assets"].append(copy.deepcopy(doc["assets"][0]))
        with self.assertRaises(ValueError):
            run(doc, selected)

    def test_wrong_pin(self):
        doc, selected = fixture()
        with self.assertRaises(ValueError):
            v.validate_operation(review_bytes=json.dumps(doc).encode(), review_sha256="3"*64,
                                 operation="execute", expected_assets=selected)

    def test_no_implicit_approval(self):
        doc, selected = fixture()
        doc["assets"][0]["decisions"]["execute"]["status"] = "unknown"
        self.assertFalse(run(doc, selected)["rights_assessment_allows"])


if __name__ == "__main__":
    unittest.main()

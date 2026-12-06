"""Synthetic-only policy checks. No filesystem, DB or product runner."""
import copy
import unittest

import product_user_query_dismissal_v2 as v2


class DismissalTests(unittest.TestCase):
    def setUp(self):
        self.base = {"request_sha256": "c" * 64, "request": {
            "query": "青い花の架空概念", "existing": [
                {"id": "s0", "row": {"word": "blanu", "gloss": "青い"}},
                {"id": "s1", "row": {"word": "xrula", "gloss": "花"}}],
            "roots": [{"id": "g0", "row": {"word": "blanu", "gloss": "青い"}},
                      {"id": "g1", "row": {"word": "xrula", "gloss": "花"}}]},
            "result": {"outcome": "ambiguous", "model_status": "not_requested",
                       "approval_status": "unapproved", "new_candidates": [],
                       "semantic_status": "unknown", "place_status": "unknown",
                       "syntax_status": "unknown", "existing_candidates": []}}
        self.sync_evidence()
        self.sel = {"scope": v2.SCOPE, "request_sha256": "a" * 64,
                    "baseline_evidence_sha256": "b" * 64,
                    "baseline_request_sha256": "c" * 64,
                    "baseline_stdout_sha256": v2.digest(v2.canonical(self.base)),
                    "mode": "compose", "dismissed_existing_ids": ["s0", "s1"],
                    "ids": ["g0", "g1"], "relation": "modifier", "definition": "架空語義"}

    def sync_evidence(self):
        self.base["result"]["existing_candidates"] = [
            {"candidate_id": x["id"], "row": copy.deepcopy(x["row"])}
            for x in self.base["request"]["existing"]]

    def invoke(self, *, fresh=None, raw=None, rebind=True, **pins):
        b = v2.canonical(self.base)
        if rebind:
            self.sel["baseline_stdout_sha256"] = v2.digest(b)
        s = v2.canonical(self.sel) if raw is None else raw
        args = dict(request_sha256="a" * 64, baseline_evidence_sha256="b" * 64,
                    selection_sha256=v2.digest(s))
        args.update(pins)
        return v2.prepare(s, reviewed_baseline_raw=b,
                          fresh_baseline_raw=b if fresh is None else fresh, **args)

    def test_explicit_full_dismissal_yields_only_draft(self):
        result = self.invoke()
        self.assertEqual(result["decision"]["selection"]["component_ids"], ["g0", "g1"])
        self.assertEqual(result["decision"]["selection"]["existing_ids"], [])
        self.assertFalse(result["adoption_eligible"])
        self.assertFalse(result["auto_published"])
        self.assertEqual(result["approval_status"], "unapproved")
        self.assertEqual(result["dismissed_existing_ids"], ["s0", "s1"])
        self.assertTrue(all(result[k] == "unknown" for k in
                            ("semantic_status", "place_status", "syntax_status")))

    def test_no_partial_duplicate_unknown_or_automatic_dismissal(self):
        for ids in ([], ["s0"], ["s0", "s0"], ["s0", "s9"], ["s0", "s1", "s2"]):
            with self.subTest(ids=ids):
                self.sel["dismissed_existing_ids"] = ids
                with self.assertRaisesRegex(ValueError, "dismissal_census"):
                    self.invoke()

    def test_exact_gloss_or_word_protected(self):
        for field in ("word", "gloss"):
            with self.subTest(field=field):
                self.base["request"]["existing"][0]["row"][field] = self.base["request"]["query"]
                self.sync_evidence()
                with self.assertRaisesRegex(ValueError, "exact_existing_requires_review"):
                    self.invoke()

    def test_stale_baseline_bytes_even_if_same_json(self):
        with self.assertRaisesRegex(ValueError, "fresh_baseline_changed"):
            self.invoke(fresh=v2.canonical(self.base) + b" ")

    def test_stale_review_pin(self):
        self.sel["baseline_stdout_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "stale_selection"):
            self.invoke(rebind=False)

    def test_external_pins_not_taken_from_selection(self):
        for field in ("request_sha256", "baseline_evidence_sha256", "selection_sha256"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.invoke(**{field: "0" * 64})

    def test_changed_candidate_evidence(self):
        self.base["result"]["existing_candidates"][0]["row"]["gloss"] = "改変"
        with self.assertRaisesRegex(ValueError, "baseline_evidence_census"):
            self.invoke()

    def test_duplicate_baseline_identity(self):
        self.base["request"]["existing"][1]["id"] = "s0"
        self.sync_evidence()
        with self.assertRaisesRegex(ValueError, "candidate_identity"):
            self.invoke()

    def test_fallback(self):
        self.base["index_status"] = "lexical_fallback"
        with self.assertRaisesRegex(ValueError, "fallback"):
            self.invoke()

    def test_non_neutral_baseline(self):
        self.base["result"]["approval_status"] = "approved"
        with self.assertRaisesRegex(ValueError, "nonneutral_baseline"):
            self.invoke()

    def test_legacy_scope_not_reused(self):
        self.sel["scope"] = "current-Q explicit user query v1; non-LLM; no adoption"
        with self.assertRaisesRegex(ValueError, "stale_selection"):
            self.invoke()

    def test_approval_field_not_admitted(self):
        self.sel["confirm_local_adoption"] = True
        with self.assertRaisesRegex(ValueError, "selection_schema"):
            self.invoke()

    def test_unknown_components(self):
        self.sel["ids"] = ["g0", "g9"]
        with self.assertRaisesRegex(ValueError, "component_ids"):
            self.invoke()

    def test_duplicate_json_key(self):
        with self.assertRaisesRegex(ValueError, "duplicate_json_key"):
            self.invoke(raw=b'{"scope":1,"scope":2}')

    def test_no_existing_use_legacy_route(self):
        self.base["request"]["existing"] = []
        self.sync_evidence()
        with self.assertRaisesRegex(ValueError, "use_v1_for_empty_existing"):
            self.invoke()


if __name__ == "__main__":
    unittest.main(verbosity=2)

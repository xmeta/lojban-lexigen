"""Independent in-memory mutations of the fixed public boundary evidence."""
import base64
import copy
import json
import unittest

import verify_g0_project_private_boundary as v


class BoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = v.EVIDENCE.read_bytes()
        cls.doc = json.loads(cls.raw)

    def mutation(self, mutate, message):
        d = copy.deepcopy(self.doc)
        mutate(d)
        # Exercise semantic checks separately, not just the outer hash pin.
        with self.assertRaisesRegex(ValueError, message):
            v.verify_semantics(d)

    def test_exact(self):
        r = v.verify(self.raw)
        self.assertEqual(r["tree_counts"], [229, 242])
        self.assertEqual(r["blob_counts"], [221, 234])
        self.assertEqual(r["diff_files"], 18)
        self.assertEqual(r["project_license"], "BLOCKED")
        self.assertEqual(r["private_rust_assets"], "BLOCKED")
        self.assertTrue(all(x is False for x in r["permissions"].values()))

    def test_raw_pin(self):
        with self.assertRaisesRegex(ValueError, "raw evidence pin"):
            v.verify(self.raw + b" ")

    def test_duplicate_key(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            v.verify(b'{"scope":1,"scope":2}')

    def test_nonfinite(self):
        with self.assertRaisesRegex(ValueError, "nonfinite"):
            v.verify(b'{"x":NaN}')

    def test_permission_promotion(self):
        for key in v.PERMISSIONS:
            with self.subTest(key=key):
                self.mutation(lambda d: d["permissions"].__setitem__(key, True), "permission promotion")

    def test_permission_zero_not_false(self):
        self.mutation(lambda d: d["permissions"].__setitem__("formal_g0_accepted", 0), "permission promotion")

    def test_scope(self):
        self.mutation(lambda d: d.__setitem__("scope", "license cleared"), "scope changed")

    def test_truncated(self):
        self.mutation(lambda d: d["trees"][1].__setitem__("truncated", True), "completeness")

    def test_missing_tree_entry(self):
        self.mutation(lambda d: d["trees"][1]["entries"].pop(), "tree count")

    def test_duplicate_tree_entry(self):
        self.mutation(lambda d: d["trees"][1]["entries"].__setitem__(1, d["trees"][1]["entries"][0]), "duplicate tree path")

    def test_tree_hash_mutation(self):
        self.mutation(lambda d: d["trees"][1]["entries"][0].__setitem__("sha", "0"*40), "tree hash")

    def test_license_path_injection(self):
        def mutate(d):
            entry = next(e for e in d["trees"][1]["entries"] if e["path"]==".gitattributes")
            entry["path"] = "LICENSE"
        self.mutation(mutate, "tree hash")

    def test_diff_missing(self):
        self.mutation(lambda d: d["diff"]["files"].pop(), "diff/tree mismatch")

    def test_diff_status(self):
        self.mutation(lambda d: d["diff"]["files"][0].__setitem__("status", "removed"), "diff/tree mismatch")

    def test_manifest_license_injection(self):
        def mutate(d):
            e=d["sources"]["Cargo.toml"]
            raw=base64.b64decode(e["b64"]).replace(b"publish = false", b'publish = false\nlicense = "MIT"')
            e["b64"]=base64.b64encode(raw).decode()
        self.mutation(mutate, "source pin")

    def test_lock_git_injection(self):
        def mutate(d):
            e=d["sources"]["Cargo.lock"]
            raw=base64.b64decode(e["b64"]).replace(b"registry+https://github.com/rust-lang/crates.io-index", b"git+https://example.invalid/repo",1)
            e["b64"]=base64.b64encode(raw).decode()
        self.mutation(mutate, "source pin")

    def test_adr_pin(self):
        self.mutation(lambda d: d["sources"]["docs/adr/0001-private-validation-boundary.md"].__setitem__("b64", "YQ=="), "source pin")


if __name__ == "__main__":
    unittest.main()


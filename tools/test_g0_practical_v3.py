"""Selected policy, active route, admission and historical-boundary regressions."""
import contextlib
import hashlib
import io
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g0_practical_selection_v3 as s
import g0_selected_dictionary_v3 as d
import native_runtime_selected_v3 as n
import product_g0_input_preflight_v4 as p
import run_product_managed_entry_v12 as m
import verify_g0_admission_ledger_v3 as ledger


class Selection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.profiles = {x: s.preflight(x, "infer") for x in s.PROFILES}

    def test_numpy_only(self):
        f = self.profiles["numpy-reference"]
        self.assertEqual([x["name"] for x in f["selection"]["wheels"]], ["numpy"])
        self.assertTrue(f["rights_assessment_allows"])
        self.assertFalse(f["operational_authorized"])

    def test_qwen_closure(self):
        f = self.profiles["qwen/0.6b"]
        self.assertEqual(f["selection"]["selected_count"], 34)
        self.assertEqual(len(f["model_files"]), 8)
        self.assertFalse(f["rights_assessment_allows"])

    def test_bekko_supplement(self):
        f = self.profiles["bekko/a8m"]
        self.assertEqual(f["selection"]["selected_count"], 28)
        self.assertTrue({"onnxruntime", "protobuf", "flatbuffers"} <=
                        {r["name"] for r in f["selection"]["wheels"]})
        self.assertFalse(f["rights_assessment_allows"])

    def test_non_lfs_identity(self):
        files = self.profiles["qwen/0.6b"]["model_files"]
        rows = [r["identity"] for r in files if r["identity"]["sha256"] is None]
        self.assertTrue(rows)
        core = s.module(s.CORE)
        for r in rows:
            self.assertEqual(len(r["git_blob_sha1"]), 40)
            with self.assertRaises(ValueError):
                core.identity(dict(r, kind="wheel"))
            with self.assertRaises(ValueError):
                core.identity(dict(r, sha256="1"*64))

    def test_model_assessment_not_operation(self):
        f = s.preflight("qwen/0.6b", "fetch-model")
        self.assertTrue(f["rights_assessment_allows"])
        self.assertFalse(f["actual_artifact_verified"])
        self.assertFalse(f["operational_authorized"])
        self.assertFalse(s.preflight("bekko/a8m", "inspect-model")["rights_assessment_allows"])

    def test_no_redistribution(self):
        for x in s.PROFILES:
            self.assertFalse(s.preflight(x, "redistribute")["rights_assessment_allows"])

    def test_wrong_profile(self):
        with self.assertRaises(ValueError):
            s.preflight("qwen/4b", "infer")

    def test_wrong_platform(self):
        f = self.profiles["numpy-reference"]
        with self.assertRaises(ValueError):
            s.preflight("numpy-reference", "install", dict(f["selection"]["environment"], sys_platform="win32"))

    def test_unknown_stage(self):
        with self.assertRaises(ValueError):
            s.preflight("numpy-reference", "sqlite-import")

    def test_preflight_no_production(self):
        f = p.preflight("numpy-reference", "install")
        self.assertTrue(f["rights_assessment_allows"])
        for k in ("production_authorized", "sqlite_mutation_authorized", "external_dispatch_authorized",
                  "operator_approval_verified", "freeze_allowed"):
            self.assertIs(f[k], False)

    def test_ledger(self):
        f = ledger.build()
        self.assertEqual((f["gate_count"], f["blocked_gate_count"], f["not_adopted_gate_count"], f["met_gate_count"]),
                         (8, 6, 1, 1))
        self.assertFalse(f["acceptance"]["formal_g0_accepted"])
        self.assertEqual(f["deferred_additional_assurance"]["issue"], 130)
        self.assertEqual(json.loads(ledger.EVIDENCE.read_bytes()), f)


class Operations(unittest.TestCase):
    def test_admission_selected_scope(self):
        f = s.preflight("numpy-reference", "install")
        n.admit(f)
        for key, value in (("rights_assessment_allows", False),
                           ("operational_authorized", True),
                           ("formal_g0_accepted", True)):
            with self.assertRaises(ValueError):
                n.admit(dict(f, **{key: value}))
        with self.assertRaises(ValueError):
            n.admit(dict(f, selection=dict(f["selection"], metadata_closure_complete=False)))

    def test_blocked_install_before_artifact_read(self):
        f = s.preflight("qwen/0.6b", "install")
        with patch.object(n, "current_environment", return_value=f["selection"]["environment"]), \
             patch.object(n, "verify_wheels", side_effect=AssertionError("read")):
            with self.assertRaisesRegex(ValueError, "rights/closure"):
                n.install("qwen/0.6b", ".local-practical-runtime-test", "nonexistent", "net:[1]")

    def test_blocked_infer_before_artifact_read(self):
        f = s.preflight("bekko/a8m", "infer")
        with patch.object(n, "current_environment", return_value=f["selection"]["environment"]), \
             patch.object(n, "verify_model", side_effect=AssertionError("read")):
            with self.assertRaisesRegex(ValueError, "rights/closure"):
                n.infer("bekko/a8m", ".local-practical-runtime-test", "nonexistent", None, None, "net:[1]")

    def test_dictionary_invalid_output_before_read(self):
        with patch.object(d, "_read_sources", side_effect=AssertionError("read")):
            with self.assertRaises(ValueError):
                d.execute("nonexistent", "inspect", "../escape")
            with self.assertRaises(ValueError):
                d.execute("nonexistent", "redistribute", ".local-llg-practical-x")

    def test_dictionary_inspect_log_and_fresh_output(self):
        with tempfile.TemporaryDirectory() as td, patch.object(d, "ROOT", Path(td).resolve()):
            name = ".local-llg-practical-test"
            with patch.object(d, "_read_sources", return_value={"gismu.txt": b"synthetic"}):
                d.execute(td, "inspect", name)
            folder = Path(td) / name
            self.assertTrue((folder / "operation.json").is_file())
            self.assertTrue((folder / "audit.json").is_file())
            with patch.object(d, "_read_sources", side_effect=AssertionError("read")):
                with self.assertRaises(ValueError):
                    d.execute(td, "inspect", name)

    def test_blocked_inspect_before_read(self):
        f = s.preflight("bekko/a8m", "inspect-model")
        with patch.object(n, "current_environment", return_value=f["selection"]["environment"]), patch.object(n, "verify_model", side_effect=AssertionError("read")):
            with self.assertRaisesRegex(ValueError, "rights/closure"):
                n.inspect_model("bekko/a8m", ".local-practical-runtime-test")

    def test_isolated_child_loads_only_pinned_local_module(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            tools = root / "tools"
            tools.mkdir()
            site = root / "site-packages"
            site.mkdir()
            marker = root / "shadow-ran"
            evil = "from pathlib import Path\nPath(" + repr(str(marker)) + ").touch()\n"
            for directory in (tools, site):
                (directory / "bekko_reference").mkdir()
                (directory / "bekko_reference" / "__init__.py").write_text(evil, encoding="utf8")
            (tools / "hashlib.py").write_text(evil, encoding="utf8")
            (site / "sitecustomize.py").write_text(evil, encoding="utf8")
            (site / "shadow.pth").write_text("import sitecustomize\n", encoding="utf8")
            dep = tools / "bekko_reference.py"
            dep.write_bytes(b"VALUE = 'fixed'\n")
            entry = tools / "openvino_reference.py"
            entry.write_bytes(b"import bekko_reference as ref\nassert ref.VALUE == 'fixed'\nprint('fixed-ok')\n")
            pins = {"tools/bekko_reference.py": n.sha(dep.read_bytes()),
                    "tools/openvino_reference.py": n.sha(entry.read_bytes())}
            env = dict(os.environ, PYTHONPATH=str(tools))
            command = [sys.executable, "-I", "-B", "-S", "-c", n.ISOLATED_BOOTSTRAP,
                       str(root), str(site), "tools/openvino_reference.py", json.dumps(pins),
                       json.dumps(["tools/bekko_reference.py"]), "self-test"]
            result = subprocess.run(command, cwd=tools, env=env, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), b"fixed-ok")
            self.assertFalse(marker.exists())
            dep.write_text(evil, encoding="utf8")
            result = subprocess.run(command, cwd=tools, env=env, capture_output=True, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"source pin", result.stderr)
            self.assertFalse(marker.exists())

    def test_all_runtime_child_routes_are_isolated(self):
        with patch.object(n, "safe", return_value=Path("/verified/site-packages")):
            for name in ("tools/bekko_reference.py", "tools/openvino_reference.py", "tools/local_semantic.py"):
                argv = n.isolated_argv(Path("/venv/bin/python"), name, ["synthetic"])
                self.assertEqual(argv[1:5], ["-I", "-B", "-S", "-c"])
                self.assertEqual(argv[-1], "synthetic")
                self.assertIn(name, json.loads(argv[9]))
            with self.assertRaises(ValueError):
                n.isolated_argv(Path("/venv/bin/python"), "tools/unverified.py", [])

    def test_dictionary_exact_digest(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "a"
            f.write_bytes(b"abc")
            self.assertEqual(d.capture(f, 3, hashlib.sha256(b"abc").hexdigest(), 3), b"abc")
            with self.assertRaises(ValueError):
                d.capture(f, 3, "0"*64, 3)

    def test_dictionary_reject_wrong_declaration(self):
        with self.assertRaises(ValueError):
            d.review(b"public domain")

    def test_invalid_attempt(self):
        with self.assertRaises(ValueError):
            n.local_attempt("../test", False)

    def test_managed_route_refusals(self):
        for op in ("external-dispatch", "sqlite-import", "approve", "redistribute", "arbitrary"):
            with self.assertRaises(ValueError):
                m.dispatch([op])

    def test_managed_selected_preflight(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            m.dispatch(["runtime", "preflight", "numpy-reference", "--stage", "install"])
        f = json.loads(out.getvalue())
        self.assertTrue(f["rights_assessment_allows"])
        self.assertFalse(f["operational_authorized"])

    def test_managed_dictionary_rejects_invalid_output(self):
        with self.assertRaises(ValueError):
            m.dispatch(["dictionary", "inspect", "--source-dir", "nonexistent", "--output", "../escape"])


if __name__ == "__main__":
    unittest.main()

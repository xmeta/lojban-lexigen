#!/usr/bin/env python3
"""Independent black-box regression tests for the G0 runtime evidence validator."""
import copy
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import verify_g0_runtime_acceptance as g0


class IndependentAcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = g0.read_documents()

    def mutated(self, callback):
        docs = copy.deepcopy(self.docs)
        callback(docs)
        return docs

    def test_00_positive_evidence(self):
        self.assertFalse(g0.validate_all(copy.deepcopy(self.docs))["formal_g0_accepted"])

    def test_01_source_artifact_identity(self):
        d = self.mutated(lambda x: x["rights"]["unattested_pypi_source_linkage"]["source_rows"][0].update(
            filename="fake.whl", locked_sha256="0" * 64))
        with self.assertRaises(ValueError):
            g0.validate_rights(d["rights"], d["wheel_ledger"])

    def test_02_rights_gate_cannot_be_promoted(self):
        d = self.mutated(lambda x: x["rights"]["unchanged_admission"].update(formal_gate_passed=True))
        with self.assertRaises(ValueError):
            g0.validate_rights(d["rights"], d["wheel_ledger"])

    def test_03_runtime_source_pin(self):
        d = self.mutated(lambda x: x["runtime"]["source_pins"][0].update(
            git_blob_sha1="0" * 40, raw_sha256="0" * 64))
        with self.assertRaises(ValueError):
            g0.validate_runtime(d["runtime"])

    def test_04_qwen_model_digest(self):
        d = self.mutated(lambda x: x["runtime"]["runtime_selection"]["qwen_generation"]["candidates"][0]["files"]["model.safetensors"].update(
            sha256="0" * 64))
        with self.assertRaises(ValueError):
            g0.validate_runtime(d["runtime"])

    def test_05_dictionary_redistribution(self):
        d = self.mutated(lambda x: x["runtime"]["dictionary_selection"]["morphology_inputs"][0].update(
            project_redistribution_admitted=True))
        with self.assertRaises(ValueError):
            g0.validate_runtime(d["runtime"])

    def test_06_bekko_payload_and_inference(self):
        d = self.mutated(lambda x: x["runtime"]["runtime_selection"]["bekko_embedding"].update(
            inference_executed=True, model_payload_acquired=True))
        with self.assertRaises(ValueError):
            g0.validate_runtime(d["runtime"])

    def test_07_cold_model_load_contract(self):
        d = self.mutated(lambda x: x["performance"]["performance_measurement_protocol"]["cold"].update(
            includes_model_load=False))
        with self.assertRaises(ValueError):
            g0.validate_performance(d["performance"], g0.EXPECTED_SHA256["protocol"])

    def test_08_disk_arithmetic(self):
        d = self.mutated(lambda x: x["resources"]["host"].update(workspace_drive_free_bytes=0))
        with self.assertRaises(ValueError):
            g0.validate_resources(d["resources"])

    def test_09_resource_acceptance_promotion(self):
        d = self.mutated(lambda x: x["resources"]["acceptance"].update(
            formal_g0_accepted=True, freeze_allowed=True))
        with self.assertRaises(ValueError):
            g0.validate_resources(d["resources"])

    def test_10_crypto_count_promotion(self):
        d = self.mutated(lambda x: x["residual"]["gates"]["wheel_rights_and_provenance"]["evidence"].update(
            formal_independent_crypto_verified=15))
        with self.assertRaises(ValueError):
            g0.validate_residual(d["residual"], d)

    def test_11_residual_evidence_replacement(self):
        d = self.mutated(lambda x: x["residual"]["evidence_files"]["source_rights_supplement"].update(
            sha256="0" * 64))
        with self.assertRaises(ValueError):
            g0.validate_residual(d["residual"], d)

    def test_12_unregistered_bootstrap_seed(self):
        d = self.mutated(lambda x: x["performance"]["evaluation_design"]["bootstrap"].update(seed=10000))
        with self.assertRaises(ValueError):
            g0.validate_performance(d["performance"], g0.EXPECTED_SHA256["protocol"])

    def test_13_unregistered_warmup_policy(self):
        d = self.mutated(lambda x: x["performance"]["performance_measurement_protocol"]["warm"].update(
            warmup_policy={"count": 12}))
        with self.assertRaises(ValueError):
            g0.validate_performance(d["performance"], g0.EXPECTED_SHA256["protocol"])

    def test_14_unregistered_index_repetitions(self):
        d = self.mutated(lambda x: x["performance"]["performance_measurement_protocol"].update(
            index_build_update_repetitions=10))
        with self.assertRaises(ValueError):
            g0.validate_performance(d["performance"], g0.EXPECTED_SHA256["protocol"])

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            g0.parse_json(b'{"a":1,"a":2}')

    def test_nonfinite_json_values_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-finite JSON constant"):
            g0.parse_json(b'{"a":Infinity}')

    def test_unknown_document_field_is_rejected(self):
        for key in g0.FILES:
            d = self.mutated(lambda x: x[key].update(unexpected="field"))
            with self.subTest(document=key):
                with self.assertRaisesRegex(ValueError, "canonical evidence document mutated"):
                    g0.validate_all(d)

    def test_semantically_equivalent_json_reserialization_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in g0.FILES.values():
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(g0.ROOT / relative, target)
            path = root / g0.FILES["graph"]
            parsed = json.loads(path.read_text(encoding="utf-8"))
            path.write_text(json.dumps(parsed, sort_keys=False, indent=4) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "fixed evidence/source SHA-256 pin mismatch"):
                g0.read_documents(root)

    def test_git_tree_root_is_reconstructed(self):
        self.assertEqual(g0.validate_manifest_tree(self.docs["manifest_tree"]),
                         "0e023ec10b521805838957179a24d9f02b72f4f5")

    def test_git_tree_entry_tampering_is_rejected(self):
        d = copy.deepcopy(self.docs["manifest_tree"])
        d["entries"][0]["sha"] = "0" * 40
        with self.assertRaises(ValueError):
            g0.validate_manifest_tree(d)

    def test_runtime_source_pin_tampering_is_rejected(self):
        path = "tools/bekko_reference.py"
        raw = (g0.ROOT / path).read_bytes()
        with self.assertRaisesRegex(ValueError, "raw/blob pin mismatch"):
            g0.validate_source_bytes(path, raw + b"\n")

    def test_runtime_source_reader_uses_fixed_main_revision(self):
        with patch.object(g0.subprocess, "run",
                          return_value=SimpleNamespace(returncode=0, stdout=b"fixed-main-bytes")) as run:
            self.assertEqual(g0.read_fixed_main_source_bytes("docs/RELEASE_READINESS.md"),
                             b"fixed-main-bytes")
        self.assertEqual(run.call_args.args[0], [
            "git", "show", f"{g0.MAIN}:docs/RELEASE_READINESS.md"])


    def test_supplemental_ref_census_and_hash(self):
        for key in g0.EXTRA_RESIDUAL_REFS:
            with self.subTest(key=key):
                missing = self.mutated(lambda x: x["residual"]["evidence_files"].pop(key))
                with self.assertRaisesRegex(ValueError, "reference census"):
                    g0.validate_residual(missing["residual"], missing)
                changed = self.mutated(lambda x: x["residual"]["evidence_files"][key].update(sha256="0"*64))
                with self.assertRaisesRegex(ValueError, "path/SHA binding"):
                    g0.validate_residual(changed["residual"], changed)
                changed_blob = self.mutated(lambda x: x["residual"]["evidence_files"][key].update(git_blob_sha1="0"*40))
                with self.assertRaisesRegex(ValueError, "Git blob binding"):
                    g0.validate_residual(changed_blob["residual"], changed_blob)

    def test_supplemental_file_bytes_and_missing(self):
        self.assertEqual(g0.validate_supplemental_files(self.docs["residual"]), 4)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative, _, _ in g0.EXTRA_RESIDUAL_REFS.values():
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(g0.ROOT / relative, target)
            self.assertEqual(g0.validate_supplemental_files(self.docs["residual"], root), 4)
            for relative, _, _ in g0.EXTRA_RESIDUAL_REFS.values():
                target = root / relative
                original = target.read_bytes()
                target.write_bytes(original + b" ")
                with self.assertRaisesRegex(ValueError, "supplemental evidence bytes"):
                    g0.validate_supplemental_files(self.docs["residual"], root)
                target.unlink()
                with self.assertRaisesRegex(ValueError, "file missing or invalid"):
                    g0.validate_supplemental_files(self.docs["residual"], root)
                target.write_bytes(original)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(IndependentAcceptanceTests)
    raise SystemExit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)

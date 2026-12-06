#!/usr/bin/env python3
"""Independent black-box regression tests for the G0 runtime evidence validator."""
import copy
from pathlib import Path
import unittest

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

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            g0.parse_json(b'{"a":1,"a":2}')

    def test_nonfinite_json_values_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-finite JSON constant"):
            g0.parse_json(b'{"a":Infinity}')

    def test_unknown_document_field_is_rejected(self):
        d = self.mutated(lambda x: x["graph"].update(unexpected="field"))
        with self.assertRaisesRegex(ValueError, "canonical evidence document mutated"):
            g0.validate_all(d)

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


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(IndependentAcceptanceTests)
    raise SystemExit(0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1)

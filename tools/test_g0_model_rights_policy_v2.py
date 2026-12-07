"""Synthetic tests for G0 model-rights policy v2; no payloads or network."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import g0_model_rights_policy_v2 as policy


class ModelRightsPolicyV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = policy.parse_json(
            policy.DEFAULT_EVIDENCE.read_bytes())

    def synthetic_candidate(self):
        row = copy.deepcopy(self.document["model_candidates"][0])
        row["license_source_status"] = "reviewed"
        row["base_checkpoint_status"] = "resolved_and_rights_reviewed"
        row["conversion_lineage_status"] = "not_applicable"
        for artifact in row["artifacts"]:
            artifact["source_identity_status"] = "verified"
            artifact["payload_integrity_status"] = "verified"
            artifact["execution_rights_status"] = "unknown"
            artifact["redistribution_rights_status"] = "confirmed"
        return row

    def test_current_policy_validates_without_authorizing_release(self):
        result = policy.validate_document(copy.deepcopy(self.document))
        self.assertEqual(result["project_license_selected"], "MIT")
        self.assertFalse(result["project_license_implementation_pending"])
        self.assertFalse(result["training_data_payload_publication_required"])
        self.assertFalse(result["training_data_redistribution_rights_gate_for_model_publication"])
        self.assertFalse(result["model_distribution_authorized"])
        self.assertFalse(result["formal_g0_accepted"])
        self.assertFalse(result["freeze_allowed"])
        self.assertEqual(set(result["model_candidates"]), policy.CANDIDATE_IDS)

    def test_unresolved_training_data_provenance_is_not_a_standalone_model_gate(self):
        training = copy.deepcopy(self.document["training_data_policy"])
        candidate = self.synthetic_candidate()
        training["provenance_status"] = "unknown"
        first = policy.evaluate_candidate(candidate, training)
        training["provenance_status"] = "documented"
        second = policy.evaluate_candidate(candidate, training)
        self.assertEqual(first["model_distribution_blockers"], second["model_distribution_blockers"])
        self.assertTrue(first["model_distribution_requirements_satisfied"])
        self.assertTrue(first["model_publication_preflight_passed"])
        self.assertFalse(first["model_distribution_authorized"])

    def test_incomplete_training_data_restriction_inventory_is_not_a_blanket_gate(self):
        training = copy.deepcopy(self.document["training_data_policy"])
        candidate = self.synthetic_candidate()
        training["provenance_status"] = "unknown"
        training["restriction_assessment_status"] = "incomplete"
        training["known_model_distribution_restrictions"] = []
        result = policy.evaluate_candidate(candidate, training)
        self.assertTrue(result["model_distribution_requirements_satisfied"])
        self.assertTrue(result["model_publication_preflight_passed"])

    def test_candidate_specific_explicit_restriction_blocks(self):
        training = copy.deepcopy(self.document["training_data_policy"])
        candidate = self.synthetic_candidate()
        candidate["known_model_distribution_restrictions"] = [{
            "id": "synthetic-candidate-restriction",
            "blocks_model_distribution": True,
            "evidence_sha256": "b" * 64,
        }]
        result = policy.evaluate_candidate(candidate, training)
        self.assertFalse(result["model_distribution_requirements_satisfied"])
        self.assertIn("explicit-training-or-model-license-restriction",
                      result["model_distribution_blockers"])

    def test_explicit_model_distribution_restriction_blocks(self):
        training = copy.deepcopy(self.document["training_data_policy"])
        candidate = self.synthetic_candidate()
        training["known_model_distribution_restrictions"] = [{
            "id": "synthetic-restriction",
            "blocks_model_distribution": True,
            "evidence_sha256": "a" * 64,
        }]
        result = policy.evaluate_candidate(candidate, training)
        self.assertFalse(result["model_distribution_requirements_satisfied"])
        self.assertIn("explicit-training-or-model-license-restriction",
                      result["model_distribution_blockers"])

    def test_unknown_artifact_redistribution_rights_block(self):
        training = copy.deepcopy(self.document["training_data_policy"])
        candidate = self.synthetic_candidate()
        candidate["artifacts"][0]["redistribution_rights_status"] = "unknown"
        result = policy.evaluate_candidate(candidate, training)
        self.assertFalse(result["model_distribution_requirements_satisfied"])
        self.assertIn("weights-redistribution-rights-unresolved",
                      result["model_distribution_blockers"])

    def test_execution_rights_are_separate_from_model_publication(self):
        training = copy.deepcopy(self.document["training_data_policy"])
        candidate = self.synthetic_candidate()
        result = policy.evaluate_candidate(candidate, training)
        self.assertTrue(result["model_publication_preflight_passed"])
        self.assertFalse(result["model_execution_requirements_satisfied"])
        self.assertFalse(result["model_runtime_preflight_passed"])
        self.assertFalse(result["model_execution_authorized"])

    def test_payload_integrity_is_separate_from_rights(self):
        training = copy.deepcopy(self.document["training_data_policy"])
        candidate = self.synthetic_candidate()
        candidate["artifacts"][0]["payload_integrity_status"] = "not_acquired"
        result = policy.evaluate_candidate(candidate, training)
        self.assertTrue(result["model_distribution_requirements_satisfied"])
        self.assertFalse(result["model_payload_integrity_verified"])
        self.assertFalse(result["model_publication_preflight_passed"])

    def test_dataset_payload_publication_cannot_be_enabled_by_this_policy(self):
        d = copy.deepcopy(self.document)
        d["training_data_policy"]["payload_distribution_planned"] = True
        with self.assertRaisesRegex(ValueError, "training-data publication policy"):
            policy.validate_document(d)

    def test_legacy_training_data_rights_boolean_is_not_reintroduced(self):
        d = copy.deepcopy(self.document)
        d["training_data_policy"]["training_data_rights_verified"] = False
        with self.assertRaisesRegex(ValueError, "training-data policy schema"):
            policy.validate_document(d)

    def test_project_mit_decision_and_holder_are_applied(self):
        result = policy.validate_document(copy.deepcopy(self.document))
        self.assertEqual(result["project_license_selected"], "MIT")
        self.assertFalse(result["project_license_implementation_pending"])
        self.assertEqual(result["project_license_copyright_holder"], "xmeta")
        self.assertTrue(result["project_code_distribution_authorized"])

    def test_live_license_and_cargo_metadata_are_pinned(self):
        result = policy.verify_live_project_license(self.document)
        self.assertTrue(result["project_license_live_files_verified"])
        self.assertTrue(result["project_license_file_verified"])
        self.assertTrue(result["cargo_manifest_pin_verified"])
        self.assertFalse(result["cargo_license_metadata_verified"])

    def test_live_license_tamper_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "LICENSE").write_bytes(policy.ROOT.joinpath("LICENSE").read_bytes() + b"\n")
            (root / "Cargo.toml").write_bytes(policy.ROOT.joinpath("Cargo.toml").read_bytes())
            with self.assertRaisesRegex(ValueError, "root MIT LICENSE content pin"):
                policy.verify_live_project_license(self.document, root)

    def test_live_cargo_license_metadata_addition_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "LICENSE").write_bytes(policy.ROOT.joinpath("LICENSE").read_bytes())
            (root / "Cargo.toml").write_bytes(
                policy.ROOT.joinpath("Cargo.toml").read_bytes().replace(
                    b"publish = false", b'publish = false\nlicense = "MIT"'))
            with self.assertRaisesRegex(ValueError, "Cargo manifest content pin"):
                policy.verify_live_project_license(self.document, root)

    def test_project_license_cannot_be_silently_changed(self):
        d = copy.deepcopy(self.document)
        d["project_license"]["selected_spdx"] = "Apache-2.0"
        with self.assertRaisesRegex(ValueError, "MIT owner attribution"):
            policy.validate_document(d)

    def test_source_revision_tampering_is_rejected(self):
        d = copy.deepcopy(self.document)
        d["model_candidates"][0]["revision"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "model repository/revision"):
            policy.validate_document(d)

    def test_payload_or_authorization_promotion_is_rejected(self):
        d = copy.deepcopy(self.document)
        d["model_candidates"][0]["model_payload_accessed"] = True
        with self.assertRaisesRegex(ValueError, "model payload/permission promotion"):
            policy.validate_document(d)
        d = copy.deepcopy(self.document)
        d["model_candidates"][0]["redistribution_authorized"] = True
        with self.assertRaisesRegex(ValueError, "model payload/permission promotion"):
            policy.validate_document(d)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            policy.parse_json(b'{"policy_id":"x","policy_id":"y"}')

    def test_nonfinite_json_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-finite JSON constant"):
            policy.parse_json(b'{"value":NaN}')


if __name__ == "__main__":
    unittest.main(verbosity=2)


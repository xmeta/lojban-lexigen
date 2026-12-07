#!/usr/bin/env python3
"""Synthetic and source-bound tests for the G0 model artifact rights matrix."""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g0_model_artifact_rights_matrix_v1 as matrix


class ModelArtifactRightsMatrixV1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = matrix.build_matrix()

    def test_current_matrix_matches_all_fixed_source_pins(self):
        result = matrix.verify_current()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["candidate_count"], 5)
        self.assertEqual(result["file_metadata_entry_count"], 91)

    def test_all_five_candidates_and_file_inventories_are_bound(self):
        self.assertEqual(self.document["summary"]["candidate_ids"], [
            "qwen3-0.6b", "qwen3-1.7b", "qwen3-4b", "bekko-a8m", "bekko-a25m",
        ])
        self.assertEqual([len(x["artifact_inventory"]) for x in self.document["model_candidates"]],
                         [10, 12, 13, 30, 26])

    def test_lfs_sha_is_source_declared_not_local_payload_verification(self):
        rows = [a for c in self.document["model_candidates"] for a in c["artifact_inventory"]
                if a["source_declared_lfs_sha256"]]
        self.assertGreater(len(rows), 0)
        for row in rows:
            self.assertEqual(len(row["source_declared_lfs_sha256"]), 64)
            self.assertEqual(row["payload_integrity_status"], "not_acquired")
            self.assertIsNone(row["local_payload_sha256"])

    def test_every_model_payload_artifact_has_separate_unknown_rights(self):
        rows = [a for c in self.document["model_candidates"] for a in c["artifact_inventory"]
                if a["is_model_payload_artifact"]]
        self.assertEqual(len(rows), 76)
        for row in rows:
            self.assertEqual(row["execution_rights_status"], "unknown")
            self.assertEqual(row["redistribution_rights_status"], "unknown")
            self.assertIn(row["declared_license_expression"], {"Apache-2.0", "MIT"})
            self.assertIsNone(row["applicable_license_expression"])
            self.assertIsNone(row["applicable_license_evidence_sha256"])
            self.assertFalse(row["execution_authorized"])
            self.assertFalse(row["redistribution_authorized"])

    def test_qwen_license_is_repository_license_not_payload_proof(self):
        qwen = [x for x in self.document["model_candidates"] if x["family"] == "qwen"]
        self.assertEqual(len(qwen), 3)
        for candidate in qwen:
            self.assertEqual(candidate["declared_license"], "Apache-2.0")
            self.assertEqual(candidate["license_source"]["kind"], "repository_license_file")
            self.assertTrue(candidate["license_source"]["standalone_license_file_present"])
            self.assertIn("not independently verified", candidate["license_source"]["scope_status"])

    def test_bekko_mit_is_model_card_declaration_only(self):
        bekko = [x for x in self.document["model_candidates"] if x["family"] == "bekko"]
        self.assertEqual(len(bekko), 2)
        for candidate in bekko:
            self.assertEqual(candidate["declared_license"], "MIT")
            self.assertEqual(candidate["license_source"]["kind"], "model_card_front_matter_declaration")
            self.assertFalse(candidate["license_source"]["standalone_license_file_present"])
            self.assertIn("model-card declaration only", candidate["license_source"]["scope_status"])

    def test_qwen_base_checkpoint_is_not_inferred_from_repository_card(self):
        qwen06 = next(x for x in self.document["model_candidates"] if x["id"] == "qwen3-0.6b")
        qwen17 = next(x for x in self.document["model_candidates"] if x["id"] == "qwen3-1.7b")
        qwen4 = next(x for x in self.document["model_candidates"] if x["id"] == "qwen3-4b")
        self.assertEqual(qwen06["base_model_chain"]["status"], "unknown_not_declared_in_the_retained_candidate_evidence")
        self.assertEqual(qwen17["base_model_chain"]["status"], "unknown_not_declared_in_the_retained_candidate_evidence")
        self.assertFalse(qwen4["base_model_chain"]["exact_checkpoint_consumed"])
        self.assertEqual(qwen4["base_model_chain"]["checkpoint_revision_consumed"], None)

    def test_bekko_base_chain_and_dataset_provenance_remain_unverified(self):
        a8 = next(x for x in self.document["model_candidates"] if x["id"] == "bekko-a8m")
        a25 = next(x for x in self.document["model_candidates"] if x["id"] == "bekko-a25m")
        self.assertEqual(len(a8["base_model_chain"]["links"]), 3)
        self.assertEqual(len(a25["base_model_chain"]["links"]), 3)
        self.assertFalse(a8["base_model_chain"]["exact_checkpoint_consumed"])
        self.assertFalse(a25["base_model_chain"]["exact_checkpoint_consumed"])
        self.assertEqual(a8["base_model_chain"]["dataset_rights_assessment_status"], "not_audited")
        self.assertTrue(a25["base_model_chain"]["declared_datasets"])
        for candidate in (a8, a25):
            for link in candidate["base_model_chain"]["links"]:
                self.assertIsNone(link["standalone_license_file_present"])
        self.assertIn("pretraining_merge_note", a25["base_model_chain"]["links"][0])

    def test_onnx_and_quantization_alternatives_are_separated(self):
        a8 = next(x for x in self.document["model_candidates"] if x["id"] == "bekko-a8m")
        by_path = {x["path"]: x for x in a8["artifact_inventory"]}
        self.assertEqual(by_path["onnx/model.onnx"]["selection_status"],
                         "selected_in_optional_runtime_profile_not_formally_frozen")
        quantized = by_path["onnx/model_qint8_arm64_not_recommended.onnx"]
        self.assertEqual(quantized["role"], "conversion_or_quantization_alternative")
        self.assertEqual(quantized["selection_status"], "public_metadata_alternative_not_selected")
        self.assertEqual(quantized["payload_integrity_status"], "not_acquired")

    def test_training_data_provenance_is_retained_without_blanket_redistribution_gate(self):
        training = self.document["training_data_policy"]
        self.assertFalse(training["dataset_payload_distribution_planned"])
        self.assertFalse(training["dataset_redistribution_gate_for_model_distribution"])
        self.assertEqual(training["provenance_status"], "partial")
        self.assertEqual(training["restriction_assessment_status"], "incomplete")
        self.assertEqual(training["privacy_confidentiality_assessment_status"], "not_assessed")
        self.assertFalse(training["training_data_payload_accessed"])

    def test_candidate_level_training_data_provenance_sources_are_retained(self):
        training = self.document["training_data_policy"]
        self.assertEqual(len(training["provenance_sources"]), 5)
        by_id = {x["candidate_id"]: x for x in training["provenance_sources"]}
        self.assertEqual(by_id["bekko-a8m"]["status"],
                         "public_base_model_card_dataset_declaration_pinned_actual_training_inputs_unverified")
        self.assertTrue(by_id["bekko-a8m"]["declared_dataset_sources"])
        self.assertEqual(by_id["qwen3-0.6b"]["status"],
                         "dataset_source_list_not_present_in_retained_pinned_public_evidence")
        for source in training["provenance_sources"]:
            self.assertFalse(source["actual_training_dataset_usage_verified"])
            self.assertFalse(source["dataset_payload_accessed"])
            self.assertFalse(source["dataset_redistribution_rights_reviewed"])

    def test_incomplete_dataset_redistribution_assessment_alone_is_not_model_gate(self):
        candidate = copy.deepcopy(self.document["model_candidates"][0])
        candidate["license_source"]["license_source_status"] = "reviewed"
        candidate["base_model_chain"]["status"] = "not_applicable_with_source_evidence"
        candidate["conversion_lineage_status"] = "not_applicable"
        for artifact in candidate["artifact_inventory"]:
            if artifact["is_model_payload_artifact"]:
                artifact["source_identity_status"] = "verified"
                artifact["payload_integrity_status"] = "verified"
                artifact["applicable_license_status"] = "independently_established_for_exact_artifact"
                artifact["applicable_license_expression"] = "Apache-2.0"
                artifact["applicable_license_evidence_sha256"] = "a" * 64  # synthetic only
                artifact["redistribution_rights_status"] = "confirmed"
        training = copy.deepcopy(self.document["training_data_policy"])
        result = matrix.evaluate_candidate_rights(candidate, training)
        self.assertTrue(result["model_publication_preflight_passed"])
        self.assertFalse(result["training_data_redistribution_is_independent_model_gate"])

    def test_explicit_training_data_restriction_blocks_model_distribution(self):
        candidate = copy.deepcopy(self.document["model_candidates"][0])
        training = copy.deepcopy(self.document["training_data_policy"])
        training["known_model_distribution_restrictions"] = [{
            "id": "fixture-restriction", "blocks_model_distribution": True,
            "evidence_sha256": "a" * 64,
        }]
        result = matrix.evaluate_candidate_rights(candidate, training)
        self.assertFalse(result["model_publication_preflight_passed"])
        self.assertTrue(any("explicit-training-data-model-distribution-restriction" in x
                            for x in result["distribution_blockers"]))

    def test_identified_privacy_or_confidentiality_issue_blocks_distribution(self):
        candidate = copy.deepcopy(self.document["model_candidates"][0])
        training = copy.deepcopy(self.document["training_data_policy"])
        training["known_privacy_confidentiality_restrictions"] = [{
            "id": "fixture-private-data", "blocks_model_distribution": True,
            "evidence_sha256": "b" * 64,
        }]
        result = matrix.evaluate_candidate_rights(candidate, training)
        self.assertFalse(result["model_publication_preflight_passed"])
        self.assertTrue(any("identified-privacy-or-confidentiality-restriction" in x
                            for x in result["distribution_blockers"]))

    def test_execution_and_redistribution_decisions_are_independent(self):
        candidate = copy.deepcopy(self.document["model_candidates"][0])
        candidate["license_source"]["license_source_status"] = "reviewed"
        candidate["base_model_chain"]["status"] = "not_applicable_with_source_evidence"
        candidate["conversion_lineage_status"] = "not_applicable"
        for artifact in candidate["artifact_inventory"]:
            if artifact["is_model_payload_artifact"]:
                artifact["source_identity_status"] = "verified"
                artifact["payload_integrity_status"] = "verified"
                artifact["applicable_license_status"] = "independently_established_for_exact_artifact"
                artifact["applicable_license_expression"] = "Apache-2.0"
                artifact["applicable_license_evidence_sha256"] = "a" * 64  # synthetic only
                artifact["execution_rights_status"] = "confirmed"
                artifact["redistribution_rights_status"] = "unknown"
        training = copy.deepcopy(self.document["training_data_policy"])
        result = matrix.evaluate_candidate_rights(candidate, training)
        self.assertTrue(result["model_execution_preflight_passed"])
        self.assertFalse(result["model_publication_preflight_passed"])

    def test_publication_preflight_does_not_require_local_execution_permission(self):
        candidate = copy.deepcopy(self.document["model_candidates"][0])
        candidate["license_source"]["license_source_status"] = "reviewed"
        candidate["base_model_chain"]["status"] = "not_applicable_with_source_evidence"
        candidate["conversion_lineage_status"] = "not_applicable"
        for artifact in candidate["artifact_inventory"]:
            if artifact["is_model_payload_artifact"]:
                artifact["source_identity_status"] = "verified"
                artifact["payload_integrity_status"] = "verified"
                artifact["applicable_license_status"] = "independently_established_for_exact_artifact"
                artifact["applicable_license_expression"] = "Apache-2.0"
                artifact["applicable_license_evidence_sha256"] = "a" * 64  # synthetic only
                artifact["execution_rights_status"] = "unknown"
                artifact["redistribution_rights_status"] = "confirmed"
        training = copy.deepcopy(self.document["training_data_policy"])
        result = matrix.evaluate_candidate_rights(candidate, training)
        self.assertTrue(result["model_publication_preflight_passed"])
        self.assertFalse(result["model_execution_preflight_passed"])

    def test_base_model_execution_and_conversion_lineage_are_runtime_requirements(self):
        candidate = copy.deepcopy(self.document["model_candidates"][-1])
        for artifact in candidate["artifact_inventory"]:
            if artifact["is_model_payload_artifact"]:
                artifact["source_identity_status"] = "verified"
                artifact["payload_integrity_status"] = "verified"
                artifact["execution_rights_status"] = "confirmed"
                artifact["redistribution_rights_status"] = "confirmed"
        candidate["license_source"]["license_source_status"] = "reviewed"
        training = copy.deepcopy(self.document["training_data_policy"])
        result = matrix.evaluate_candidate_rights(candidate, training)
        self.assertFalse(result["model_execution_preflight_passed"])
        self.assertTrue(any("base-checkpoint-consumed-by-training-not-verified" in x
                            for x in result["execution_blockers"]))
        self.assertTrue(any("conversion-or-quantization-lineage-unresolved" in x
                            for x in result["execution_blockers"]))

    def test_artifact_license_applicability_is_required_for_both_preflights(self):
        candidate = copy.deepcopy(self.document["model_candidates"][0])
        candidate["license_source"]["license_source_status"] = "reviewed"
        candidate["base_model_chain"]["status"] = "not_applicable_with_source_evidence"
        candidate["conversion_lineage_status"] = "not_applicable"
        training = copy.deepcopy(self.document["training_data_policy"])
        payloads = [a for a in candidate["artifact_inventory"] if a["is_model_payload_artifact"]]
        for artifact in payloads:
            artifact.update(source_identity_status="verified", payload_integrity_status="verified",
                            execution_rights_status="confirmed", redistribution_rights_status="confirmed",
                            applicable_license_status="independently_established_for_exact_artifact",
                            applicable_license_expression="Apache-2.0",
                            applicable_license_evidence_sha256="a" * 64)
        positive = matrix.evaluate_candidate_rights(candidate, training)
        self.assertTrue(positive["model_execution_preflight_passed"])
        self.assertTrue(positive["model_publication_preflight_passed"])
        self.assertFalse(positive["model_execution_authorized"])
        self.assertFalse(positive["model_distribution_authorized"])
        for field, invalid in (("applicable_license_status", "unknown"),
                               ("applicable_license_expression", None),
                               ("applicable_license_expression", "  "),
                               ("applicable_license_evidence_sha256", None),
                               ("applicable_license_evidence_sha256", "z" * 64)):
            with self.subTest(field=field, invalid=invalid):
                changed = copy.deepcopy(candidate)
                target = next(a for a in changed["artifact_inventory"] if a["is_model_payload_artifact"])
                target[field] = invalid
                denied = matrix.evaluate_candidate_rights(changed, training)
                blocker = "artifact-applicable-license-unresolved:" + target["path"]
                self.assertEqual(denied["distribution_blockers"], [blocker])
                self.assertEqual(denied["execution_blockers"], [blocker])
                self.assertFalse(denied["model_publication_preflight_passed"])
                self.assertFalse(denied["model_execution_preflight_passed"])

    def test_artifact_revision_mutation_is_rejected(self):
        changed = copy.deepcopy(self.document)
        changed["model_candidates"][0]["artifact_inventory"][0]["revision"] = "0" * 40
        with self.assertRaises(ValueError):
            matrix.verify_matrix(changed)

    def test_artifact_sha_mutation_is_rejected(self):
        changed = copy.deepcopy(self.document)
        target = next(a for a in changed["model_candidates"][0]["artifact_inventory"]
                      if a["source_declared_lfs_sha256"])
        target["source_declared_lfs_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            matrix.verify_matrix(changed)

    def test_dataset_rights_cannot_be_reintroduced_as_blanket_gate(self):
        changed = copy.deepcopy(self.document)
        changed["training_data_policy"]["dataset_redistribution_gate_for_model_distribution"] = True
        with self.assertRaises(ValueError):
            matrix.verify_matrix(changed)

    def test_formal_g0_freeze_and_all_model_authorizations_remain_false(self):
        self.assertEqual(self.document["acceptance"], {
            "formal_g0_accepted": False, "freeze_allowed": False, "freeze": False,
        })
        self.assertEqual(self.document["summary"]["local_payloads_verified"], 0)
        self.assertEqual(self.document["summary"]["execution_authorized_candidates"], 0)
        self.assertEqual(self.document["summary"]["redistribution_authorized_candidates"], 0)
        for candidate in self.document["model_candidates"]:
            self.assertFalse(candidate["evaluation"]["model_distribution_authorized"])
            self.assertFalse(candidate["evaluation"]["model_execution_authorized"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

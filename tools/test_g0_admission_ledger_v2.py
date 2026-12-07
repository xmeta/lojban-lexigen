#!/usr/bin/env python3
"""Tests for the versioned eight-gate G0 acceptance ledger."""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_g0_admission_ledger_v2 as ledger


class G0AdmissionLedgerV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = ledger.build_ledger()

    def test_current_ledger_matches_fixed_source_pins(self):
        result = ledger.verify_ledger(self.document)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["gate_count"], 8)
        self.assertEqual(result["blocked_gate_count"], 7)

    def test_eight_independent_gates_seven_blocked(self):
        self.assertEqual(set(self.document["gates"]), {
            "private_rust_assets", "dictionary_rights", "model_artifact_rights", "wheel_rights",
            "dependency_closure", "common_snapshot_diff", "runtime_resources", "project_license",
        })
        self.assertEqual(sum(x["status"] == "blocked" for x in self.document["gates"].values()), 7)

    def test_owner_mit_decision_and_root_license_are_applied(self):
        gate = self.document["gates"]["project_license"]
        self.assertEqual(gate["owner_decision"], "complete")
        self.assertEqual(gate["spdx"], "MIT")
        self.assertEqual(gate["copyright_notice"], "Copyright (c) 2026 xmeta")
        self.assertTrue(gate["root_license_file"]["full_mit_text_present"])
        self.assertEqual(gate["root_project_code_license_status"], "applied")

    def test_project_license_gate_is_scoped_not_whole_repository_clearance(self):
        gate = self.document["gates"]["project_license"]
        self.assertEqual(gate["status"], "satisfied_project_owned_code_only")
        self.assertEqual(gate["third_party_and_per_file_notice_inventory_status"], "incomplete")
        self.assertFalse(gate["whole_repository_distribution_authorized"])

    def test_cargo_metadata_is_not_claimed_as_mit(self):
        cargo = self.document["gates"]["project_license"]["cargo_manifest"]
        self.assertIsNone(cargo["license_field"])
        self.assertFalse(cargo["publish"])
        self.assertTrue(cargo["bytes_unchanged"])

    def test_project_mit_scope_does_not_relicense_third_party_assets(self):
        scope = self.document["gates"]["project_license"]["scope"]
        self.assertIn("third-party dependencies", scope)
        self.assertIn("dictionaries", scope)
        self.assertIn("models", scope)
        self.assertTrue(scope.startswith("project-owned code only; no third-party"))
        self.assertIn("are relicensed", scope)

    def test_training_data_redistribution_is_not_a_blanket_model_gate(self):
        training = self.document["gates"]["model_artifact_rights"]["training_data_policy"]
        self.assertFalse(training["payload_distribution_planned"])
        self.assertFalse(training["dataset_redistribution_is_blanket_model_distribution_gate"])
        self.assertEqual(training["provenance_status"], "partial")
        self.assertEqual(training["restriction_assessment_status"], "incomplete")
        self.assertEqual(training["privacy_confidentiality_assessment_status"], "not_assessed")
        self.assertEqual(len(training["provenance_sources"]), 5)
        sources = {x["candidate_id"]: x for x in training["provenance_sources"]}
        self.assertTrue(sources["bekko-a25m"]["declared_dataset_sources"])
        self.assertEqual(sources["qwen3-1.7b"]["status"],
                         "dataset_source_list_not_present_in_retained_pinned_public_evidence")

    def test_model_artifact_permissions_remain_separate_and_false(self):
        gate = self.document["gates"]["model_artifact_rights"]
        self.assertEqual(gate["candidate_count"], 5)
        self.assertEqual(gate["file_metadata_entry_count"], 91)
        self.assertEqual(gate["model_payload_files_with_public_metadata_only"], 76)
        self.assertEqual(gate["local_payloads_verified"], 0)
        self.assertEqual(gate["execution_authorized_candidates"], 0)
        self.assertEqual(gate["redistribution_authorized_candidates"], 0)

    def test_qwen_and_bekko_license_evidence_are_not_conflated(self):
        candidates = {x["id"]: x for x in self.document["gates"]["model_artifact_rights"]["candidates"]}
        self.assertEqual(candidates["qwen3-4b"]["declared_license"], "Apache-2.0")
        self.assertEqual(candidates["qwen3-4b"]["license_source_kind"], "repository_license_file")
        self.assertEqual(candidates["bekko-a8m"]["declared_license"], "MIT")
        self.assertEqual(candidates["bekko-a8m"]["license_source_kind"], "model_card_front_matter_declaration")
        self.assertFalse(candidates["bekko-a8m"]["standalone_license_file_present"])

    def test_wheel_gate_remains_zero_of_thirty_five(self):
        counters = self.document["gates"]["wheel_rights"]["counters"]
        self.assertEqual(counters["wheel_count"], 35)
        self.assertEqual(counters["archive_notice_audit"], "0/35")
        self.assertEqual(counters["local_execution_permission"], "0/35")
        self.assertEqual(counters["redistribution_permission"], "0/35")
        self.assertEqual(counters["formal_independent_crypto_verification"], 0)

    def test_other_six_external_gates_remain_blocked(self):
        for name in ("private_rust_assets", "dictionary_rights", "dependency_closure",
                     "common_snapshot_diff", "runtime_resources"):
            self.assertEqual(self.document["gates"][name]["status"], "blocked")
            self.assertTrue(self.document["gates"][name]["remaining"])
        self.assertFalse(self.document["gates"]["dependency_closure"]["onnxruntime_in_fixed_35_wheel_lock"])
        self.assertIsNone(self.document["gates"]["common_snapshot_diff"]["actual_comparison"])

    def test_old_ledgers_are_retained_as_pinned_history(self):
        old = {x["path"]: x["git_blob_sha1"] for x in self.document["supersedes_historically_without_mutating"]}
        self.assertEqual(old["docs/evidence/g0-admission-blockers.json"],
                         ledger.SOURCE_PINS["docs/evidence/g0-admission-blockers.json"]["git_blob_sha1"])
        self.assertEqual(old["docs/evidence/g0-residual-gates-20261206.json"],
                         ledger.SOURCE_PINS["docs/evidence/g0-residual-gates-20261206.json"]["git_blob_sha1"])

    def test_prior_project_license_claims_are_explicitly_superseded(self):
        claims = self.document["gates"]["project_license"]["supersedes_prior_project_license_claims"]
        self.assertTrue(any("owner had not selected" in x for x in claims))
        self.assertTrue(any("root_license_http_status=404" in x for x in claims))

    def test_formal_acceptance_and_freeze_remain_false(self):
        acceptance = self.document["acceptance"]
        self.assertFalse(acceptance["formal_g0_accepted"])
        self.assertFalse(acceptance["formal_gate"])
        self.assertFalse(acceptance["freeze"])
        self.assertFalse(acceptance["freeze_allowed"])
        self.assertEqual(acceptance["gold_set_count"], 0)

    def test_issue_states_remain_open_not_closed_by_policy_update(self):
        self.assertEqual(self.document["issue_states"], {
            "1": "open", "2": "open", "50": "open", "51": "open", "65": "open",
        })

    def test_gate_promotion_to_complete_is_rejected(self):
        changed = copy.deepcopy(self.document)
        changed["gates"]["project_license"]["status"] = "completed"
        with self.assertRaises(ValueError):
            ledger.verify_ledger(changed)

    def test_model_gate_promotion_is_rejected(self):
        changed = copy.deepcopy(self.document)
        changed["gates"]["model_artifact_rights"]["status"] = "completed"
        with self.assertRaises(ValueError):
            ledger.verify_ledger(changed)

    def test_dataset_redistribution_gate_cannot_be_reintroduced(self):
        changed = copy.deepcopy(self.document)
        changed["gates"]["model_artifact_rights"]["training_data_policy"]["dataset_redistribution_is_blanket_model_distribution_gate"] = True
        with self.assertRaises(ValueError):
            ledger.verify_ledger(changed)

    def test_formal_acceptance_cannot_be_promoted(self):
        changed = copy.deepcopy(self.document)
        changed["acceptance"]["formal_g0_accepted"] = True
        with self.assertRaises(ValueError):
            ledger.verify_ledger(changed)


if __name__ == "__main__":
    unittest.main(verbosity=2)

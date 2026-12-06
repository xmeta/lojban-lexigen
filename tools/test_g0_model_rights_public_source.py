#!/usr/bin/env python3
"""Independent negative tests for public model-rights source evidence."""

import copy
import json
from pathlib import Path
import unittest

import verify_g0_model_rights_public_source as model_rights
import verify_g0_runtime_acceptance as g0


ROOT = Path(__file__).resolve().parents[1]


class ModelRightsPublicSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        docs = g0.read_documents(ROOT)
        g0.validate_all(docs)
        cls.runtime = docs["runtime"]
        cls.delta = model_rights.load_pinned_delta(ROOT)

    def mutated(self, change):
        result = copy.deepcopy(self.delta)
        change(result)
        return result

    def rejects(self, delta):
        with self.assertRaises(ValueError):
            model_rights.validate_document(delta, self.runtime)

    def test_01_valid_public_source_evidence(self):
        result = model_rights.validate_document(self.delta, self.runtime)
        self.assertEqual(result["bekko_base_model_cards"], 5)
        self.assertFalse(result["formal_gate_accepted"])

    def test_02_qwen_license_hash_mismatch(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["license_file"].update(sha256="0" * 64)))

    def test_03_qwen_license_path_mismatch(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["license_file"].update(path="NOTICE")))

    def test_04_qwen_base_repository_mismatch(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"].update(base_model_repository="Qwen/other")))

    def test_05_qwen_base_relation_not_declared(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"].update(base_model_relation="finetune")))

    def test_06_qwen_execution_permission_promotion(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["permissions"].update(execution_authorized=True)))

    def test_07_qwen_redistribution_permission_promotion(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["permissions"].update(redistribution_authorized=True)))

    def test_08_qwen_scope_expansion(self):
        self.rejects(self.mutated(lambda d: d["qwen_scope"].update(excluded_runtime_candidates=[])))

    def test_09_model_payload_access_promotion(self):
        self.rejects(self.mutated(lambda d: d["access_boundary"].update(model_weight_payload_accessed=True)))

    def test_10_tokenizer_payload_access_promotion(self):
        self.rejects(self.mutated(lambda d: d["access_boundary"].update(tokenizer_payload_accessed=True)))

    def test_11_dependency_download_promotion(self):
        self.rejects(self.mutated(lambda d: d["access_boundary"].update(dependency_or_model_weight_downloaded=True)))

    def test_12_bekko_base_rights_promotion(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"].update(base_model_rights_verified=True)))

    def test_13_bekko_execution_permission_promotion(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["permissions"].update(execution_authorized=True)))

    def test_14_bekko_redistribution_permission_promotion(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["permissions"].update(redistribution_authorized=True)))

    def test_15_bekko_runtime_revision_mismatch(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["runtime_candidates"][0].update(
            revision="0" * 40)))

    def test_16_bekko_finetune_relation_mismatch(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["base_model_cards"][0].update(
            base_model_relation=None)))

    def test_17_bekko_pruned_relation_inference(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["base_model_cards"][2].update(
            base_model_relation="finetune")))

    def test_18_bekko_base_card_census(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["base_model_cards"].pop()))

    def test_19_unknown_top_level_field(self):
        self.rejects(self.mutated(lambda d: d.update(unreviewed_permission=True)))

    def test_20_unknown_nested_field(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["license_file"].update(unreviewed=True)))

    def test_21_runtime_qwen_license_source_flag_cannot_regress(self):
        runtime = copy.deepcopy(self.runtime)
        candidate = next(x for x in runtime["runtime_selection"]["qwen_generation"]["candidates"]
                         if x["key"] == "4b")
        candidate["license_source_text_confirmed"] = False
        with self.assertRaises(ValueError):
            model_rights.validate_document(self.delta, runtime)

    def test_22_runtime_bekko_chain_flag_cannot_regress(self):
        runtime = copy.deepcopy(self.runtime)
        runtime["runtime_selection"]["bekko_embedding"]["public_base_model_license_chain_documented"] = False
        with self.assertRaises(ValueError):
            model_rights.validate_document(self.delta, runtime)

    def test_23_runtime_bekko_rights_cannot_promote(self):
        runtime = copy.deepcopy(self.runtime)
        runtime["runtime_selection"]["bekko_embedding"]["base_model_rights_verified"] = True
        with self.assertRaises(ValueError):
            model_rights.validate_document(self.delta, runtime)

    def test_24_duplicate_json_key_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            model_rights.strict_json_bytes(b'{"schema_version":1,"schema_version":1}')

    def test_25_nonfinite_json_number_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-finite"):
            model_rights.strict_json_bytes(b'{"value":NaN}')

    def test_26_semantically_equivalent_reserialization_rejected(self):
        raw = json.dumps(self.delta, ensure_ascii=False, sort_keys=False, indent=4).encode("utf-8")
        with self.assertRaisesRegex(ValueError, "raw SHA-256 pin mismatch"):
            model_rights.validate_delta_bytes(raw)

    def test_27_unknown_bekko_base_card_field(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["base_model_cards"][0].update(
            unreviewed_lineage=True)))

    def test_28_a25m_pretraining_merge_lineage_cannot_be_weakened(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["base_model_cards"][0].update(
            pretraining_merge_note="not recorded")))

    def test_29_qwen_base_card_relation_cannot_be_inferred(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["base_model_card"].update(
            base_model_relation="finetune")))

    def test_30_qwen_runtime_license_source_hash_must_match(self):
        runtime = copy.deepcopy(self.runtime)
        candidate = next(x for x in runtime["runtime_selection"]["qwen_generation"]["candidates"]
                         if x["key"] == "4b")
        candidate["license_source"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            model_rights.validate_document(self.delta, runtime)

    def test_31_boolean_schema_version(self):
        self.rejects(self.mutated(lambda d: d.update(schema_version=True)))

    def test_32_boolean_byte_count(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["base_model_card"]["model_card"].update(bytes=True)))

    def test_33_numeric_false_permission(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["permissions"].update(execution_authorized=0)))

    def test_34_nonhex_base_card_hash(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["base_model_cards"][0].update(sha256="z" * 64)))

    def test_35_wrong_source_url(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["model_card"].update(url="https://huggingface.co/Qwen/Qwen3-4B/blob/main/README.md")))

    def test_36_wrong_metadata_url(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["runtime_candidates"][0].update(metadata_api_url="https://huggingface.co/api/models/hotchpotch/bekko-embedding-v1-a25m")))

    def test_37_duplicate_runtime_candidate(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["runtime_candidates"].__setitem__(1, copy.deepcopy(d["bekko_model_card_chain"]["runtime_candidates"][0]))))

    def test_38_base_license_digest_mismatch(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["base_model_card"]["license_file"].update(sha256="1" * 64)))

    def test_39_base_card_substitution(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"]["base_model_cards"][0].update(sha256="1" * 64)))

    def test_40_training_checkpoint_promotion(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"]["base_model_card"].update(artifact_association="Exact consumed checkpoint verified")))

    def test_41_onnx_artifact_promotion(self):
        self.rejects(self.mutated(lambda d: d["bekko_model_card_chain"].update(artifact_association="ONNX payload verified")))

    def test_42_formal_gate_promotion(self):
        self.rejects(self.mutated(lambda d: d.update(formal_gate_accepted=True)))

    def test_43_runtime_unrelated_promotion(self):
        runtime = copy.deepcopy(self.runtime)
        runtime["runtime_selection"]["bekko_embedding"]["actual_model_files_verified"] = True
        with self.assertRaises(ValueError):
            model_rights.validate_document(self.delta, runtime)

    def test_44_unresolved_rights_removed(self):
        self.rejects(self.mutated(lambda d: d["qwen3_4b"].update(unresolved=[])))


if __name__ == "__main__":
    unittest.main(verbosity=2)

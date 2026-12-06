#!/usr/bin/env python3
"""Fail-closed checks for public runtime, dependency, rights and performance evidence.

This validates JSON evidence only. It never opens wheel/model/dictionary payloads,
builds code, downloads dependencies, or treats static analysis as an SBOM.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
MAIN = "e3570bf2991884792cea2e0818e702121c6193b7"
LOCK = "22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
RAM = 6120513720
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")

FILES = {
    "rights": "docs/evidence/g0-source-rights-supplement-20261206.json",
    "graph": "docs/evidence/g0-selected-dependency-graph-20261206.json",
    "runtime": "docs/evidence/g0-runtime-configuration-20261206.json",
    "performance": "docs/evidence/g0-performance-acceptance-contract-20261206.json",
    "resources": "docs/evidence/g0-runtime-resource-snapshot-20261206T005209Z.json",
    "residual": "docs/evidence/g0-residual-gates-20261206.json",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_documents(root=ROOT):
    result = {}
    for key, relative in FILES.items():
        path = root / relative
        raw = path.read_bytes()
        result[key] = json.loads(raw.decode("utf-8"))
    return result


def validate_rights(d):
    require(d.get("schema_version") == 1, "rights schema")
    require(d.get("base_main_commit") == MAIN, "rights base commit")
    baseline = d["baseline"]
    require(baseline["primary_records"] == 35 and baseline["additional_records"] == 33,
            "rights baseline record counts")
    require(baseline["lock_sha256"] == LOCK, "rights lock pin")
    sympy = d["new_public_evidence"]["sympy_authors"]
    require(sympy["revision"] == "16fa855354eb7bcabd3fe10993841e03b1382692"
            and sympy["git_blob_sha1"] == "1062f3bf743c0a37bcde05b1afc1ba5e98a95822"
            and sympy["sha256"] == "82b1038521b0696c63c90b31ed4a0a2c9c4c16871c648b157b07ca44b6f18f8d",
            "SymPy AUTHORS identity")
    cpython = d["new_public_evidence"]["historical_cpython_cnri"]
    grant = cpython["official_final_license"]
    require(grant["persistent_identifier"] == "1895.22/1012"
            and grant["sha256"] == "abc40470f410dbf1c1fced102dcea160d203c21e8d6501e6d83a5dd65b95eff7"
            and grant["source_revision_verified"] is False
            and cpython["git_resolution"]["exact_final_tag_or_branch_resolved"] is False,
            "CPython final grant/source distinction")
    linkage = d["unattested_pypi_source_linkage"]
    rows = linkage["source_rows"]
    require(linkage["count"] == 19 and len(rows) == 19
            and len({(r["name"], r["version"]) for r in rows}) == 19,
            "unattested source row census")
    for row in rows:
        require(HEX64.fullmatch(row["locked_sha256"]) is not None
                and row["actual_build_source_verified"] is False
                and row["actual_archive_notice_verified"] is False
                and row["execution_permission"] is False
                and row["redistribution_permission"] is False,
                "unattested source/artifact or rights boundary")
    numpy = d["native_build_boundaries"]["numpy"]
    torch = d["native_build_boundaries"]["torch"]
    require(numpy["openblas_candidate"]["actual_built_dependency_wheel_digest_verified"] is False
            and numpy["openblas_candidate"]["submodule_license_census_verified"] is False
            and numpy["resolved_source_revision_for_artifact_verified"] is False,
            "NumPy native artifact boundary")
    require(torch["external_cpu_index_artifact_source_verified"] is False
            and torch["tracked_bundled_notice"]["actual_generated_list_verified"] is False,
            "Torch native artifact boundary")
    admission = d["unchanged_admission"]
    require(admission["actual_archive_notice_verified"] == 0
            and admission["execution_permission"] == 0
            and admission["redistribution_permission"] == 0
            and admission["formal_independent_crypto_verified"] == 0
            and admission["rights_promotion"] is False,
            "rights admission must remain zero")


def validate_graph(d):
    require(d.get("schema") == 1 and d.get("source_commit") == MAIN, "dependency graph source")
    rust = d["rust"]
    require(len(rust["direct"]) == 4 and len(rust["nodes"]) == 49
            and rust["edge_count"] == 75 and rust["reachable_count"] == 49,
            "Rust lock graph census")
    require(rust["sqlite"]["bundled_feature_requested"] is True
            and rust["resolved_features"] == "unknown"
            and rust["target_selection"] == "unknown"
            and rust["runtime_link_graph"] == "unknown",
            "Rust target/features/link boundary")
    py = d["python"]
    require(py["candidate_count"] == 35
            and set(py["required_missing"]) == {"charset_normalizer", "requests", "urllib3"}
            and py["candidate_edges"] == []
            and py["selected_runtime_closure"] is None
            and py["native_linkage"] == "unknown",
            "Python candidate/closure boundary")
    require(d["actual_selected_dependency_closure_verified"] is False
            and d["actual_build_verified"] is False
            and d["actual_runtime_verified"] is False
            and d["actual_sbom_verified"] is False
            and d["rights_authorized"] is False
            and d["formal_g0_accepted"] is False,
            "static graph cannot promote build/runtime/SBOM/rights")
    pins = d["source_pins"]
    require(len(pins) == 5 and len({p["path"] for p in pins}) == 5,
            "dependency source pin census")
    for pin in pins:
        require(HEX40.fullmatch(pin["git_blob_sha1"]) is not None
                and HEX64.fullmatch(pin["sha256"]) is not None
                and type(pin["bytes"]) is int and pin["bytes"] > 0,
                "dependency source pin format")


def validate_runtime(d):
    require(d.get("schema_version") == 1 and d.get("observed_main") == MAIN,
            "runtime config source")
    pins = d["source_pins"]
    require(len(pins) >= 18 and len({p["path"] for p in pins}) == len(pins),
            "runtime source pin census")
    for pin in pins:
        require(HEX40.fullmatch(pin["git_blob_sha1"]) is not None
                and HEX64.fullmatch(pin["raw_sha256"]) is not None,
                "runtime source raw/blob pin")
    project = d["project_license"]
    require(project["root_license_file_http_status"] == 404
            and project["cargo_publish"] is False
            and project["cargo_license_field"] is None
            and project["owner_approved_project_license"] is False
            and project["distribution_or_publication_authorized"] is False,
            "project license must remain unresolved")
    selection = d["runtime_selection"]
    default = selection["default_profile"]
    require(default["default_generation_model"] == "none"
            and default["default_embedding_model"] is None
            and default["network_during_run"] is False,
            "runtime default selection")
    qwen = selection["qwen_generation"]
    models = {m["key"]: m for m in qwen["candidates"]}
    require(set(models) == {"0.6b", "1.7b", "4b"}, "Qwen model census")
    require(models["0.6b"]["revision"] == "c1899de289a04d12100db370d81485cdf75e47ca"
            and models["1.7b"]["revision"] == "70d244cc86ccca08cf5af4e1e306ecf908b1ad5e"
            and models["4b"]["revision"] == "1cfa9a7208912126459214e8b04321603b3df60c",
            "Qwen revisions")
    require(qwen["common_tokenizer_and_license_files"]["LICENSE"]["sha256"]
            == "832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e"
            and models["4b"]["license_source_text_confirmed"] is False,
            "Qwen license source scope")
    require(qwen["qwen_0_6b_required_available_ram_bytes"] == RAM
            and qwen["model_weights_acquired"] is False
            and qwen["tokenizer_payload_acquired"] is False
            and qwen["inference_executed"] is False
            and qwen["execution_authorized"] is False
            and qwen["redistribution_authorized"] is False,
            "Qwen payload/rights boundary")
    bekko = selection["bekko_embedding"]
    require({m["key"] for m in bekko["candidates"]} == {"a8m", "a25m"}
            and bekko["onnxruntime_in_fixed_35_wheel_lock"] is False
            and bekko["base_model_rights_verified"] is False
            and bekko["actual_model_files_verified"] is False
            and bekko["execution_authorized"] is False
            and bekko["redistribution_authorized"] is False,
            "Bekko backend/rights boundary")
    dictionary = d["dictionary_selection"]
    require(dictionary["product_database"]["bundled_product_database"] is False
            and dictionary["product_database"]["actual_database_payload_inspected"] is False
            and dictionary["raw_dictionary_accessed_in_this_task"] is False
            and dictionary["common_snapshot_comparison"]["actual_comparison"] is None,
            "dictionary payload/common snapshot boundary")
    private = d["private_rust_assets"]
    require(private["cargo_git_dependencies"] is False
            and private["private_repository_or_payload_accessed"] is False
            and private["reuse_authorized"] is False,
            "private Rust boundary")
    admission = d["unchanged_g0_admission"]
    require(admission["archive_notice_audit"] == "0/35"
            and admission["execution_permission"] == "0/35"
            and admission["redistribution_permission"] == "0/35"
            and admission["formal_independent_crypto_verification"] == 0
            and admission["conditional_sigstore_mathematical_checks"] == "15/15"
            and admission["gold_set_count"] == 0
            and admission["freeze"] is False
            and admission["freeze_allowed"] is False
            and admission["formal_gate"] is False
            and admission["formal_g0_accepted"] is False,
            "runtime config G0 admission boundary")


def validate_performance(d):
    require(d.get("schema_version") == 1 and d.get("observed_main") == MAIN
            and d["status"] == "measurement_contract_pending_dev_baseline_and_independent_preregistration",
            "performance contract status")
    q = d["quality_gates"]
    require(q == {
        "invalid_word_forms_max": 0, "unknown_rafsi_max": 0,
        "existing_word_recall_at_5_min": 0.95, "existing_word_false_accept_rate_max": 0.05,
        "new_word_semantic_fit_min": 0.90, "place_structure_fit_min": 0.95,
        "appropriate_answer_rate_min": 0.80, "approved_word_exact_retrieval_min": 1.0,
        "external_llm_cost_usd_max": 0, "fully_offline_required": True
    }, "fixed quality thresholds")
    ev = d["evaluation_design"]
    require((ev["independent_concept_groups"], ev["strata"], ev["groups_per_stratum"],
             ev["dev_groups"], ev["test_groups"], ev["dev_per_stratum"], ev["test_per_stratum"])
            == (240, 6, 40, 96, 144, 16, 24), "fixed evaluation design")
    require(ev["bootstrap"]["method"] == "paired group-level bootstrap"
            and ev["bootstrap"]["resamples"] == 10000
            and ev["test144_custodian_held"] is True
            and ev["test144_development_access"] is False
            and ev["test144_opened_or_used_in_this_task"] is False,
            "test isolation/bootstrap contract")
    p = d["performance_measurement_protocol"]
    require(p["query_batch_size"] == 1
            and p["cold"]["minimum_independent_process_starts"] == 20
            and p["warm"]["passes_over_all_test_queries"] == 3
            and "p50" in p["reported_statistics"] and "p95" in p["reported_statistics"],
            "cold/warm measurement protocol")
    thresholds = d["performance_thresholds"]
    require(all(thresholds[k] is None for k in (
        "latency_p50_seconds_max", "latency_p95_seconds_max", "index_build_seconds_max",
        "index_update_seconds_max", "peak_ram_bytes_max", "peak_vram_bytes_max",
        "index_capacity_bytes_max")) and thresholds["status"] == "not approved",
        "unapproved performance budgets must remain null")
    current = d["current_execution"]
    require(current["model_inference_executed"] is False
            and current["benchmark_executed"] is False
            and current["formal_performance_measurements"] == 0
            and current["test144_accessed"] is False
            and current["synthetic_tests_counted_as_measurements"] is False,
            "performance evidence must remain unmeasured")
    admission = d["admission"]
    require(admission["gold_set_count"] == 0 and admission["freeze"] is False
            and admission["freeze_allowed"] is False and admission["formal_gate"] is False
            and admission["formal_g0_accepted"] is False,
            "performance admission boundary")


def validate_resources(d):
    require(d.get("schema_version") == 1
            and d.get("captured_at_utc") == "2026-12-06T00:52:09.8519393Z",
            "resource snapshot identity")
    gate = d["runtime_admission"]
    require(gate["qwen_0_6b_cpu_fp32_required_available_ram_bytes"] == RAM
            and d["host"]["ram_available_bytes"] < RAM
            and d["wsl"]["ram_available_bytes"] < RAM
            and gate["host_ram_admitted"] is False
            and gate["wsl_ram_admitted"] is False
            and gate["overall_inference_admitted"] is False,
            "resource gate must fail closed")
    require(gate["host_ram_deficit_bytes"] == RAM - d["host"]["ram_available_bytes"]
            and gate["wsl_ram_deficit_bytes"] == RAM - d["wsl"]["ram_available_bytes"],
            "resource deficit arithmetic")
    require(gate["host_disk_admitted"] is True and gate["wsl_disk_admitted"] is True
            and d["process_safety"]["processes_stopped"] == 0
            and d["process_safety"]["running_processes_left_untouched"] is True
            and d["process_safety"]["model_inference_started"] is False,
            "resource/process safety")


def validate_residual(d):
    require(d.get("schema_version") == 1 and d.get("observed_main") == MAIN
            and d.get("status") == "BLOCKED", "residual gate source/status")
    gates = d["gates"]
    require(set(gates) == {
        "wheel_rights_and_provenance", "project_license", "private_rust_assets",
        "dictionary_rights", "model_rights_and_selection", "selected_dependency_and_sbom",
        "common_snapshot_diff", "runtime_resources_and_performance"
    } and all(g["status"] == "blocked" for g in gates.values()), "eight G0 gate census")
    require(gates["wheel_rights_and_provenance"]["acceptance"] == {
        "archive_notice_audit": "0/35", "execution_permission": "0/35",
        "redistribution_permission": "0/35"
    }, "wheel rights counts")
    require(gates["selected_dependency_and_sbom"]["evidence"]["rust_lock_nodes"] == 49
            and gates["selected_dependency_and_sbom"]["evidence"]["rust_lock_edges"] == 75
            and gates["selected_dependency_and_sbom"]["evidence"]["python_wheel_candidates"] == 35,
            "residual dependency evidence")
    require(gates["common_snapshot_diff"]["evidence"]["actual_comparison"] is None,
            "common snapshot must remain unperformed")
    require(d["non_contact_and_safety"]["rights_holder_publisher_maintainer_contacted"] is False
            and d["non_contact_and_safety"]["email_or_permission_request_prepared"] is False
            and all(v is False for v in d["non_contact_and_safety"].values()),
            "non-contact and prohibited payload boundary")
    admission = d["unchanged_acceptance"]
    require(admission["issue_1"] == "OPEN/BLOCKED"
            and admission["issue_65"] == "OPEN/BLOCKED"
            and admission["gold0"] is True and admission["gold_set_count"] == 0
            and admission["freeze"] is False and admission["freeze_allowed"] is False
            and admission["formal_gate"] is False and admission["formal_g0_accepted"] is False
            and admission["archive_notice_audit"] == "0/35"
            and admission["execution_permission"] == "0/35"
            and admission["redistribution_permission"] == "0/35"
            and admission["formal_independent_crypto_verified"] == 0,
            "residual acceptance must remain blocked")


def validate_all(docs):
    validate_rights(docs["rights"])
    validate_graph(docs["graph"])
    validate_runtime(docs["runtime"])
    validate_performance(docs["performance"])
    validate_resources(docs["resources"])
    validate_residual(docs["residual"])
    return {
        "rights_source_records": 68,
        "unattested_pypi_rows": 19,
        "rust_lock_nodes": 49,
        "rust_lock_edges": 75,
        "python_wheel_candidates": 35,
        "python_required_missing": ["charset_normalizer", "requests", "urllib3"],
        "formal_performance_measurements": 0,
        "archive_execution_redistribution": "0/35",
        "formal_independent_crypto": 0,
        "formal_g0_accepted": False,
    }


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = read_documents()

    def test_positive_current_evidence(self):
        result = validate_all(copy.deepcopy(self.docs))
        self.assertEqual(result["rust_lock_nodes"], 49)
        self.assertEqual(result["unattested_pypi_rows"], 19)
        self.assertFalse(result["formal_g0_accepted"])

    def test_rejects_project_license_promotion(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["project_license"]["owner_approved_project_license"] = True
        with self.assertRaisesRegex(ValueError, "project license"):
            validate_runtime(d["runtime"])

    def test_rejects_model_auto_selection(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["runtime_selection"]["default_profile"]["default_generation_model"] = "0.6b"
        with self.assertRaisesRegex(ValueError, "runtime default"):
            validate_runtime(d["runtime"])

    def test_rejects_private_reuse(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["private_rust_assets"]["reuse_authorized"] = True
        with self.assertRaisesRegex(ValueError, "private Rust"):
            validate_runtime(d["runtime"])

    def test_rejects_rights_promotion(self):
        d = copy.deepcopy(self.docs)
        d["rights"]["unattested_pypi_source_linkage"]["source_rows"][0]["execution_permission"] = True
        with self.assertRaisesRegex(ValueError, "unattested source"):
            validate_rights(d["rights"])

    def test_rejects_graph_as_sbom(self):
        d = copy.deepcopy(self.docs)
        d["graph"]["actual_sbom_verified"] = True
        with self.assertRaisesRegex(ValueError, "static graph"):
            validate_graph(d["graph"])

    def test_rejects_missing_python_closure(self):
        d = copy.deepcopy(self.docs)
        d["graph"]["python"]["required_missing"].remove("requests")
        with self.assertRaisesRegex(ValueError, "Python candidate"):
            validate_graph(d["graph"])

    def test_rejects_test144_leakage(self):
        d = copy.deepcopy(self.docs)
        d["performance"]["evaluation_design"]["test144_development_access"] = True
        with self.assertRaisesRegex(ValueError, "test isolation"):
            validate_performance(d["performance"])

    def test_rejects_unregistered_latency_target(self):
        d = copy.deepcopy(self.docs)
        d["performance"]["performance_thresholds"]["latency_p95_seconds_max"] = 1.0
        with self.assertRaisesRegex(ValueError, "performance budgets"):
            validate_performance(d["performance"])

    def test_rejects_resource_overadmission(self):
        d = copy.deepcopy(self.docs)
        d["resources"]["runtime_admission"]["overall_inference_admitted"] = True
        with self.assertRaisesRegex(ValueError, "resource gate"):
            validate_resources(d["resources"])

    def test_rejects_rightsholder_contact(self):
        d = copy.deepcopy(self.docs)
        d["residual"]["non_contact_and_safety"]["rights_holder_publisher_maintainer_contacted"] = True
        with self.assertRaisesRegex(ValueError, "non-contact"):
            validate_residual(d["residual"])

    def test_rejects_g0_promotion(self):
        d = copy.deepcopy(self.docs)
        d["residual"]["unchanged_acceptance"]["formal_g0_accepted"] = True
        with self.assertRaisesRegex(ValueError, "residual acceptance"):
            validate_residual(d["residual"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--evidence", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    print(json.dumps(validate_all(read_documents()), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

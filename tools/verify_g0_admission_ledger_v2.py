#!/usr/bin/env python3
"""Verify the versioned G0 eight-gate acceptance ledger without changing old evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/evidence/g0-admission-ledger-v2-20261207.json"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import g0_model_artifact_rights_matrix_v1 as model_matrix

SOURCE_PINS = {
    "docs/evidence/g0-residual-gates-20261206.json": {
        "git_blob_sha1": "8f6b753a357ff41afa156a68508bbaf4e5143999",
        "sha256": "76d912649fb09b2234d9b97a0940d211c5c8996aa22e568c019b615d2aca5902",
    },
    "docs/evidence/g0-admission-blockers.json": {
        "git_blob_sha1": "65d755940606f2b9b56bc41f47d53081391fcafb",
        "sha256": "7eeb2e305d9341907bfa8664db259dd318d45a6c20013c768a835b71a0881938",
    },
    "docs/evidence/g0-policy-decisions-v2-20261207.json": {
        "git_blob_sha1": "0df2c5f83d291728e55cb6eb644b065176b45ee5",
        "sha256": "6b39d267b282d93c178b1bdf2ad60f83e43a23f5643e8fb7056b916cf02a6eb5",
    },
    "docs/evidence/g0-model-artifact-rights-matrix-v1-20261207.json": {
        "git_blob_sha1": "367c5c9b11fe2d60ec8958dc51f58fc267bb5f17",
        "sha256": "268c7ccf172258fdd5e95a82e51fca1ceadd371556be127f6a4cc3468969144e",
    },
    "LICENSE": {
        "git_blob_sha1": "996cc71c5e392751442b279556ffb343e272669f",
        "sha256": "31ac8b78b67bd9f77ce5d1644dc1a01ca76853ddbbf06831dcf24ef4d6c89e57",
    },
    "Cargo.toml": {
        "git_blob_sha1": "4bf15c62c23ea84860e426ceee0dcd840c8962bd",
        "sha256": "eebe4900a43915fd6d9bc393d5e2549eea89928db54fc38b21e532c2da4dbc61",
    },
}

GATE_MAP = {
    "private_rust_assets": "private_rust_assets",
    "dictionary_rights": "dictionary_rights",
    "model_artifact_rights": "model_rights_and_selection",
    "wheel_rights": "wheel_rights_and_provenance",
    "dependency_closure": "selected_dependency_and_sbom",
    "common_snapshot_diff": "common_snapshot_diff",
    "runtime_resources": "runtime_resources_and_performance",
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant: {value}")


def load_json(path: Path) -> tuple[dict[str, Any], bytes]:
    raw = path.read_bytes()
    require(len(raw) <= 3_000_000, f"source too large: {path.name}")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_no_duplicates,
                     parse_constant=_reject_constant)
    require(type(obj) is dict, f"JSON root must be object: {path.name}")
    return obj, raw


def _pinned_source(path: str) -> dict[str, Any]:
    expected = SOURCE_PINS[path]
    if path.endswith(".json"):
        value, raw = load_json(ROOT / path)
    else:
        raw = (ROOT / path).read_bytes()
        value = {}
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    digest = hashlib.sha256(raw).hexdigest()
    require(blob == expected["git_blob_sha1"], f"source Git blob mismatch: {path}")
    require(digest == expected["sha256"], f"source SHA256 mismatch: {path}")
    return {"value": value, "raw": raw}


def build_ledger() -> dict[str, Any]:
    loaded = {path: _pinned_source(path) for path in SOURCE_PINS}
    residual = loaded["docs/evidence/g0-residual-gates-20261206.json"]["value"]
    admission = loaded["docs/evidence/g0-admission-blockers.json"]["value"]
    policy = loaded["docs/evidence/g0-policy-decisions-v2-20261207.json"]["value"]
    matrix_doc = loaded["docs/evidence/g0-model-artifact-rights-matrix-v1-20261207.json"]["value"]
    require(model_matrix.verify_current()["status"] == "PASS", "model artifact rights matrix v1 must verify")
    cargo = tomllib.loads(loaded["Cargo.toml"]["raw"].decode("utf-8"))
    require(cargo.get("package", {}).get("publish") is False, "Cargo publish=false must remain fixed")
    require(cargo.get("package", {}).get("license") is None, "Cargo license metadata must remain absent")
    license_text = loaded["LICENSE"]["raw"].decode("utf-8")
    require("MIT License" in license_text and "Copyright (c) 2026 xmeta" in license_text,
            "root project MIT notice and copyright must be present")

    gates: dict[str, Any] = {}
    for current_name, old_name in GATE_MAP.items():
        old = residual["gates"][old_name]
        gates[current_name] = {
            "status": "blocked",
            "last_observed_status": old["status"],
            "last_observed_main_sha": residual["observed_main"],
            "carried_forward_without_reaudit_in_this_change": True,
            "remaining": old.get("remaining", []),
            "evidence": old.get("evidence", {}),
            "source_ledger": "docs/evidence/g0-residual-gates-20261206.json",
            "source_gate_key": old_name,
        }

    training = matrix_doc["training_data_policy"]
    model_candidate_summaries = []
    for candidate in matrix_doc["model_candidates"]:
        model_candidate_summaries.append({
            "id": candidate["id"],
            "repository": candidate["repository"],
            "revision": candidate["revision"],
            "declared_license": candidate["declared_license"],
            "license_source_kind": candidate["license_source"]["kind"],
            "license_source_status": candidate["license_source"]["license_source_status"],
            "standalone_license_file_present": candidate["license_source"]["standalone_license_file_present"],
            "base_model_chain_status": candidate["base_model_chain"]["status"],
            "base_checkpoint_status": candidate["base_checkpoint_status"],
            "conversion_lineage_status": candidate["conversion_lineage_status"],
            "artifact_file_count": len(candidate["artifact_inventory"]),
            "model_payload_artifact_count": sum(1 for a in candidate["artifact_inventory"] if a["is_model_payload_artifact"]),
            "publication_preflight_passed": candidate["evaluation"]["model_publication_preflight_passed"],
            "execution_preflight_passed": candidate["evaluation"]["model_execution_preflight_passed"],
            "execution_authorized": candidate["evaluation"]["model_execution_authorized"],
            "redistribution_authorized": candidate["evaluation"]["model_distribution_authorized"],
        })

    gates["model_artifact_rights"] = {
        "status": "blocked",
        "policy_version": 2,
        "artifact_matrix_version": 1,
        "last_observed_status": residual["gates"]["model_rights_and_selection"]["status"],
        "last_observed_main_sha": residual["observed_main"],
        "historical_evidence": residual["gates"]["model_rights_and_selection"]["evidence"],
        "historical_remaining": residual["gates"]["model_rights_and_selection"]["remaining"],
        "training_data_policy": {
            "payload_distribution_planned": training["dataset_payload_distribution_planned"],
            "dataset_redistribution_is_blanket_model_distribution_gate": training["dataset_redistribution_gate_for_model_distribution"],
            "provenance_status": training["provenance_status"],
            "restriction_assessment_status": training["restriction_assessment_status"],
            "known_model_distribution_restrictions": training["known_model_distribution_restrictions"],
            "privacy_confidentiality_assessment_status": training["privacy_confidentiality_assessment_status"],
            "known_privacy_confidentiality_restrictions": training["known_privacy_confidentiality_restrictions"],
            "provenance_sources": training["provenance_sources"],
            "interpretation": "Training-data provenance remains recorded. Training-data payloads are not published. Dataset redistribution permission is not a blanket model-publication prerequisite; specifically evidenced model-distribution restrictions and identified privacy/confidentiality issues are evaluated individually. Incomplete assessment is not a clean bill of health.",
        },
        "candidate_count": matrix_doc["summary"]["candidate_count"],
        "file_metadata_entry_count": matrix_doc["summary"]["file_metadata_entry_count"],
        "model_payload_files_with_public_metadata_only": matrix_doc["summary"]["model_payload_files_with_source_metadata_only"],
        "local_payloads_verified": matrix_doc["summary"]["local_payloads_verified"],
        "execution_authorized_candidates": matrix_doc["summary"]["execution_authorized_candidates"],
        "redistribution_authorized_candidates": matrix_doc["summary"]["redistribution_authorized_candidates"],
        "candidates": model_candidate_summaries,
        "remaining": [
            "No selected model, tokenizer, configuration, ONNX/OpenVINO or quantized payload was acquired or locally hash-verified; public Git tree/LFS metadata is not actual payload verification.",
            "Qwen repository LICENSE sources are pinned as Apache-2.0, but exact local weights/tokenizer/config identity and exact base checkpoint consumed by training remain unverified.",
            "Bekko MIT is a model-card declaration only; no standalone LICENSE was present in the inspected tree. Exact consumed base checkpoints, ONNX conversion provenance and quantization lineage remain unresolved.",
            "Local execution permission and redistribution permission remain separate and false for every candidate/artifact.",
            "Bekko ONNX Runtime is absent from the fixed 35-wheel candidate lock; dependency closure and wheel rights remain separate blocked gates.",
            "Training-data provenance is partial, restriction assessment is incomplete, and privacy/confidentiality assessment is not assessed; this is not represented as a clean result or a blanket dataset-redistribution gate.",
        ],
        "source_ledger": "docs/evidence/g0-residual-gates-20261206.json",
        "source_gate_key": "model_rights_and_selection",
    }

    gates["wheel_rights"]["counters"] = {
        "wheel_count": 35,
        "archive_notice_audit": "0/35",
        "local_execution_permission": "0/35",
        "redistribution_permission": "0/35",
        "formal_independent_crypto_verification": 0,
        "lock_sha256": "22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab",
    }
    gates["dependency_closure"]["onnxruntime_in_fixed_35_wheel_lock"] = False
    gates["common_snapshot_diff"]["actual_comparison"] = None
    gates["runtime_resources"]["native_inference_min_ram_bytes"] = 6120513720

    gates["project_license"] = {
        "status": "satisfied_project_owned_code_only",
        "owner_decision": "complete",
        "spdx": "MIT",
        "copyright_notice": "Copyright (c) 2026 xmeta",
        "root_license_file": {
            "path": "LICENSE",
            "git_blob_sha1": SOURCE_PINS["LICENSE"]["git_blob_sha1"],
            "sha256": SOURCE_PINS["LICENSE"]["sha256"],
            "full_mit_text_present": True,
        },
        "scope": "project-owned code only; no third-party dependencies, dictionaries, models, private assets or separately licensed materials are relicensed",
        "cargo_manifest": {
            "git_blob_sha1": SOURCE_PINS["Cargo.toml"]["git_blob_sha1"],
            "sha256": SOURCE_PINS["Cargo.toml"]["sha256"],
            "license_field": None,
            "publish": False,
            "bytes_unchanged": True,
        },
        "root_project_code_license_status": "applied",
        "third_party_and_per_file_notice_inventory_status": "incomplete",
        "whole_repository_distribution_authorized": False,
        "remaining_release_limitations_not_project_code_license_blockers": [
            "Other embedded/per-file copyright and third-party notice inventory has not been independently completed; the root MIT notice is not a blanket third-party grant.",
            "Exact wheel/archive notices, dictionary rights, model artifact rights and private Rust rights remain separate blocked gates.",
        ],
        "supersedes_prior_project_license_claims": [
            "docs/evidence/g0-admission-blockers.json: blocker index 0 said the owner had not selected a code license and root LICENSE was absent.",
            "docs/evidence/g0-residual-gates-20261206.json: project_license owner_approved_license=false and root_license_http_status=404 describe the pre-decision observation only.",
        ],
    }

    require(len(gates) == 8, "G0 must retain exactly eight independent gates")
    require(all(gates[name]["status"] == "blocked" for name in GATE_MAP), "external G0 gates must remain blocked")
    return {
        "schema_version": 2,
        "recorded_at": "2026-12-07",
        "purpose": "Versioned G0 eight-gate acceptance ledger after the owner-approved project MIT and model-publication policy decision; not a G0 acceptance receipt.",
        "current_pr_base_main_sha": "e9778238bf806df22afa3917e4dac3e3b6f1caca",
        "last_consolidated_residual_ledger_main_sha": residual["observed_main"],
        "historical_residual_evidence_files": residual["evidence_files"],
        "historical_observations_scope": "Carried-forward entries describe the pinned historical main, not a fresh audit of current main. Later partial native/synthetic or dependency evidence is not negated; no external gate is promoted here.",
        "last_admission_blocker_ledger_main_sha": admission["observed_main"],
        "source_evidence": [{"path": path, **pins} for path, pins in SOURCE_PINS.items()],
        "supersedes_historically_without_mutating": [
            {"path": "docs/evidence/g0-admission-blockers.json", "git_blob_sha1": SOURCE_PINS["docs/evidence/g0-admission-blockers.json"]["git_blob_sha1"]},
            {"path": "docs/evidence/g0-residual-gates-20261206.json", "git_blob_sha1": SOURCE_PINS["docs/evidence/g0-residual-gates-20261206.json"]["git_blob_sha1"]},
        ],
        "g0_status": "BLOCKED",
        "gate_count": 8,
        "blocked_gate_count": 7,
        "gates": gates,
        "issue_states": {"1": "open", "2": "open", "50": "open", "51": "open", "65": "open"},
        "acceptance": {
            "formal_g0_accepted": False,
            "formal_gate": False,
            "rights_authorized": False,
            "gold0": True,
            "gold_set_count": 0,
            "freeze": False,
            "freeze_allowed": False,
        },
        "safety_boundary": {
            "rights_holder_contacted": False,
            "unlicensed_wheel_payload_accessed": False,
            "unlicensed_model_payload_accessed": False,
            "real_dictionary_payload_accessed": False,
            "private_rust_assets_accessed": False,
            "test144_accessed": False,
            "model_inference_executed": False,
        },
    }


def verify_ledger(document: dict[str, Any]) -> dict[str, Any]:
    expected = build_ledger()
    actual = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    wanted = json.dumps(expected, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(actual == wanted, "G0 admission ledger v2 differs from pinned evidence projection")
    require(document["gate_count"] == 8 and document["blocked_gate_count"] == 7, "G0 gate count/status mismatch")
    require(document["acceptance"]["formal_g0_accepted"] is False, "formal G0 must remain false")
    require(document["acceptance"]["freeze_allowed"] is False and document["acceptance"]["freeze"] is False,
            "freeze must remain disallowed")
    require(document["gates"]["model_artifact_rights"]["training_data_policy"]["dataset_redistribution_is_blanket_model_distribution_gate"] is False,
            "training data redistribution cannot be a blanket model publication gate")
    require(document["gates"]["project_license"]["status"] == "satisfied_project_owned_code_only",
            "project code license must be distinguished from third-party clearance")
    require(document["gates"]["project_license"]["whole_repository_distribution_authorized"] is False,
            "whole repository distribution must remain unauthorized")
    return {"status": "PASS", "gate_count": 8, "blocked_gate_count": 7,
            "project_owned_code_license": "MIT-applied", "model_candidates": 5,
            "formal_g0_accepted": False, "freeze_allowed": False}


def verify_current() -> dict[str, Any]:
    document, _ = load_json(EVIDENCE)
    return verify_ledger(document)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write deterministic versioned G0 ledger")
    parser.add_argument("--self-test", action="store_true", help="run a small source-bound self-test")
    args = parser.parse_args()
    if args.self_test:
        verify_ledger(build_ledger())
        print("G0 admission ledger v2 self-test: PASS")
        return 0
    if args.write:
        document = build_ledger()
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                            encoding="utf-8", newline="\n")
        print(json.dumps({"status": "WRITTEN", "path": str(EVIDENCE.relative_to(ROOT)),
                          "gate_count": document["gate_count"], "blocked_gate_count": document["blocked_gate_count"]}, sort_keys=True))
        return 0
    print(json.dumps(verify_current(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

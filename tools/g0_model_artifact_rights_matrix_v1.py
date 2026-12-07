#!/usr/bin/env python3
"""Versioned, metadata-only rights matrix for Qwen and Bekko model artifacts.

This projection joins existing immutable public-tree metadata, model-card/license
source records, runtime selection metadata, and G0 model-rights policy v2. It
never fetches or opens model/tokenizer/ONNX payloads and never authorizes use.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/evidence/g0-model-artifact-rights-matrix-v1-20261207.json"

SOURCE_PINS = {
    "docs/evidence/g0-model-artifact-metadata-20261206.json": {
        "git_blob_sha1": "dbcbe1f45497cdb7a51d19a4c371434e6aaf407c",
        "sha256": "eb5a5ff5c605eab2f6366578b582ca3ae7ff6233b7b7fe0531772d849d0bfaee",
    },
    "docs/evidence/g0-model-rights-public-source-delta-20261206.json": {
        "git_blob_sha1": "b12997fea339114242b8379f9621c7fe1d53e815",
        "sha256": "25751593176299fc1b863f912110a4ef4d19187947e0c1501706f2e7a719de9b",
    },
    "docs/evidence/g0-runtime-configuration-20261206.json": {
        "git_blob_sha1": "4864af07d72fd3701af7e0b37b27c146ca3eeed8",
        "sha256": "7adb3dc9c5882d1d4283b10d824313b2cb484e79bc561a548643672d7f0c75c8",
    },
    "docs/evidence/g0-policy-decisions-v2-20261207.json": {
        "git_blob_sha1": "0df2c5f83d291728e55cb6eb644b065176b45ee5",
        "sha256": "6b39d267b282d93c178b1bdf2ad60f83e43a23f5643e8fb7056b916cf02a6eb5",
    },
}

PROFILE_MAP = {
    "qwen3-0.6b": "0.6b",
    "qwen3-1.7b": "1.7b",
    "qwen3-4b": "4b",
    "bekko-a8m": "a8m",
    "bekko-a25m": "a25m",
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
    require(len(raw) <= 2_000_000, f"source too large: {path.name}")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_no_duplicates,
                       parse_constant=_reject_constant)
    require(type(value) is dict, f"JSON root must be object: {path.name}")
    return value, raw


def _source(path: str) -> dict[str, Any]:
    expected = SOURCE_PINS[path]
    value, raw = load_json(ROOT / path)
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    digest = hashlib.sha256(raw).hexdigest()
    require(blob == expected["git_blob_sha1"], f"source Git blob mismatch: {path}")
    require(digest == expected["sha256"], f"source SHA256 mismatch: {path}")
    return value


def _role(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    if path == "LICENSE":
        return "license_source"
    if name.lower() == "readme.md":
        return "model_card"
    if name == ".gitattributes":
        return "repository_metadata"
    if name in {"model.safetensors", "model.safetensors.index.json"} or name.startswith("model-") and name.endswith(".safetensors"):
        return "weights" if name.endswith(".safetensors") else "weight_index"
    if name in {"tokenizer.json", "tokenizer_config.json", "vocab.json", "merges.txt", "special_tokens_map.json"}:
        return "tokenizer"
    if name in {"config.json", "generation_config.json", "config_sentence_transformers.json", "modules.json", "sentence_bert_config.json"} or path.endswith("/config.json"):
        return "configuration"
    if path == "onnx/model.onnx":
        return "converted_model"
    if path.startswith("onnx/"):
        return "conversion_or_quantization_alternative"
    if path.startswith("openvino/"):
        return "conversion_alternative"
    return "auxiliary_metadata"


def _is_payload_role(role: str) -> bool:
    return role in {
        "weights", "weight_index", "tokenizer", "configuration",
        "converted_model", "conversion_or_quantization_alternative",
        "conversion_alternative",
    }


def _candidate_license(candidate: dict[str, Any], profile: dict[str, Any],
                       rights_delta: dict[str, Any], runtime: dict[str, Any]) -> dict[str, Any]:
    if candidate["family"] == "qwen":
        common = runtime["runtime_selection"]["qwen_generation"]["common_tokenizer_and_license_files"]["LICENSE"]
        license_entry = next((e for e in profile["entries"] if e.get("path") == "LICENSE"), None)
        require(license_entry is not None, f"Qwen LICENSE metadata missing: {candidate['id']}")
        require(license_entry["oid"] == common["git_blob_sha1"], f"Qwen LICENSE blob mismatch: {candidate['id']}")
        return {
            "kind": "repository_license_file",
            "path": "LICENSE",
            "source_url": f"https://huggingface.co/{profile['repository']}/blob/{profile['revision']}/LICENSE",
            "repository": profile["repository"],
            "revision": profile["revision"],
            "git_blob_sha1": license_entry["oid"],
            "sha256": common["sha256"],
            "sha256_basis": "fixed Qwen common LICENSE raw hash; this candidate revision has the same pinned Git blob SHA-1",
            "declared_license": candidate["declared_license"],
            "license_source_status": candidate["license_source_status"],
            "standalone_license_file_present": True,
            "scope_status": "repository-level license source pinned; per-artifact applicability and actual payload identity are not independently verified",
        }
    card = next((x for x in rights_delta["bekko_model_card_chain"]["runtime_candidates"]
                 if x["repository"] == profile["repository"]), None)
    require(card is not None, f"Bekko model card source missing: {candidate['id']}")
    require(card["revision"] == profile["revision"], f"Bekko model card revision mismatch: {candidate['id']}")
    readme = next((e for e in profile["entries"] if e.get("path") == "README.md"), None)
    require(readme is not None and readme["oid"] == card["git_blob_sha1"],
            f"Bekko model card Git blob mismatch: {candidate['id']}")
    return {
        "kind": "model_card_front_matter_declaration",
        "path": card["path"],
        "source_url": card["url"],
        "repository": card["repository"],
        "revision": card["revision"],
        "git_blob_sha1": card["git_blob_sha1"],
        "sha256": card["sha256"],
        "sha256_basis": "raw model-card bytes pinned by the existing public-source delta",
        "declared_license": card["declared_license"],
        "license_source_status": candidate["license_source_status"],
        "standalone_license_file_present": False,
        "scope_status": "model-card declaration only; no standalone LICENSE/NOTICE/COPYING source was present in the inspected repository tree",
    }


def _base_chain(candidate: dict[str, Any], rights_delta: dict[str, Any]) -> dict[str, Any]:
    if candidate["family"] == "qwen":
        if candidate["id"] != "qwen3-4b":
            return {"status": "unknown_not_declared_in_the_retained_candidate_evidence", "links": [],
                    "exact_checkpoint_consumed": False, "checkpoint_revision_consumed": None}
        base = rights_delta["qwen3_4b"]["base_model_card"]
        return {
            "status": "base_repository_card_and_license_pinned_but_consumed_checkpoint_unknown",
            "links": [{
                "repository": base["repository"], "revision": base["revision"],
                "model_card_path": base["model_card"]["path"],
                "model_card_git_blob_sha1": base["model_card"]["git_blob_sha1"],
                "model_card_sha256": base["model_card"]["sha256"],
                "declared_license": base["declared_license"],
                "license_path": base["license_file"]["path"],
                "license_git_blob_sha1": base["license_file"]["git_blob_sha1"],
                "license_sha256": base["license_file"]["sha256"],
                "relation": rights_delta["qwen3_4b"].get("base_model_relation"),
                "execution_rights_status": "unknown", "redistribution_rights_status": "unknown",
                "execution_authorized": False, "redistribution_authorized": False,
            }],
            "exact_checkpoint_consumed": False,
            "checkpoint_revision_consumed": None,
        }

    chain = rights_delta["bekko_model_card_chain"]
    runtime_candidate = next(x for x in chain["runtime_candidates"] if x["key"] == candidate["profile"])
    cards = {x["repository"]: x for x in chain["base_model_cards"]}
    links = []
    repository = runtime_candidate["base_model_repository"]
    visited = set()
    while repository:
        require(repository not in visited, f"base model cycle: {candidate['id']}")
        visited.add(repository)
        card = cards.get(repository)
        if card is None:
            break
        links.append({
            "repository": card["repository"], "revision": card["revision"],
            "model_card_path": card["path"], "model_card_git_blob_sha1": card["git_blob_sha1"],
            "model_card_sha256": card["sha256"], "declared_license": card["declared_license"],
            "base_model_repository": card.get("base_model_repository"),
            "relation": card.get("base_model_relation"),
            "standalone_license_file_present": None,
            "standalone_license_file_presence_status": "not_established_by_retained_base_card_evidence",
            "use_note": card.get("use_note"),
            "pretraining_merge_note": card.get("pretraining_merge_note"),
            "declared_datasets": card.get("declared_datasets", []),
            "exact_checkpoint_consumed": False,
            "execution_rights_status": "unknown", "redistribution_rights_status": "unknown",
            "execution_authorized": False, "redistribution_authorized": False,
        })
        repository = card.get("base_model_repository")
    return {
        "status": "public_model_card_chain_pinned_but_exact_training_checkpoint_unknown" if links else "base_model_chain_unresolved",
        "links": links,
        "exact_checkpoint_consumed": False,
        "checkpoint_revision_consumed": None,
        "declared_datasets": next((x["declared_datasets"] for x in reversed(links) if x.get("declared_datasets")), []),
        "dataset_rights_assessment_status": "not_audited",
    }


def evaluate_candidate_rights(candidate: dict[str, Any], training: dict[str, Any]) -> dict[str, Any]:
    payloads = [x for x in candidate["artifact_inventory"] if x["is_model_payload_artifact"]]
    distribution_blockers: list[str] = []
    execution_blockers: list[str] = []
    if candidate["license_source"]["license_source_status"] != "reviewed":
        distribution_blockers.append("applicable-model-license-source-not-independently-reviewed")
    if candidate["base_model_chain"]["status"] not in {
        "base_checkpoint_verified", "not_applicable_with_source_evidence",
    }:
        distribution_blockers.append("base-checkpoint-consumed-by-training-not-verified")
    if candidate["conversion_lineage_status"] not in {"verified", "not_applicable"}:
        distribution_blockers.append("conversion-or-quantization-lineage-unresolved")
        execution_blockers.append("conversion-or-quantization-lineage-unresolved")
    if candidate["base_model_chain"]["status"] not in {
        "base_checkpoint_verified", "not_applicable_with_source_evidence",
    }:
        execution_blockers.append("base-checkpoint-consumed-by-training-not-verified")
    for link in candidate["base_model_chain"].get("links", []):
        if link.get("redistribution_rights_status") != "confirmed":
            distribution_blockers.append("base-model-redistribution-rights-unresolved:" + link["repository"])
        if link.get("execution_rights_status") != "confirmed":
            execution_blockers.append("base-model-execution-rights-unresolved:" + link["repository"])
    for item in payloads:
        expression = item.get("applicable_license_expression")
        evidence_sha = item.get("applicable_license_evidence_sha256")
        if (item.get("applicable_license_status") != "independently_established_for_exact_artifact"
                or not isinstance(expression, str) or not expression.strip()
                or not isinstance(evidence_sha, str) or len(evidence_sha) != 64
                or any(ch not in "0123456789abcdef" for ch in evidence_sha)):
            blocker = "artifact-applicable-license-unresolved:" + item["path"]
            distribution_blockers.append(blocker)
            execution_blockers.append(blocker)
        if item["source_identity_status"] != "verified":
            distribution_blockers.append("artifact-source-identity-unverified:" + item["path"])
        if item["payload_integrity_status"] != "verified":
            distribution_blockers.append("artifact-payload-integrity-unverified:" + item["path"])
        if item["redistribution_rights_status"] != "confirmed":
            distribution_blockers.append("artifact-redistribution-rights-unresolved:" + item["path"])
        if item["source_identity_status"] != "verified":
            execution_blockers.append("artifact-source-identity-unverified:" + item["path"])
        if item["payload_integrity_status"] != "verified":
            execution_blockers.append("artifact-payload-integrity-unverified:" + item["path"])
        if item["execution_rights_status"] != "confirmed":
            execution_blockers.append("artifact-execution-rights-unresolved:" + item["path"])
    for restriction in training["known_model_distribution_restrictions"]:
        if restriction.get("blocks_model_distribution") is True:
            distribution_blockers.append("explicit-training-data-model-distribution-restriction:" + restriction["id"])
    for restriction in training["known_privacy_confidentiality_restrictions"]:
        if restriction.get("blocks_model_distribution") is True:
            distribution_blockers.append("identified-privacy-or-confidentiality-restriction:" + restriction["id"])
    for restriction in candidate["known_model_distribution_restrictions"]:
        if restriction.get("blocks_model_distribution") is True:
            distribution_blockers.append("explicit-model-artifact-distribution-restriction:" + restriction["id"])
    return {
        "model_publication_preflight_passed": not distribution_blockers,
        "model_execution_preflight_passed": not execution_blockers,
        "model_distribution_authorized": False,
        "model_execution_authorized": False,
        "distribution_blockers": sorted(set(distribution_blockers)),
        "execution_blockers": sorted(set(execution_blockers)),
        "training_data_redistribution_is_independent_model_gate": False,
        "training_data_provenance_status": training["provenance_status"],
        "training_data_restriction_assessment_status": training["restriction_assessment_status"],
        "privacy_confidentiality_assessment_status": training["privacy_confidentiality_assessment_status"],
    }


def build_matrix() -> dict[str, Any]:
    metadata = _source("docs/evidence/g0-model-artifact-metadata-20261206.json")
    rights_delta = _source("docs/evidence/g0-model-rights-public-source-delta-20261206.json")
    runtime = _source("docs/evidence/g0-runtime-configuration-20261206.json")
    policy = _source("docs/evidence/g0-policy-decisions-v2-20261207.json")
    profiles = {x["profile"]: x for x in metadata["profiles"]}
    policy_candidates = {x["id"]: x for x in policy["model_candidates"]}
    runtime_qwen = {x["key"]: x for x in runtime["runtime_selection"]["qwen_generation"]["candidates"]}
    runtime_bekko = {x["key"]: x for x in runtime["runtime_selection"]["bekko_embedding"]["candidates"]}
    training_source = policy["training_data_policy"]
    training = {
        "dataset_payload_distribution_planned": training_source["payload_distribution_planned"],
        "payload_distribution_required_for_model_distribution": training_source["payload_distribution_required_for_model_distribution"],
        "dataset_redistribution_gate_for_model_distribution": training_source["redistribution_rights_are_model_distribution_gate"],
        "provenance_status": training_source["provenance_status"],
        "restriction_assessment_status": training_source["restriction_assessment_status"],
        "known_model_distribution_restrictions": training_source["known_model_distribution_restrictions"],
        "privacy_confidentiality_assessment_status": "not_assessed",
        "known_privacy_confidentiality_restrictions": [],
        "training_data_payload_accessed": False,
        "training_data_payload_hashes": [],
        "interpretation": "Training-data payloads are not published. Their redistribution permission is not a blanket prerequisite for model publication. Provenance is retained; specifically evidenced model-distribution restrictions and identified privacy/confidentiality issues are evaluated individually. Incomplete assessment is not represented as a clean bill of health.",
    }
    candidates = []
    for candidate_id, profile_id in PROFILE_MAP.items():
        p = profiles[profile_id]
        family = "qwen" if p["kind"] == "qwen" else "bekko"
        policy_candidate = {**policy_candidates[candidate_id], "family": family}
        runtime_candidate = (runtime_qwen if family == "qwen" else runtime_bekko)[profile_id]
        license_source = _candidate_license(policy_candidate, p, rights_delta, runtime)
        base_chain = _base_chain({**policy_candidate, "profile": profile_id}, rights_delta)
        selected = set(x for x in p.get("runtime_expected_paths", []) if x != "LICENSE")
        artifact_inventory = []
        for entry in p["entries"]:
            if entry.get("type") != "file":
                continue
            path = entry["path"]
            role = _role(path)
            is_payload = _is_payload_role(role)
            lfs = entry.get("lfs")
            if path == "README.md" and family == "bekko":
                metadata_sha = license_source["sha256"]
            elif path == "LICENSE" and family == "qwen":
                metadata_sha = license_source["sha256"]
            else:
                metadata_sha = None
            if path in selected:
                selection = "selected_in_optional_runtime_profile_not_formally_frozen"
            elif role in {"converted_model", "conversion_or_quantization_alternative", "conversion_alternative"}:
                selection = "public_metadata_alternative_not_selected"
            else:
                selection = "public_repository_inventory_only_selection_not_proven"
            artifact_inventory.append({
                "path": path,
                "role": role,
                "source_url": f"https://huggingface.co/{p['repository']}/blob/{p['revision']}/{path}",
                "repository": p["repository"],
                "revision": p["revision"],
                "git_blob_sha1": entry["oid"],
                "git_object_kind": "lfs_pointer_blob" if lfs else "git_blob",
                "size_bytes": entry["size"],
                "source_declared_lfs_sha256": lfs["oid"] if lfs else None,
                "source_metadata_sha256": metadata_sha,
                "source_sha256_interpretation": "LFS metadata digest only; payload not downloaded or independently verified" if lfs else ("pinned model-card/license source bytes" if metadata_sha else "not present in retained public tree metadata"),
                "selection_status": selection,
                "is_model_payload_artifact": is_payload,
                "source_identity_status": "public_repository_tree_metadata_only" if is_payload else "public_metadata_source_pinned",
                "payload_integrity_status": "not_acquired" if is_payload else "not_applicable_metadata_source",
                "local_payload_sha256": None,
                "declared_license_expression": policy_candidate["declared_license"],
                "applicable_license_expression": None,
                "applicable_license_status": "not_independently_established_for_exact_artifact",
                "applicable_license_evidence_sha256": None,
                "license_source_kind": license_source["kind"],
                "license_source_git_blob_sha1": license_source["git_blob_sha1"],
                "license_source_sha256": license_source["sha256"],
                "license_scope_status": license_source["scope_status"],
                "execution_rights_status": "unknown" if is_payload else "not_applicable_metadata_source",
                "redistribution_rights_status": "unknown" if is_payload else "not_applicable_metadata_source",
                "execution_authorized": False if is_payload else None,
                "redistribution_authorized": False if is_payload else None,
            })
        candidate = {
            "id": candidate_id,
            "family": family,
            "profile": profile_id,
            "repository": p["repository"],
            "revision": p["revision"],
            "declared_license": policy_candidate["declared_license"],
            "license_source": license_source,
            "base_checkpoint_status": policy_candidate["base_checkpoint_status"],
            "base_model_chain": base_chain,
            "conversion_lineage_status": policy_candidate["conversion_lineage_status"],
            "runtime_selection": {
                "profile_implemented": runtime_candidate.get("implemented_profile"),
                "formal_v0_1_profile_selected": runtime["runtime_selection"]["formal_v0_1_profile_selected"],
                "default_profile_uses_model": False,
                "selected_runtime_paths": sorted(selected),
                "runtime_artifact_selection_is_not_release_freeze": True,
            },
            "candidate_level_rights": {
                "model_payload_accessed": policy_candidate["model_payload_accessed"],
                "execution_authorized": policy_candidate["execution_authorized"],
                "redistribution_authorized": policy_candidate["redistribution_authorized"],
                "artifact_roles": policy_candidate["artifacts"],
            },
            "known_model_distribution_restrictions": policy_candidate["known_model_distribution_restrictions"],
            "artifact_inventory": artifact_inventory,
        }
        candidate["evaluation"] = evaluate_candidate_rights(candidate, training)
        candidates.append(candidate)

    # Preserve declared training-data provenance without treating it as proof of
    # actual training inputs. Bekko's public base-model cards declare datasets;
    # the retained Qwen cards do not expose a dataset list in this evidence set.
    training["provenance_sources"] = []
    for candidate in candidates:
        card = next((x for x in candidate["artifact_inventory"] if x["role"] == "model_card"), None)
        declared_link = next((x for x in reversed(candidate["base_model_chain"].get("links", []))
                              if x.get("declared_datasets")), None)
        training["provenance_sources"].append({
            "candidate_id": candidate["id"],
            "candidate_repository": candidate["repository"],
            "candidate_revision": candidate["revision"],
            "candidate_model_card": None if card is None else {
                "path": card["path"], "source_url": card["source_url"],
                "git_blob_sha1": card["git_blob_sha1"], "sha256": card["source_metadata_sha256"],
            },
            "status": "public_base_model_card_dataset_declaration_pinned_actual_training_inputs_unverified" if declared_link else "dataset_source_list_not_present_in_retained_pinned_public_evidence",
            "declared_dataset_source_card": None if declared_link is None else {
                "repository": declared_link["repository"], "revision": declared_link["revision"],
                "path": declared_link["model_card_path"],
                "git_blob_sha1": declared_link["model_card_git_blob_sha1"],
                "sha256": declared_link["model_card_sha256"],
            },
            "declared_dataset_sources": [] if declared_link is None else declared_link["declared_datasets"],
            "base_model_card_chain_refs": [{
                "repository": x["repository"], "revision": x["revision"],
                "path": x["model_card_path"], "git_blob_sha1": x["model_card_git_blob_sha1"],
                "sha256": x["model_card_sha256"],
            } for x in candidate["base_model_chain"].get("links", [])],
            "actual_training_dataset_usage_verified": False,
            "dataset_payload_accessed": False,
            "dataset_redistribution_rights_reviewed": False,
            "dataset_redistribution_gate_for_model_distribution": False,
        })

    return {
        "schema_version": 1,
        "recorded_at": "2026-12-07",
        "purpose": "File-level rights and provenance projection for the exact public model candidates already recorded by G0; not an execution or redistribution authorization.",
        "source_evidence": [
            {"path": path, **pins} for path, pins in SOURCE_PINS.items()
        ],
        "access_boundary": {
            "public_metadata_and_existing_evidence_only": True,
            "model_weight_payload_accessed": False,
            "tokenizer_payload_accessed": False,
            "onnx_openvino_or_quantized_payload_accessed": False,
            "model_inference_executed": False,
            "external_model_or_dataset_payload_downloaded": False,
            "rights_holder_contacted": False,
        },
        "training_data_policy": training,
        "model_candidates": candidates,
        "summary": {
            "candidate_count": len(candidates),
            "candidate_ids": [x["id"] for x in candidates],
            "file_metadata_entry_count": sum(len(x["artifact_inventory"]) for x in candidates),
            "model_payload_files_with_source_metadata_only": sum(1 for x in candidates for a in x["artifact_inventory"] if a["is_model_payload_artifact"]),
            "local_payloads_verified": 0,
            "execution_authorized_candidates": 0,
            "redistribution_authorized_candidates": 0,
            "publication_preflight_passed_candidates": sum(1 for x in candidates if x["evaluation"]["model_publication_preflight_passed"]),
            "execution_preflight_passed_candidates": sum(1 for x in candidates if x["evaluation"]["model_execution_preflight_passed"]),
        },
        "acceptance": {"formal_g0_accepted": False, "freeze_allowed": False, "freeze": False},
    }


def verify_matrix(matrix: dict[str, Any]) -> dict[str, Any]:
    expected = build_matrix()
    actual_bytes = json.dumps(matrix, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_bytes = json.dumps(expected, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(actual_bytes == expected_bytes, "model artifact rights matrix differs from pinned source projection")
    require(matrix["training_data_policy"]["dataset_redistribution_gate_for_model_distribution"] is False,
            "dataset redistribution must not be a blanket model distribution gate")
    require(matrix["training_data_policy"]["privacy_confidentiality_assessment_status"] == "not_assessed",
            "unassessed privacy/confidentiality must not be represented as clean")
    require(matrix["acceptance"] == {"formal_g0_accepted": False, "freeze_allowed": False, "freeze": False},
            "G0/freeze acceptance must remain false")
    return {
        "status": "PASS",
        "candidate_count": matrix["summary"]["candidate_count"],
        "file_metadata_entry_count": matrix["summary"]["file_metadata_entry_count"],
        "local_payloads_verified": matrix["summary"]["local_payloads_verified"],
        "execution_authorized_candidates": matrix["summary"]["execution_authorized_candidates"],
        "redistribution_authorized_candidates": matrix["summary"]["redistribution_authorized_candidates"],
        "formal_g0_accepted": False,
        "freeze_allowed": False,
    }


def verify_current() -> dict[str, Any]:
    matrix, _ = load_json(EVIDENCE)
    return verify_matrix(matrix)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write deterministic evidence from pinned metadata sources")
    parser.add_argument("--self-test", action="store_true", help="run a small deterministic self-test")
    args = parser.parse_args()
    if args.self_test:
        matrix = build_matrix()
        require(verify_matrix(matrix)["status"] == "PASS", "matrix self-test failed")
        print("G0 model artifact rights matrix v1 self-test: PASS")
        return 0
    if args.write:
        matrix = build_matrix()
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(json.dumps(matrix, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(json.dumps({"status": "WRITTEN", "path": str(EVIDENCE.relative_to(ROOT)), "summary": matrix["summary"]}, sort_keys=True))
        return 0
    print(json.dumps(verify_current(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

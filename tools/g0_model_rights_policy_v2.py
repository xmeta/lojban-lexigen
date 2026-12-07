#!/usr/bin/env python3
"""Versioned G0 policy preflight for project MIT intent and model publication.

This checks policy/evidence separation only. It does not authenticate grants,
inspect model or training-data payloads, authorize execution/distribution, or
promote formal G0 acceptance.
"""
import argparse
import hashlib
import json
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EVIDENCE = ROOT / "docs/evidence/g0-policy-decisions-v2-20261207.json"
MAX_BYTES = 256 * 1024
HEX64 = set("0123456789abcdef")
CANDIDATE_IDS = {
    "qwen3-0.6b", "qwen3-1.7b", "qwen3-4b",
    "bekko-a8m", "bekko-a25m",
}
ARTIFACT_ROLES = {"weights", "tokenizer", "configuration"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("non-finite JSON constant: " + value)


def parse_json(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "evidence byte limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant)


def _keys(value, expected, label):
    require(type(value) is dict and set(value) == set(expected.split()),
            label + " schema")


def _sha256(value):
    return (type(value) is str and len(value) == 64
            and all(ch in HEX64 for ch in value) and value != "0" * 64)


def _restriction_rows(rows, label):
    require(type(rows) is list, label + " restrictions")
    seen = set()
    for row in rows:
        _keys(row, "id blocks_model_distribution evidence_sha256", label + " restriction")
        require(type(row["id"]) is str and 0 < len(row["id"]) <= 160
                and row["id"] not in seen, label + " restriction identity")
        seen.add(row["id"])
        require(type(row["blocks_model_distribution"]) is bool,
                label + " restriction effect")
        require(_sha256(row["evidence_sha256"]), label + " restriction evidence pin")


def evaluate_candidate(candidate, training_data_policy):
    """Evaluate documented requirements; never grant permission or G0 acceptance."""
    distribution_blockers = []
    execution_blockers = []
    payload_blockers = []

    if candidate["license_source_status"] != "reviewed":
        distribution_blockers.append("model-license-scope-not-reviewed")
    if candidate["base_checkpoint_status"] not in (
            "resolved_and_rights_reviewed", "not_applicable"):
        distribution_blockers.append("base-checkpoint-rights-unresolved")
    if candidate["conversion_lineage_status"] not in ("verified", "not_applicable"):
        distribution_blockers.append("conversion-lineage-unresolved")

    for artifact in candidate["artifacts"]:
        role = artifact["role"]
        if artifact["source_identity_status"] != "verified":
            distribution_blockers.append(role + "-source-identity-unverified")
        if artifact["redistribution_rights_status"] != "confirmed":
            distribution_blockers.append(role + "-redistribution-rights-unresolved")
        if artifact["execution_rights_status"] != "confirmed":
            execution_blockers.append(role + "-execution-rights-unresolved")
        if artifact["payload_integrity_status"] != "verified":
            payload_blockers.append(role + "-payload-integrity-unverified")

    restrictions = (training_data_policy["known_model_distribution_restrictions"]
                    + candidate["known_model_distribution_restrictions"])
    if any(row["blocks_model_distribution"] for row in restrictions):
        distribution_blockers.append("explicit-training-or-model-license-restriction")

    distribution_blockers = sorted(set(distribution_blockers))
    execution_blockers = sorted(set(execution_blockers))
    payload_blockers = sorted(set(payload_blockers))
    requirements = not distribution_blockers
    payload_verified = not payload_blockers
    return {
        "model_distribution_requirements_satisfied": requirements,
        "model_distribution_blockers": distribution_blockers,
        "model_execution_requirements_satisfied": not execution_blockers,
        "model_execution_blockers": execution_blockers,
        "model_payload_integrity_verified": payload_verified,
        "model_payload_blockers": payload_blockers,
        "model_publication_preflight_passed": requirements and payload_verified,
        "model_runtime_preflight_passed": requirements and payload_verified and not execution_blockers,
        "model_distribution_authorized": False,
        "model_execution_authorized": False,
        "formal_g0_accepted": False,
    }


def validate_document(document):
    _keys(document,
          "schema_version policy_id recorded_on authority_decisions project_license "
          "training_data_policy model_candidates evidence_references safety_boundary acceptance",
          "policy document")
    require(type(document["schema_version"]) is int and document["schema_version"] == 2,
            "policy schema version")
    require(document["policy_id"] == "g0-rights-policy-v2"
            and document["recorded_on"] == "2026-12-07", "policy identity/date")

    authority = document["authority_decisions"]
    _keys(authority, "project_license_spdx training_data_payload_distribution model_artifact_distribution",
          "authority decisions")
    require(authority == {
        "project_license_spdx": "MIT",
        "training_data_payload_distribution": False,
        "model_artifact_distribution": "per-artifact-license-and-provenance",
    }, "owner-directed policy decisions")

    project = document["project_license"]
    _keys(project, "selected_spdx decision_status implementation_status copyright_holder "
                   "copyright_holder_status root_license_file_present root_license_file_sha256 "
                   "root_license_file_git_blob_sha1 cargo_license_field_present "
                   "cargo_manifest_sha256 cargo_manifest_git_blob_sha1 "
                   "other_notice_inventory_status project_code_distribution_authorized", "project license")
    require(project["selected_spdx"] == "MIT"
            and project["decision_status"] == "owner_selected"
            and project["implementation_status"] == "applied"
            and project["copyright_holder"] == "xmeta"
            and project["copyright_holder_status"] == "owner_confirmed"
            and project["root_license_file_present"] is True
            and _sha256(project["root_license_file_sha256"])
            and type(project["root_license_file_git_blob_sha1"]) is str
            and len(project["root_license_file_git_blob_sha1"]) == 40
            and all(ch in HEX64 for ch in project["root_license_file_git_blob_sha1"].lower())
            and project["cargo_license_field_present"] is False
            and _sha256(project["cargo_manifest_sha256"])
            and type(project["cargo_manifest_git_blob_sha1"]) is str
            and len(project["cargo_manifest_git_blob_sha1"]) == 40
            and all(ch in HEX64 for ch in project["cargo_manifest_git_blob_sha1"].lower())
            and project["other_notice_inventory_status"] == "not_independently_audited"
            and project["project_code_distribution_authorized"] is True,
            "MIT owner attribution or applied license metadata")

    training = document["training_data_policy"]
    _keys(training, "payload_distribution_planned payload_distribution_required_for_model_distribution "
                    "redistribution_rights_are_model_distribution_gate provenance_status "
                    "restriction_assessment_status known_model_distribution_restrictions",
          "training-data policy")
    require(training["payload_distribution_planned"] is False
            and training["payload_distribution_required_for_model_distribution"] is False
            and training["redistribution_rights_are_model_distribution_gate"] is False,
            "training-data publication policy")
    require(training["provenance_status"] in ("unknown", "partial", "documented")
            and training["restriction_assessment_status"] in ("incomplete", "complete"),
            "training-data provenance status")
    _restriction_rows(training["known_model_distribution_restrictions"], "training-data")

    candidates = document["model_candidates"]
    require(type(candidates) is list and len(candidates) == len(CANDIDATE_IDS),
            "model candidate census")
    by_id = {}
    for candidate in candidates:
        _keys(candidate, "id family repository revision declared_license license_source_status "
                         "base_checkpoint_status conversion_lineage_status artifacts "
                         "known_model_distribution_restrictions model_payload_accessed "
                         "execution_authorized redistribution_authorized", "model candidate")
        cid = candidate["id"]
        require(type(cid) is str and cid in CANDIDATE_IDS and cid not in by_id,
                "model candidate identity")
        require(candidate["family"] in ("generation", "embedding")
                and type(candidate["repository"]) is str and candidate["repository"]
                and type(candidate["revision"]) is str and len(candidate["revision"]) == 40
                and all(ch in HEX64 for ch in candidate["revision"].lower())
                and candidate["revision"] != "0" * 40,
                "model repository/revision")
        require(candidate["declared_license"] in ("Apache-2.0", "MIT"),
                "model declared license")
        require(candidate["license_source_status"] in (
            "reviewed", "public_source_pinned", "model_card_declared", "unknown"),
            "model license source status")
        require(candidate["base_checkpoint_status"] in (
            "resolved_and_rights_reviewed", "not_applicable", "unknown"),
            "base checkpoint status")
        require(candidate["conversion_lineage_status"] in ("verified", "not_applicable", "unknown"),
                "conversion lineage status")
        artifacts = candidate["artifacts"]
        require(type(artifacts) is list and len(artifacts) == len(ARTIFACT_ROLES),
                "model artifact census")
        roles = set()
        for artifact in artifacts:
            _keys(artifact, "role source_identity_status payload_integrity_status "
                            "execution_rights_status redistribution_rights_status", "model artifact")
            role = artifact["role"]
            require(role in ARTIFACT_ROLES and role not in roles, "model artifact role")
            roles.add(role)
            require(artifact["source_identity_status"] in ("verified", "public_metadata_pinned", "unknown")
                    and artifact["payload_integrity_status"] in ("verified", "not_acquired", "not_verified")
                    and artifact["execution_rights_status"] in ("confirmed", "denied", "unknown")
                    and artifact["redistribution_rights_status"] in ("confirmed", "denied", "unknown"),
                    "model artifact status")
        require(roles == ARTIFACT_ROLES, "required model artifact roles")
        _restriction_rows(candidate["known_model_distribution_restrictions"], cid)
        require(candidate["model_payload_accessed"] is False
                and candidate["execution_authorized"] is False
                and candidate["redistribution_authorized"] is False,
                "model payload/permission promotion")
        by_id[cid] = candidate
    require(set(by_id) == CANDIDATE_IDS, "model candidate set")

    refs = document["evidence_references"]
    _keys(refs, "model_artifact_metadata model_rights_public_source_delta runtime_configuration "
                "project_private_boundary", "evidence references")
    expected_refs = {
        "model_artifact_metadata": (
            "docs/evidence/g0-model-artifact-metadata-20261206.json",
            "eb5a5ff5c605eab2f6366578b582ca3ae7ff6233b7b7fe0531772d849d0bfaee"),
        "model_rights_public_source_delta": (
            "docs/evidence/g0-model-rights-public-source-delta-20261206.json",
            "25751593176299fc1b863f912110a4ef4d19187947e0c1501706f2e7a719de9b"),
        "runtime_configuration": (
            "docs/evidence/g0-runtime-configuration-20261206.json",
            "7adb3dc9c5882d1d4283b10d824313b2cb484e79bc561a548643672d7f0c75c8"),
        "project_private_boundary": (
            "docs/evidence/g0-project-private-boundary-20261206.json",
            "e23e6c7e2afdf90bfb17290fcbadaf32cbf45be7213e1dbc7ac198853c4d14d3"),
    }
    for key, (path, digest) in expected_refs.items():
        row = refs[key]
        _keys(row, "path sha256", key + " evidence reference")
        require(row == {"path": path, "sha256": digest}, key + " evidence pin")

    safety = document["safety_boundary"]
    _keys(safety, "training_data_payload_accessed model_payload_accessed rights_holder_contacted",
          "safety boundary")
    require(safety == {
        "training_data_payload_accessed": False,
        "model_payload_accessed": False,
        "rights_holder_contacted": False,
    }, "non-contact/payload safety boundary")

    acceptance = document["acceptance"]
    _keys(acceptance, "formal_g0_accepted freeze_allowed", "acceptance")
    require(acceptance == {"formal_g0_accepted": False, "freeze_allowed": False},
            "policy cannot promote G0 acceptance")

    results = {cid: evaluate_candidate(candidate, training) for cid, candidate in by_id.items()}
    return {
        "policy_version": 2,
        "project_license_selected": "MIT",
        "project_license_implementation_pending": False,
        "project_license_copyright_holder": "xmeta",
        "project_license_live_files_verified": False,
        "project_code_distribution_authorized": True,
        "training_data_payload_publication_required": False,
        "training_data_redistribution_rights_gate_for_model_publication": False,
        "training_data_provenance_status": training["provenance_status"],
        "training_data_provenance_is_standalone_model_publication_blocker": False,
        "model_candidates": results,
        "all_model_publication_preflights_passed": all(
            row["model_publication_preflight_passed"] for row in results.values()),
        "model_distribution_authorized": False,
        "formal_g0_accepted": False,
        "freeze_allowed": False,
    }


def read_evidence(path=DEFAULT_EVIDENCE):
    path = Path(path)
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= MAX_BYTES,
            "policy evidence file missing/invalid")
    raw = path.read_bytes()
    document = parse_json(raw)
    result = validate_document(document)
    live = verify_live_project_license(document)
    result.update(live)
    return result


def _git_blob_sha1(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def _read_regular(path, limit):
    path = Path(path)
    require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= limit,
            "project license source is missing or not a regular file")
    raw = path.read_bytes()
    require(len(raw) <= limit, "project license source size")
    return raw


def verify_live_project_license(document, root=ROOT):
    """Bind the owner decision to the actual root MIT notice and Cargo metadata."""
    project = document["project_license"]
    root = Path(root)
    license_raw = _read_regular(root / "LICENSE", 64 * 1024)
    cargo_raw = _read_regular(root / "Cargo.toml", 256 * 1024)
    require(hashlib.sha256(license_raw).hexdigest() == project["root_license_file_sha256"]
            and _git_blob_sha1(license_raw) == project["root_license_file_git_blob_sha1"],
            "root MIT LICENSE content pin")
    require(hashlib.sha256(cargo_raw).hexdigest() == project["cargo_manifest_sha256"]
            and _git_blob_sha1(cargo_raw) == project["cargo_manifest_git_blob_sha1"],
            "Cargo manifest content pin")
    require(b"MIT License\n" in license_raw
            and b"Copyright (c) 2026 xmeta\n" in license_raw,
            "root MIT copyright notice")
    manifest = tomllib.loads(cargo_raw.decode("utf-8"))
    package = manifest.get("package")
    require(type(package) is dict and package.get("name") == "lexigen"
            and package.get("license") is None, "Cargo manifest historical metadata pin")
    return {
        "project_license_live_files_verified": True,
        "project_license_file_verified": True,
        "cargo_manifest_pin_verified": True,
        "cargo_license_metadata_verified": False,
        "project_code_distribution_scope": "project-owned code only; excludes third-party dependencies, dictionaries, models, private assets and other separately licensed materials",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE)
    args = parser.parse_args(argv)
    try:
        result = read_evidence(args.evidence)
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "INVALID", "error": type(exc).__name__}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


#!/usr/bin/env python3
"""Validate public model-card/license-source evidence without touching payloads."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

import verify_g0_runtime_acceptance as g0


ROOT = Path(__file__).resolve().parents[1]
DELTA_PATH = Path("docs/evidence/g0-model-rights-public-source-delta-20261206.json")
EXPECTED_DELTA_SHA256 = "25751593176299fc1b863f912110a4ef4d19187947e0c1501706f2e7a719de9b"
EXPECTED_DELTA_GIT_BLOB_SHA1 = "b12997fea339114242b8379f9621c7fe1d53e815"
EXPECTED_DELTA_CANONICAL_SHA256 = "fb257d27f19cc1ebb785bbf5c406d03b6fdf040c76901e51a032861598a7dae7"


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
    raise ValueError("non-finite JSON number: " + value)


def strict_json_bytes(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant)


def _keys(value, expected, label):
    require(isinstance(value, dict), label + " must be an object")
    require(set(value) == set(expected), label + " has missing or unknown fields")


def _pin(value, label):
    require(isinstance(value, dict), label + " must be an object")
    require(type(value.get("bytes")) is int and value["bytes"] > 0,
            label + " byte count")
    require(isinstance(value.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", value["sha256"]) is not None,
            label + " SHA-256")
    require(isinstance(value.get("git_blob_sha1"), str) and re.fullmatch(r"[0-9a-f]{40}", value["git_blob_sha1"]) is not None,
            label + " Git blob SHA-1")


def _source_url(item, repository, revision, path):
    require(item["path"] == path and item["url"] ==
            f"https://huggingface.co/{repository}/blob/{revision}/{path}",
            "public source URL/revision/path mismatch")


def _metadata_url(item, repository, revision):
    require(item["metadata_api_url"] ==
            f"https://huggingface.co/api/models/{repository}/revision/{revision}",
            "metadata URL/revision mismatch")


def _canonical_pin(delta):
    canonical = json.dumps(delta, ensure_ascii=False, sort_keys=True,
                           separators=(",", ":"), allow_nan=False).encode("utf-8")
    require(hashlib.sha256(canonical).hexdigest() == EXPECTED_DELTA_CANONICAL_SHA256,
            "model-rights delta canonical SHA-256 pin mismatch")


def validate_document(delta, runtime):
    _keys(delta, {"schema_version", "recorded_at", "purpose", "access_boundary",
                  "qwen3_4b", "qwen_scope", "bekko_model_card_chain",
                  "formal_gate_accepted", "execution_authorized", "redistribution_authorized"},
          "model-rights delta")
    require(type(delta["schema_version"]) is int and delta["schema_version"] == 1, "model-rights schema version")
    require(delta["recorded_at"] == "2026-12-06", "model-rights evidence date")

    access = delta["access_boundary"]
    _keys(access, {"public_metadata_and_text_only", "model_weight_payload_accessed",
                   "tokenizer_payload_accessed", "onnx_payload_accessed", "inference_executed",
                   "dependency_or_model_weight_downloaded", "rights_holder_contacted"},
          "access boundary")
    require(access["public_metadata_and_text_only"] is True, "public-only source boundary")
    for key in set(access) - {"public_metadata_and_text_only"}:
        require(access[key] is False, "prohibited access state promoted: " + key)

    qwen = delta["qwen3_4b"]
    _keys(qwen, {"repository", "fixed_revision", "declared_license", "base_model_repository",
                 "base_model_relation", "metadata_api_url", "model_card", "license_file",
                 "base_model_card", "artifact_association", "permissions", "unresolved"},
          "Qwen3-4B record")
    require(qwen["repository"] == "Qwen/Qwen3-4B"
            and qwen["fixed_revision"] == "1cfa9a7208912126459214e8b04321603b3df60c"
            and qwen["declared_license"] == "apache-2.0", "Qwen3-4B fixed source identity")
    _metadata_url(qwen, qwen["repository"], qwen["fixed_revision"])
    qwen_candidates = runtime["runtime_selection"]["qwen_generation"]["candidates"]
    qwen_runtime = next((x for x in qwen_candidates if x["key"] == "4b"), None)
    require(qwen_runtime is not None and qwen_runtime["repository"] == qwen["repository"]
            and qwen_runtime["revision"] == qwen["fixed_revision"],
            "Qwen3-4B runtime candidate identity")
    require(qwen_runtime["license_source_text_confirmed"] is True,
            "Qwen3-4B license source not reflected in runtime configuration")

    _keys(qwen["model_card"], {"path", "bytes", "sha256", "git_blob_sha1", "url"},
          "Qwen3-4B model card")
    _pin(qwen["model_card"], "Qwen3-4B model card")
    _source_url(qwen["model_card"], qwen["repository"], qwen["fixed_revision"], "README.md")
    require(qwen["model_card"]["path"] == "README.md", "Qwen3-4B model-card path")
    _keys(qwen["license_file"], {"path", "bytes", "sha256", "git_blob_sha1", "url",
                                  "matches_existing_runtime_common_license_pin"},
          "Qwen3-4B license file")
    _pin(qwen["license_file"], "Qwen3-4B license file")
    _source_url(qwen["license_file"], qwen["repository"], qwen["fixed_revision"], "LICENSE")
    require(qwen["license_file"]["path"] == "LICENSE"
            and qwen["license_file"]["matches_existing_runtime_common_license_pin"] is True,
            "Qwen3-4B LICENSE source association")
    common_license = runtime["runtime_selection"]["qwen_generation"]["common_tokenizer_and_license_files"]["LICENSE"]
    for field in ("bytes", "sha256", "git_blob_sha1"):
        require(qwen["license_file"][field] == common_license[field],
                "Qwen3-4B LICENSE/common runtime pin mismatch: " + field)
    require(common_license["repository"] == qwen["repository"]
            and common_license["revision"] == qwen["fixed_revision"]
            and common_license["path"] == "LICENSE",
            "Qwen3-4B common LICENSE source identity")
    for field in ("bytes", "sha256", "git_blob_sha1"):
        require(qwen_runtime["model_card"][field] == qwen["model_card"][field],
                "Qwen3-4B runtime/model-card pin mismatch: " + field)
        require(qwen_runtime["license_source"][field] == qwen["license_file"][field],
                "Qwen3-4B runtime/LICENSE pin mismatch: " + field)
    require(qwen_runtime["base_model_repository"] == qwen["base_model_repository"]
            and qwen_runtime["base_model_relation"] is None,
            "Qwen3-4B runtime base-model reference")

    require(qwen["base_model_repository"] == "Qwen/Qwen3-4B-Base"
            and qwen["base_model_relation"] is None, "Qwen3-4B base-model declaration")
    base = qwen["base_model_card"]
    _keys(base, {"repository", "revision", "declared_license", "base_model_relation",
                 "metadata_api_url", "model_card", "license_file", "artifact_association"},
          "Qwen3-4B base model")
    require(base["repository"] == qwen["base_model_repository"]
            and base["revision"] == "906bfd4b4dc7f14ee4320094d8b41684abff8539"
            and base["declared_license"] == "apache-2.0"
            and base["base_model_relation"] is None, "Qwen3-4B base model source identity")
    _metadata_url(base, base["repository"], base["revision"])
    for label, item, expected_path in (("Qwen3-4B base model card", base["model_card"], "README.md"),
                                       ("Qwen3-4B base LICENSE", base["license_file"], "LICENSE")):
        _keys(item, {"path", "bytes", "sha256", "git_blob_sha1", "url"} if expected_path == "README.md"
              else {"path", "bytes", "sha256", "git_blob_sha1", "url", "matches_qwen3_4b_license_blob"},
              label)
        _pin(item, label)
        _source_url(item, base["repository"], base["revision"], expected_path)
        require(item["path"] == expected_path, label + " path")
    require(base["license_file"]["matches_qwen3_4b_license_blob"] is True
            and all(base["license_file"][field] == qwen["license_file"][field]
                    for field in ("bytes", "sha256", "git_blob_sha1")),
            "Qwen base/model LICENSE blob identity")
    _keys(qwen["permissions"], {"execution_authorized", "redistribution_authorized"},
          "Qwen permissions")
    require(all(v is False for v in qwen["permissions"].values()),
            "Qwen rights promotion")

    scope = delta["qwen_scope"]
    _keys(scope, {"included_runtime_candidate", "excluded_runtime_candidates", "scope_note"},
          "Qwen scope")
    require(scope["included_runtime_candidate"] == "Qwen/Qwen3-4B"
            and scope["excluded_runtime_candidates"] == ["Qwen/Qwen3-0.6B", "Qwen/Qwen3-1.7B"],
            "Qwen candidate scope")

    bekko = delta["bekko_model_card_chain"]
    _keys(bekko, {"runtime_candidates", "base_model_cards", "license_source_scope",
                  "artifact_association", "public_license_chain_documented",
                  "base_model_rights_verified", "permissions", "unresolved"},
          "Bekko model-card chain")
    require(bekko["public_license_chain_documented"] is True
            and bekko["base_model_rights_verified"] is False,
            "Bekko public-source versus rights-verification boundary")
    require(runtime["runtime_selection"]["bekko_embedding"]["public_base_model_license_chain_documented"] is True
            and runtime["runtime_selection"]["bekko_embedding"]["base_model_rights_verified"] is False,
            "Bekko runtime public-chain versus rights-verification boundary")
    _keys(bekko["permissions"], {"execution_authorized", "redistribution_authorized"}, "Bekko permissions")
    require(all(v is False for v in bekko["permissions"].values()),
            "Bekko rights promotion")
    runtime_bekko = runtime["runtime_selection"]["bekko_embedding"]["candidates"]
    require(len(bekko["runtime_candidates"]) == 2, "Bekko runtime candidate census")
    runtime_seen = set()
    for item in bekko["runtime_candidates"]:
        _keys(item, {"key", "repository", "revision", "path", "url", "metadata_api_url",
                     "bytes", "sha256", "git_blob_sha1", "declared_license",
                     "base_model_repository", "base_model_relation"},
              "Bekko runtime model card")
        _pin(item, "Bekko runtime model card " + item.get("key", "unknown"))
        require(item["key"] in {"a8m", "a25m"} and item["key"] not in runtime_seen,
                "unknown/duplicate Bekko runtime candidate")
        runtime_seen.add(item["key"])
        match = next((x for x in runtime_bekko if x["key"] == item["key"]), None)
        require(match is not None and item["repository"] == match["repository"]
                and item["revision"] == match["revision"]
                and item["sha256"] == match["card_readme_sha256"]
                and item["git_blob_sha1"] == match["card_readme_blob_sha1"],
                "Bekko runtime model-card pin mismatch: " + item["key"])
        require(item["base_model_repository"] == match["base_model"]
                and item["base_model_relation"] == match["base_model_relation"],
                "Bekko runtime base-model reference mismatch: " + item["key"])
        require(item["declared_license"] == "mit" and item["base_model_relation"] == "finetune",
                "Bekko fine-tuned candidate card declaration")
        _source_url(item, item["repository"], item["revision"], "README.md")
        _metadata_url(item, item["repository"], item["revision"])

    expected_base = {
        "hotchpotch/bekko-embedding-v1-a25m-pt": ("0b3eaa10c451b72453739bcf264fa2e2380a8881",
                                                   "hotchpotch/mmBERT-L13H384-pruned", "finetune"),
        "hotchpotch/bekko-embedding-v1-a8m-pt": ("bc16cdeee5aa19d8e297cfece5965d1fed1e60bb",
                                                  "hotchpotch/mmBERT-L4H384-pruned", "finetune"),
        "hotchpotch/mmBERT-L13H384-pruned": ("4ff284eb8f99fd8e1e46b211b40520bbe9f408c8",
                                              "jhu-clsp/mmBERT-small", None),
        "hotchpotch/mmBERT-L4H384-pruned": ("e1fb6ee0dc28ad4e57c87692b1d9e94d9c9f2945",
                                             "jhu-clsp/mmBERT-small", None),
        "jhu-clsp/mmBERT-small": ("abc32620dd4f6ab06f5fbe905dc25f310618e09f", None, None),
    }
    require(len(bekko["base_model_cards"]) == len(expected_base), "Bekko base-card census")
    seen = set()
    for item in bekko["base_model_cards"]:
        _pin(item, "Bekko base model card " + item.get("repository", "unknown"))
        repo = item["repository"]
        require(repo in expected_base and repo not in seen, "unknown/duplicate Bekko base card")
        seen.add(repo)
        revision, base_repo, relation = expected_base[repo]
        expected_keys = {"repository", "revision", "path", "url", "metadata_api_url", "bytes",
                         "sha256", "git_blob_sha1", "declared_license", "base_model_repository",
                         "base_model_relation"}
        if repo.endswith("-a25m-pt") or repo.endswith("-a8m-pt"):
            expected_keys.add("use_note")
        if repo.endswith("-a25m-pt"):
            expected_keys.add("pretraining_merge_note")
        if repo == "jhu-clsp/mmBERT-small":
            expected_keys.add("declared_datasets")
        _keys(item, expected_keys, "Bekko base model card " + repo)
        require(item["revision"] == revision and item["base_model_repository"] == base_repo
                and item["base_model_relation"] == relation and item["declared_license"] == "mit",
                "Bekko base-model card declaration mismatch: " + repo)
        _source_url(item, repo, revision, "README.md")
        _metadata_url(item, repo, revision)
        if repo.endswith("-a25m-pt") or repo.endswith("-a8m-pt"):
            require(item["use_note"] == "Model card describes this pretrained checkpoint as a starting point for downstream fine-tuning, not intended for direct use.",
                    "Bekko pretrained model-card use boundary: " + repo)
        if repo.endswith("-a25m-pt"):
            require(item["pretraining_merge_note"] == "The model card describes an equal-weight linear merge of final and intermediate pretraining checkpoints; exact constituent checkpoint IDs/revisions are not stated.",
                    "Bekko a25m pretraining merge lineage boundary")
    require(seen == set(expected_base), "Bekko base-card coverage")

    require(delta["formal_gate_accepted"] is False
            and delta["execution_authorized"] is False
            and delta["redistribution_authorized"] is False,
            "model-rights formal gate/permission promotion")
    # All fields, including free-text limitations and exact source pins, are
    # bound even when callers supply a parsed document directly.
    _canonical_pin(delta)
    g0.require(hashlib.sha256(json.dumps(runtime, ensure_ascii=False, sort_keys=True,
               separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()
               == g0.EXPECTED_CANONICAL_SHA256["runtime"], "runtime canonical pin mismatch")
    return {"qwen3_4b_license_source_pinned": True,
            "qwen3_4b_base_model_card_pinned": True,
            "bekko_runtime_model_cards": len(bekko["runtime_candidates"]),
            "bekko_base_model_cards": len(bekko["base_model_cards"]),
            "formal_gate_accepted": False,
            "execution_authorized": False,
            "redistribution_authorized": False}


def validate_delta_bytes(raw):
    require(hashlib.sha256(raw).hexdigest() == EXPECTED_DELTA_SHA256,
            "model-rights delta raw SHA-256 pin mismatch")
    require(g0.git_blob_sha1(raw) == EXPECTED_DELTA_GIT_BLOB_SHA1,
            "model-rights delta Git blob pin mismatch")
    delta = strict_json_bytes(raw)
    _canonical_pin(delta)
    return delta


def load_pinned_delta(root=ROOT):
    return validate_delta_bytes((root / DELTA_PATH).read_bytes())


def validate_evidence(root=ROOT):
    docs = g0.read_documents(root)
    g0.validate_all(docs)
    delta = load_pinned_delta(root)
    summary = validate_document(delta, docs["runtime"])
    summary["delta_sha256"] = EXPECTED_DELTA_SHA256
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", action="store_true")
    args = parser.parse_args()
    if not args.evidence:
        parser.error("--evidence is required")
    print(json.dumps(validate_evidence(), sort_keys=True))


if __name__ == "__main__":
    main()

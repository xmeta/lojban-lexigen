#!/usr/bin/env python3
"""Join the fixed 35-wheel source-rights ledger with saved public attestations.

Reads JSON metadata only. Never opens, hashes, extracts or executes a wheel.
Publisher identity is deliberately kept separate from copyright/rightsholder identity.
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
EXPECTED_BLOBS = {
    "ledger": "4ae93f762f473cfdb9d91a40a5a763356f73a455",
    "attestations": "50260192e94728a62c45434ecf5e315dff53144e",
    "supplement": "7737e84e2653cd99af8a53fc10c86bd42aa4b520",
}
DEFAULTS = {
    "ledger": "docs/evidence/g0-wheel-source-rights.json",
    "attestations": "docs/evidence/g0-pypi-attestation-crypto-verification.json",
    "supplement": "docs/evidence/g0-source-rights-supplement-20261206.json",
    "output": "docs/evidence/g0-wheel-rights-decision-matrix-20261206.json",
}
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
SPDX = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "MPL-2.0", "ISC", "PSF-2.0", "CNRI-Python"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def blob_sha(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def read_json(path):
    raw = Path(path).read_bytes()
    return json.loads(raw.decode("utf-8")), raw


def join_matrix(ledger, supplement, attestation):
    require(ledger["lock_sha256"] == LOCK, "wheel lock digest")
    require(len(ledger["rows"]) == 35 and ledger["summary"]["primary_source_file_verified"] == 35,
            "35-wheel source ledger census")
    require(ledger["summary"]["additional_source_file_records_verified"] == 33,
            "additional source record census")
    require(supplement["base_main_commit"] == MAIN
            and supplement["baseline"]["lock_sha256"] == LOCK
            and supplement["unattested_pypi_source_linkage"]["count"] == 19,
            "unattested source supplement identity")
    require(attestation["lock"]["sha256"] == LOCK
            and attestation["lock"]["wheel_count"] == 35
            and attestation["lock"]["pypi_hosted_count"] == 34
            and attestation["lock"]["external_index_count"] == 1
            and attestation["summary"]["verified_attestation_count"] == 15
            and attestation["summary"]["formal_independent_cryptographic_verification_count"] == 0,
            "attestation evidence identity/counts")

    attestations = {a["subject_filename"]: a for a in attestation["attestations"]}
    require(len(attestations) == 15 and len(attestation["attestations"]) == 15,
            "attestation subject uniqueness")
    unattested = {(x["name"], x["version"]): x
                  for x in supplement["unattested_pypi_source_linkage"]["source_rows"]}
    require(len(unattested) == 19, "unattested source uniqueness")
    native = supplement["native_build_boundaries"]
    output = []
    seen = set()
    for row in ledger["rows"]:
        key = (row["name"], row["version"])
        require(key not in seen, "duplicate wheel identity")
        seen.add(key)
        src = row["primary_source"]
        require(HEX64.fullmatch(row["lock_sha256"]) is not None
                and HEX40.fullmatch(src["revision"]) is not None
                and HEX40.fullmatch(src["git_blob_sha1"]) is not None
                and HEX64.fullmatch(src["sha256"]) is not None,
                "wheel/source digest format")
        require(row["actual_archive_notice_verified"] is False
                and row["execution_permission"] is False
                and row["redistribution_permission"] is False
                and row["complete_third_party_notice_census"] is False
                and row["obligations_complete"] is False,
                "wheel rights must remain unadmitted")

        if row["attestation_expected"]:
            a = attestations.pop(row["filename"], None)
            require(a is not None, "missing expected PEP 740 attestation")
            require(a["subject_matches_lock"] is True
                    and a["subject_sha256"] == row["lock_sha256"]
                    and a["lock_sha256"] == row["lock_sha256"]
                    and a["lock_size_bytes"] == row["lock_size_bytes"]
                    and a["all_checks_passed"] is True,
                    "attestation subject/lock binding")
            require(a["is_slsa_build_provenance"] is False
                    and a["cryptographic_verification"] ==
                    "conditional_under_Sigstore_TUF_chain_without_independent_root1_pin",
                    "attestation must remain conditional and non-SLSA")
            publisher = a["publisher"]
            require(publisher.get("repository") and publisher.get("workflow")
                    and a.get("certificate_identity_uri")
                    and a.get("source_repository_digest_claimed")
                    and a.get("source_repository_uri_claimed"),
                    "publisher identity claims incomplete")
            claimed_repo = a["source_repository_uri_claimed"].removeprefix("https://github.com/")
            source_relation = {
                "source_repository_claim_matches_upstream_candidate": claimed_repo == src["repository"],
                "source_revision_claim_matches_upstream_candidate": a["source_repository_digest_claimed"] == src["revision"],
                "interpretation": "claims are recorded separately; a mismatch is not silently reconciled"
            }
            attestation_record = {
                "status": "pypi_publish_attestation_present_conditional",
                "predicate_type": a["predicate_type"],
                "publisher_identity": {
                    "kind": publisher["kind"], "repository": publisher["repository"],
                    "workflow": publisher["workflow"], "environment": publisher.get("environment"),
                    "certificate_identity_uri": a["certificate_identity_uri"],
                    "oidc_issuer": a["oidc_issuer"],
                    "source_repository_uri_claimed": a["source_repository_uri_claimed"],
                    "source_revision_claimed": a["source_repository_digest_claimed"],
                    "source_ref_claimed": a["source_repository_ref_claimed"],
                    "run_invocation_uri": a["run_invocation_uri"],
                    "run_id": a["run_id_from_run_invocation_uri"],
                    "run_attempt": a["run_attempt_from_run_invocation_uri"]
                },
                "publisher_source_relation": source_relation,
                "conditional_crypto_checks": a["all_checks_passed"],
                "formal_independent_crypto_verified": False,
                "slsa_build_provenance": False
            }
            source_binding = "conditional_attestation_claim; no independent root1 pin and no complete source-to-wheel build provenance"
        elif row["name"] == "torch":
            require(row["version"] == "2.11.0+cpu" and not row["attestation_expected"],
                    "external-index Torch identity")
            attestation_record = {
                "status": "external_pytorch_cpu_index_no_pypi_publish_attestation",
                "publisher_identity": None,
                "publisher_identity_status": "not established by the retained PyPI attestation set",
                "formal_independent_crypto_verified": False,
                "slsa_build_provenance": False
            }
            source_binding = "public_v2.11.0_source_candidate; external CPU index build revision and artifact binding unverified"
        else:
            candidate = unattested.pop(key, None)
            require(candidate is not None, "missing un-attested PyPI source candidate")
            require(candidate["filename"] == row["filename"]
                    and candidate["locked_sha256"] == row["lock_sha256"]
                    and candidate["locked_size_bytes"] == row["lock_size_bytes"]
                    and candidate["repository"] == src["repository"]
                    and candidate["candidate_revision"] == src["revision"]
                    and candidate["source_license_path"] == src["path"]
                    and candidate["source_license_blob_sha1"] == src["git_blob_sha1"],
                    "unattested source candidate does not match rights ledger")
            attestation_record = {
                "status": "pypi_integrity_api_404_no_publish_attestation",
                "publisher_identity": None,
                "publisher_identity_status": "not established from an absent Publish Attestation",
                "formal_independent_crypto_verified": False,
                "slsa_build_provenance": False
            }
            source_binding = "public_release_source_candidate_not_build_provenance"

        classification = src["classification"]
        native_boundary = native.get(row["name"], {
            "status": "not established for this artifact; wheel payload was not inspected"
        })
        output.append({
            "distribution": row["name"],
            "version": row["version"],
            "artifact": {"filename": row["filename"], "sha256": row["lock_sha256"],
                         "bytes": row["lock_size_bytes"], "source": "fixed 35-wheel lock; not re-downloaded"},
            "distribution_channel": "pytorch_cpu_external_index" if row["name"] == "torch" else "pypi",
            "upstream_source": {
                "repository": src["repository"], "revision_candidate": src["revision"],
                "license_path": src["path"], "license_source_url": src["source_url"],
                "license_git_blob_sha1": src["git_blob_sha1"], "license_raw_sha256": src["sha256"],
                "license_bytes": src["bytes"], "license_classification": classification,
                "spdx_identifier": classification if classification in SPDX else None,
                "source_binding_status": row["source_binding_status"],
                "grant_scope": row["source_grant_scope"],
                "repository_owner_is_verified_rightsholder": False
            },
            "publisher_and_provenance": attestation_record,
            "source_to_artifact_binding": source_binding,
            "additional_public_source_files": row["additional_source_files"],
            "candidate_notice_obligations": row["candidate_source_obligations"],
            "native_vendor_boundary": native_boundary,
            "rights_and_archive": {
                "rightsholder_identity_verified": False,
                "actual_archive_notice_verified": False,
                "complete_third_party_notice_census": False,
                "execution_permission": False,
                "redistribution_permission": False,
                "obligations_complete": False,
                "status": "unresolved; source-license classification is not artifact permission"
            }
        })

    require(len(output) == 35 and len(attestations) == 0 and len(unattested) == 0,
            "35-wheel attestation/source partition")
    att_count = sum(x["publisher_and_provenance"]["status"] == "pypi_publish_attestation_present_conditional" for x in output)
    un_count = sum(x["publisher_and_provenance"]["status"] == "pypi_integrity_api_404_no_publish_attestation" for x in output)
    external_count = sum(x["distribution_channel"] == "pytorch_cpu_external_index" for x in output)
    mismatch = [x["distribution"] for x in output if x["publisher_and_provenance"].get("publisher_source_relation", {}).get("source_repository_claim_matches_upstream_candidate") is False
                or x["publisher_and_provenance"].get("publisher_source_relation", {}).get("source_revision_claim_matches_upstream_candidate") is False]
    require((att_count, un_count, external_count) == (15, 19, 1), "15/19/1 source partition")
    return {
        "schema_version": 1,
        "base_main_commit": MAIN,
        "lock": {"sha256": LOCK, "wheel_count": 35, "total_size_bytes": 241117600},
        "source_file_pins": {},
        "counts": {
            "wheels": 35, "pypi_hosted": 34, "external_index": 1,
            "pypi_publish_attestations": 15, "pypi_unattested": 19,
            "slsa_build_provenance": 0, "conditional_sigstore_mathematical_checks": 15,
            "formal_independent_crypto_verified": 0, "source_license_records": 35,
            "additional_source_file_records": 33, "publisher_identities_claimed": 15,
            "rightsholder_identities_verified": 0, "publisher_upstream_candidate_mismatches": mismatch,
            "actual_archive_notice_verified": 0, "complete_third_party_notice_census": 0,
            "execution_permission": 0, "redistribution_permission": 0
        },
        "records": output,
        "limitations": [
            "Publisher identity and upstream source repository are separate claims; neither is automatically the legal rightsholder.",
            "The 15 Publish Attestations are conditionally mathematically checked under a Sigstore root whose initial trust anchor is not independently pinned; formal independent crypto count remains zero.",
            "The 19 PyPI rows have fixed public release-source candidates and license blobs, not authenticated build-source bindings.",
            "The Torch CPU wheel is from an external index; no PyPI Publish Attestation is claimed.",
            "No row has verified actual archive notices, a complete third-party notice census, execution permission or redistribution permission.",
            "No wheel payload was downloaded, opened, hashed, extracted or executed to produce this matrix."
        ],
        "unchanged_acceptance": {
            "archive_notice_audit": "0/35", "execution_permission": "0/35",
            "redistribution_permission": "0/35", "formal_independent_crypto_verified": 0,
            "conditional_sigstore_mathematical_checks": "15/15", "gold_set_count": 0,
            "freeze_allowed": False, "formal_gate": False
        }
    }


def build_from_paths(ledger_path, supplement_path, attestation_path):
    ledger, ledger_raw = read_json(ledger_path)
    supplement, supplement_raw = read_json(supplement_path)
    attestation, attestation_raw = read_json(attestation_path)
    docs = join_matrix(ledger, supplement, attestation)
    docs["source_file_pins"] = {
        "rights_ledger": {"path": DEFAULTS["ledger"], "git_blob_sha1": blob_sha(ledger_raw), "raw_sha256": hashlib.sha256(ledger_raw).hexdigest(), "bytes": len(ledger_raw)},
        "attestation_evidence": {"path": DEFAULTS["attestations"], "git_blob_sha1": blob_sha(attestation_raw), "raw_sha256": hashlib.sha256(attestation_raw).hexdigest(), "bytes": len(attestation_raw)},
        "source_rights_supplement": {"path": DEFAULTS["supplement"], "git_blob_sha1": blob_sha(supplement_raw), "raw_sha256": hashlib.sha256(supplement_raw).hexdigest(), "bytes": len(supplement_raw)}
    }
    require(docs["source_file_pins"]["rights_ledger"]["git_blob_sha1"] == EXPECTED_BLOBS["ledger"], "rights ledger Git blob pin")
    require(docs["source_file_pins"]["attestation_evidence"]["git_blob_sha1"] == EXPECTED_BLOBS["attestations"], "attestation Git blob pin")
    require(docs["source_file_pins"]["source_rights_supplement"]["git_blob_sha1"] == EXPECTED_BLOBS["supplement"], "rights supplement Git blob pin")
    return docs


class Tests(unittest.TestCase):
    paths = (ROOT / DEFAULTS["ledger"], ROOT / DEFAULTS["supplement"], ROOT / DEFAULTS["attestations"])

    @classmethod
    def setUpClass(cls):
        cls.docs = build_from_paths(*cls.paths)

    def test_positive_35_wheel_join(self):
        self.assertEqual(self.docs["counts"]["wheels"], 35)
        self.assertEqual(self.docs["counts"]["pypi_publish_attestations"], 15)
        self.assertEqual(self.docs["counts"]["pypi_unattested"], 19)
        self.assertEqual(self.docs["counts"]["publisher_upstream_candidate_mismatches"], ["numpy"])

    def test_rejects_attestation_subject_mismatch(self):
        ledger, _ = read_json(self.paths[0])
        supplement, _ = read_json(self.paths[1])
        attest, _ = read_json(self.paths[2])
        attest["attestations"][0]["subject_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "attestation subject"):
            join_matrix(ledger, supplement, attest)

    def test_rejects_unattested_source_revision_mismatch(self):
        ledger, _ = read_json(self.paths[0])
        supplement, _ = read_json(self.paths[1])
        attest, _ = read_json(self.paths[2])
        supplement["unattested_pypi_source_linkage"]["source_rows"][0]["candidate_revision"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "unattested source candidate"):
            join_matrix(ledger, supplement, attest)

    def test_rejects_rights_promotion(self):
        ledger, _ = read_json(self.paths[0])
        supplement, _ = read_json(self.paths[1])
        attest, _ = read_json(self.paths[2])
        ledger["rows"][0]["execution_permission"] = True
        with self.assertRaisesRegex(ValueError, "rights must remain"):
            join_matrix(ledger, supplement, attest)

    def test_rejects_duplicate_wheel(self):
        ledger, _ = read_json(self.paths[0])
        supplement, _ = read_json(self.paths[1])
        attest, _ = read_json(self.paths[2])
        ledger["rows"].append(copy.deepcopy(ledger["rows"][0]))
        with self.assertRaisesRegex(ValueError, "35-wheel source ledger"):
            join_matrix(ledger, supplement, attest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", default=DEFAULTS["ledger"])
    parser.add_argument("--supplement", default=DEFAULTS["supplement"])
    parser.add_argument("--attestations", default=DEFAULTS["attestations"])
    parser.add_argument("--output", default=DEFAULTS["output"])
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check-evidence", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        Tests.paths = (Path(args.ledger), Path(args.supplement), Path(args.attestations))
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    result = build_from_paths(args.ledger, args.supplement, args.attestations)
    output = Path(args.output)
    if args.check_evidence:
        expected = json.loads(output.read_text(encoding="utf-8"))
        require(result == expected, "committed 35-wheel decision matrix differs from pinned source evidence")
        print(json.dumps({"evidence_matches_pinned_sources": True, "wheels": 35,
                          "attested": 15, "unattested_pypi": 19, "external_index": 1,
                          "publisher_upstream_mismatch": result["counts"]["publisher_upstream_candidate_mismatches"]}, sort_keys=True))
    elif args.write:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(json.dumps({"written": str(output), "wheels": 35, "attested": 15,
                          "unattested_pypi": 19, "external_index": 1}, sort_keys=True))
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

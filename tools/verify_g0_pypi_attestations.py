#!/usr/bin/env python3
"""Offline verification of retained PyPI PEP 740 attestations.

Only public provenance JSON, the lock summary, and the Sigstore TUF metadata
are read. This tool never opens or hashes a wheel, model, or private asset.

Verification includes the official Sigstore TUF chain, Fulcio certificate path
and OIDC claims, DSSE P-256/SHA-256 signature, Rekor Signed Entry Timestamp,
Rekor v1 Merkle inclusion proof, and signed checkpoint. The Rekor v1 top-level
log_index is global; inclusion_proof.log_index is shard-local, as specified by
PEP 740 and Rekor v1. They are not required to be equal.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID

from verify_g0_sigstore_tuf import VerificationError, parse_time, verify_tuf


LOCK_SHA256 = "22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
WHEEL_COUNT = 35
LOCK_SIZE_BYTES = 241_117_600
PYPI_HOSTED_COUNT = 34
# Canonical projections of the 35 rows and 15 subject filenames in main
# e9e8a83e760af9d2ff2c93dcf6692b1295063876, evidence blob 430690abe20eed972d489563acac266985cc5463.
# These bind the public lock projection, not an independently acquired wheel archive.
LOCK_ROWS_SHA256 = "63f5b57d86414f1c469165111bbb9618f05f47036aef7bd437163744f85b384f"
ATTESTATION_SUBJECTS_SHA256 = "cbef431542a49abc91327c7047e28ad28df6393bb556e6511e0b8298d8495385"
PUBLISH_ATTESTATION_TYPE = "https://docs.pypi.org/attestations/publish/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_PAYLOAD_TYPE = b"application/vnd.in-toto+json"
GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
FULCIO_OID_PREFIX = "1.3.6.1.4.1.57264.1."


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def decode_der_utf8string(raw: bytes) -> str:
    """Decode one exact DER UTF8String (Fulcio OIDs .8 through .24)."""
    require(len(raw) >= 2 and raw[0] == 0x0C, "Fulcio extension is not a DER UTF8String")
    first_length = raw[1]
    offset = 2
    if first_length & 0x80:
        count = first_length & 0x7F
        require(0 < count <= 4 and len(raw) >= 2 + count, "invalid DER length")
        require(raw[2] != 0, "non-minimal DER length")
        length = int.from_bytes(raw[2 : 2 + count], "big")
        offset += count
        require(length >= 128, "non-minimal long-form DER length")
    else:
        length = first_length
    require(offset + length == len(raw), "DER UTF8String length mismatch")
    return raw[offset : offset + length].decode("utf-8")


def fulcio_claims(certificate: x509.Certificate) -> dict[int, str]:
    claims: dict[int, str] = {}
    for extension in certificate.extensions:
        oid = extension.oid.dotted_string
        if not oid.startswith(FULCIO_OID_PREFIX):
            continue
        number = int(oid.rsplit(".", 1)[1])
        raw = getattr(extension.value, "value", b"")
        claims[number] = raw.decode("utf-8") if number <= 6 else decode_der_utf8string(raw)
    return claims


def pae(payload_type: bytes, payload: bytes) -> bytes:
    return (
        b"DSSEv1 "
        + str(len(payload_type)).encode("ascii")
        + b" "
        + payload_type
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def verify_certificate_signature(child: x509.Certificate, issuer: x509.Certificate) -> None:
    public_key = issuer.public_key()
    require(isinstance(public_key, ec.EllipticCurvePublicKey), "unsupported Fulcio CA key type")
    public_key.verify(
        child.signature,
        child.tbs_certificate_bytes,
        ec.ECDSA(child.signature_hash_algorithm),
    )


def certificate_valid_at(certificate: x509.Certificate, when: datetime) -> bool:
    return time_window_valid(certificate.not_valid_before_utc, certificate.not_valid_after_utc, when)


def time_window_valid(not_before: datetime, not_after: datetime, when: datetime) -> bool:
    return not_before <= when <= not_after


def check_subject_matches_lock(
    filename: str, digest: str, lock_by_filename: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    lock = lock_by_filename.get(filename)
    require(lock is not None, f"attestation subject is not in fixed wheel lock: {filename}")
    require(digest == lock["lock_sha256"], f"attestation subject digest differs from lock for {filename}")
    return lock


def canonical_projection_sha256(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()


def check_lock_rows(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    require(len(rows) == WHEEL_COUNT, "wheel summary row count mismatch")
    for row in rows:
        require(isinstance(row.get("filename"), str) and bool(row["filename"]), "invalid wheel filename")
        require(isinstance(row.get("lock_sha256"), str) and bool(re.fullmatch(r"[0-9a-f]{64}", row["lock_sha256"])), "invalid wheel SHA256")
        require(type(row.get("lock_size_bytes")) is int and row["lock_size_bytes"] > 0, "invalid wheel size")
    lock_by_filename = {row["filename"]: row for row in rows}
    require(len(lock_by_filename) == WHEEL_COUNT, "duplicate filename in wheel summary")
    require(sum(row["lock_size_bytes"] for row in rows) == LOCK_SIZE_BYTES, "wheel row size total mismatch")
    projection = sorted([[row["filename"], row["lock_sha256"], row["lock_size_bytes"]] for row in rows])
    require(canonical_projection_sha256(projection) == LOCK_ROWS_SHA256, "fixed public wheel row projection mismatch")
    return lock_by_filename


def checked_trusted_root(raw: bytes, target: dict[str, Any]) -> dict[str, Any]:
    require(len(raw) == target["length"], "verified trusted root length mismatch")
    require(hashlib.sha256(raw).hexdigest() == target["sha256"], "verified trusted root hash mismatch")
    return json.loads(raw.decode("utf-8"))


def verify_dsse_signature(public_key: Any, signature_b64: str, statement_bytes: bytes) -> None:
    require(
        isinstance(public_key, ec.EllipticCurvePublicKey) and public_key.curve.name == "secp256r1",
        "PEP 740 v1 requires an ECDSA P-256 certificate key",
    )
    public_key.verify(
        base64.b64decode(signature_b64, validate=True),
        pae(DSSE_PAYLOAD_TYPE, statement_bytes),
        ec.ECDSA(hashes.SHA256()),
    )


def verify_fulcio_chain(
    leaf: x509.Certificate, trusted_root: dict[str, Any], integrated_time: datetime
) -> dict[str, Any]:
    failures: list[str] = []
    for authority in trusted_root.get("certificateAuthorities", []):
        if authority.get("uri") != "https://fulcio.sigstore.dev":
            continue
        valid_for = authority.get("validFor", {})
        start = parse_time(valid_for["start"])
        end = parse_time(valid_for["end"]) if valid_for.get("end") else None
        if integrated_time < start or (end and integrated_time > end):
            continue
        chain = [
            x509.load_der_x509_certificate(base64.b64decode(item["rawBytes"], validate=True))
            for item in authority["certChain"]["certificates"]
        ]
        try:
            require(bool(chain), "empty Fulcio certificate chain")
            require(leaf.issuer == chain[0].subject, "Fulcio leaf issuer mismatch")
            path = [leaf, *chain]
            for certificate in path:
                require(certificate_valid_at(certificate, integrated_time), "certificate invalid at Rekor integrated time")
            for child, issuer in zip(path, path[1:]):
                require(child.issuer == issuer.subject, "Fulcio issuer/subject chain mismatch")
                verify_certificate_signature(child, issuer)
            verify_certificate_signature(chain[-1], chain[-1])
            try:
                leaf_constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
            except x509.ExtensionNotFound:
                leaf_constraints = None
            require(leaf_constraints is None or not leaf_constraints.ca, "Fulcio leaf unexpectedly marked CA")
            for ca_certificate in chain:
                constraints = ca_certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
                require(constraints.ca, "Fulcio CA certificate lacks CA basic constraint")
            return {
                "verified": True,
                "authority_uri": authority["uri"],
                "authority_valid_for": valid_for,
                "chain_length_including_leaf": len(path),
                "leaf_sha256": hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest(),
                "ca_sha256": [
                    hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()
                    for certificate in chain
                ],
            }
        except Exception as exc:
            failures.append(str(exc))
    raise VerificationError("no valid Fulcio chain at integrated time: " + "; ".join(failures))


def verify_merkle_inclusion(canonicalized_body: bytes, proof: dict[str, Any]) -> bool:
    """Verify RFC 6962 inclusion using the shard-local proof index."""
    index = int(proof["logIndex"])
    tree_size = int(proof["treeSize"])
    if index < 0 or index >= tree_size:
        return False
    node = hashlib.sha256(b"\x00" + canonicalized_body).digest()
    fn = index
    sn = tree_size - 1
    for encoded_hash in proof["hashes"]:
        if sn == 0:
            return False
        sibling = base64.b64decode(encoded_hash, validate=True)
        if len(sibling) != 32:
            return False
        if fn & 1 or fn == sn:
            node = hashlib.sha256(b"\x01" + sibling + node).digest()
            while fn & 1 == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            node = hashlib.sha256(b"\x01" + node + sibling).digest()
        fn >>= 1
        sn >>= 1
    try:
        expected_root = base64.b64decode(proof["rootHash"], validate=True)
    except Exception:
        return False
    return sn == 0 and node == expected_root


def verify_rekor(
    entry: dict[str, Any],
    envelope_signature: str,
    statement_bytes: bytes,
    leaf_certificate: x509.Certificate,
    trusted_root: dict[str, Any],
) -> dict[str, Any]:
    body_bytes = base64.b64decode(entry["canonicalizedBody"], validate=True)
    body = json.loads(body_bytes.decode("utf-8"))
    require(body.get("apiVersion") == "0.0.1" and body.get("kind") == "dsse", "unexpected Rekor entry kind")
    require(body["spec"]["payloadHash"]["algorithm"] == "sha256", "unexpected Rekor payload hash algorithm")
    require(
        body["spec"]["payloadHash"]["value"] == hashlib.sha256(statement_bytes).hexdigest(),
        "Rekor payload hash does not match DSSE statement",
    )
    signatures = body["spec"].get("signatures", [])
    require(len(signatures) == 1 and signatures[0]["signature"] == envelope_signature, "Rekor signature binding mismatch")
    rekor_certificate = x509.load_pem_x509_certificate(
        base64.b64decode(signatures[0]["verifier"], validate=True)
    )
    require(
        rekor_certificate.public_bytes(serialization.Encoding.DER)
        == leaf_certificate.public_bytes(serialization.Encoding.DER),
        "Rekor verifier certificate differs from Fulcio leaf certificate",
    )

    log_id = entry["logId"]["keyId"]
    tlog = next((item for item in trusted_root.get("tlogs", []) if item["logId"]["keyId"] == log_id), None)
    require(tlog is not None, "Rekor log ID is absent from TUF-authenticated trusted_root.json")
    integrated_time = datetime.fromtimestamp(int(entry["integratedTime"]), timezone.utc)
    validity = tlog["publicKey"]["validFor"]
    require(integrated_time >= parse_time(validity["start"]), "Rekor key not yet valid at integrated time")
    require(not validity.get("end") or integrated_time <= parse_time(validity["end"]), "Rekor key expired at integrated time")
    public_key_der = base64.b64decode(tlog["publicKey"]["rawBytes"], validate=True)
    log_key_id = base64.b64decode(log_id, validate=True)
    require(hashlib.sha256(public_key_der).digest() == log_key_id, "Rekor log ID does not match public-key digest")
    require(tlog["publicKey"]["keyDetails"] == "PKIX_ECDSA_P256_SHA_256", "unexpected Rekor key details")
    log_public_key = serialization.load_der_public_key(public_key_der)
    require(isinstance(log_public_key, ec.EllipticCurvePublicKey), "unexpected Rekor public-key type")

    # PEP 740 v1: top-level log_index is global; inclusion_proof.log_index is shard-local.
    set_payload = {
        "body": entry["canonicalizedBody"],
        "integratedTime": int(entry["integratedTime"]),
        "logID": log_key_id.hex(),
        "logIndex": int(entry["logIndex"]),
    }
    set_bytes = json.dumps(set_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    log_public_key.verify(
        base64.b64decode(entry["inclusionPromise"]["signedEntryTimestamp"], validate=True),
        set_bytes,
        ec.ECDSA(hashes.SHA256()),
    )

    proof = entry["inclusionProof"]
    require(verify_merkle_inclusion(body_bytes, proof), "Rekor Merkle inclusion proof invalid")
    checkpoint_lines = proof["checkpoint"]["envelope"].encode("utf-8").splitlines()
    signature_line = next((line.decode("utf-8") for line in reversed(checkpoint_lines) if line.strip()), "")
    parts = signature_line.split()
    require(
        len(parts) == 3 and parts[0] == "\u2014" and parts[1] == "rekor.sigstore.dev",
        "Rekor checkpoint note signature format invalid",
    )
    note_signature = base64.b64decode(parts[2], validate=True)
    require(note_signature[:4] == log_key_id[:4], "Rekor checkpoint note key-ID prefix mismatch")
    require(
        checkpoint_lines[0].decode("utf-8").startswith("rekor.sigstore.dev - "),
        "Rekor checkpoint origin mismatch",
    )
    require(
        checkpoint_lines[1].decode("ascii") == str(proof["treeSize"])
        and checkpoint_lines[2].decode("ascii") == proof["rootHash"],
        "Rekor checkpoint does not match inclusion-proof tree size/root hash",
    )
    log_public_key.verify(
        note_signature[4:], b"\n".join(checkpoint_lines[:3]) + b"\n", ec.ECDSA(hashes.SHA256())
    )

    return {
        "verified": True,
        "base_url": tlog["baseUrl"],
        "log_id_keyid": log_id,
        "global_log_index": int(entry["logIndex"]),
        "shard_tree_index": int(proof["logIndex"]),
        "tree_size": int(proof["treeSize"]),
        "root_hash_base64": proof["rootHash"],
        "integrated_time_unix": int(entry["integratedTime"]),
        "integrated_time_utc": datetime.fromtimestamp(int(entry["integratedTime"]), timezone.utc).isoformat(),
        "signed_entry_timestamp_verified": True,
        "merkle_inclusion_verified": True,
        "checkpoint_signature_verified": True,
        "checkpoint_origin": checkpoint_lines[0].decode("utf-8"),
        "rekor_envelope_hash_claim": body["spec"].get("envelopeHash"),
        "envelope_hash_reconstructed": False,
        "index_semantics": "PEP 740 / Rekor v1 global index and shard-local inclusion-proof index are distinct",
    }


def verify_attestation(
    provenance: dict[str, Any],
    provenance_path: Path,
    lock_by_filename: dict[str, dict[str, Any]],
    trusted_root: dict[str, Any],
    now: datetime,
) -> dict[str, Any]:
    require(provenance.get("version") == 1, "unsupported provenance version")
    bundles = provenance.get("attestation_bundles", [])
    require(len(bundles) == 1, "expected one attestation bundle per saved provenance file")
    bundle = bundles[0]
    publisher = bundle.get("publisher", {})
    require(publisher.get("kind") == "GitHub", "unexpected publisher kind")
    attestations = bundle.get("attestations", [])
    require(len(attestations) == 1, "expected one attestation in bundle")
    attestation = attestations[0]
    require(attestation.get("version") == 1, "unsupported PEP 740 attestation version")
    envelope = attestation["envelope"]
    statement_bytes = base64.b64decode(envelope["statement"], validate=True)
    statement = json.loads(statement_bytes.decode("utf-8"))
    require(statement.get("_type") == STATEMENT_TYPE, "unexpected in-toto statement type")
    require(statement.get("predicateType") == PUBLISH_ATTESTATION_TYPE, "attestation is not PyPI PEP 740 Publish Attestation")
    require(statement.get("predicate") is None, "unexpected PEP 740 predicate payload")
    subjects = statement.get("subject", [])
    require(len(subjects) == 1, "expected exactly one wheel subject")
    subject = subjects[0]
    filename = subject["name"]
    subject_sha = subject["digest"]["sha256"]
    lock = check_subject_matches_lock(filename, subject_sha, lock_by_filename)

    verification_material = attestation["verification_material"]
    leaf_certificate = x509.load_der_x509_certificate(
        base64.b64decode(verification_material["certificate"], validate=True)
    )
    transparency_entries = verification_material.get("transparency_entries", [])
    require(len(transparency_entries) == 1, "expected exactly one Rekor transparency entry")
    entry = transparency_entries[0]
    integrated_time = datetime.fromtimestamp(int(entry["integratedTime"]), timezone.utc)
    require(integrated_time <= now, "Rekor integrated time is after verification time")
    fulcio = verify_fulcio_chain(leaf_certificate, trusted_root, integrated_time)

    claims = fulcio_claims(leaf_certificate)
    san_uris = leaf_certificate.extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    ).value.get_values_for_type(x509.UniformResourceIdentifier)
    repository = publisher["repository"]
    source_ref = claims[14]
    source_repository = claims[12]
    run_uri = claims[21]
    require(claims.get(1) == claims.get(8) == GITHUB_OIDC_ISSUER, "OIDC issuer claim mismatch")
    require(claims.get(3) == claims.get(13), "deprecated/current source digest claims disagree")
    require(claims.get(5) == repository and claims.get(6) == source_ref, "deprecated/current repository/ref claims disagree")
    require(source_repository == "https://github.com/" + repository, "source repository URI differs from publisher repository")
    require(len(san_uris) == 1 and claims.get(9) == san_uris[0], "SAN differs from Build Signer URI")
    require(claims.get(18) == claims.get(9), "Build Config URI differs from Build Signer URI")
    workflow_file = claims[9].split("@", 1)[0].rsplit("/", 1)[-1]
    require(publisher.get("workflow") == workflow_file, "publisher workflow filename differs from signed Build Signer URI")
    run_match = re.fullmatch(
        r"https://github\.com/([^/]+/[^/]+)/actions/runs/(\d+)/attempts/(\d+)", run_uri
    )
    require(run_match is not None and run_match.group(1) == repository, "Run Invocation URI is inconsistent")
    require(claims.get(11) == "github-hosted", "unexpected runner environment")
    require(claims.get(22) == "public", "source repository was not public at signing")
    if claims.get(23) is not None:
        require(publisher.get("environment") == claims[23], "publisher environment differs from signed deployment environment")
    require(bool(re.fullmatch(r"[0-9a-f]{40}", claims.get(13, ""))), "source repository digest is not a full Git SHA-1")

    verify_dsse_signature(leaf_certificate.public_key(), envelope["signature"], statement_bytes)
    rekor = verify_rekor(entry, envelope["signature"], statement_bytes, leaf_certificate, trusted_root)

    mutable_ref = source_ref.startswith("refs/heads/")
    source_repo_note = None
    if repository == "numpy/numpy-release":
        source_repo_note = (
            "OIDC source-repository claim names the NumPy release-orchestration repository, "
            "not the numpy/numpy source tree; this PEP 740 claim does not identify the actual NumPy checkout commit."
        )
    elif repository == "tqdm/tqdm" and publisher.get("workflow") == "test.yml":
        source_repo_note = "The signed workflow identity is test.yml; workflow name alone does not establish a publish/build provenance."

    return {
        "provenance_file": str(provenance_path).replace("\\", "/"),
        "attestation_version": 1,
        "predicate_type": PUBLISH_ATTESTATION_TYPE,
        "is_slsa_build_provenance": False,
        "slsa_resolved_dependencies_present": False,
        "subject_filename": filename,
        "subject_sha256": subject_sha,
        "lock_sha256": lock["lock_sha256"],
        "lock_size_bytes": lock["lock_size_bytes"],
        "subject_matches_lock": True,
        "publisher": publisher,
        "oidc_issuer": claims[8],
        "certificate_identity_uri": san_uris[0],
        "build_signer_uri": claims[9],
        "build_signer_digest": claims.get(10),
        "runner_environment": claims.get(11),
        "source_repository_uri_claimed": source_repository,
        "source_repository_digest_claimed": claims[13],
        "source_repository_ref_claimed": source_ref,
        "source_repository_identifier": claims.get(15),
        "source_repository_owner_uri": claims.get(16),
        "source_repository_owner_identifier": claims.get(17),
        "build_config_uri": claims.get(18),
        "build_config_digest": claims.get(19),
        "build_trigger": claims.get(20),
        "run_invocation_uri": run_uri,
        "run_id_from_run_invocation_uri": run_match.group(2),
        "run_attempt_from_run_invocation_uri": int(run_match.group(3)),
        "source_repository_visibility_at_signing": claims.get(22),
        "deployment_environment_oid": claims.get(23),
        "publisher_environment_claim": publisher.get("environment"),
        "mutable_source_ref": mutable_ref,
        "source_repo_scope_note": source_repo_note,
        "certificate_not_before_utc": leaf_certificate.not_valid_before_utc.isoformat(),
        "certificate_not_after_utc": leaf_certificate.not_valid_after_utc.isoformat(),
        "integrated_time_utc": integrated_time.isoformat(),
        "fulcio_chain": fulcio,
        "dsse_signature_verified": True,
        "rekor": rekor,
        "cryptographic_verification": "conditional_under_Sigstore_TUF_chain_without_independent_root1_pin",
        "all_checks_passed": True,
    }


def verify_all(
    provenance_dir: Path,
    numpy_provenance: Path,
    summary_path: Path,
    tuf_dir: Path,
    now: datetime | None = None,
) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if isinstance(summary.get("lock"), dict):
        lock_meta = summary["lock"]
        summary_lock_sha = lock_meta.get("sha256")
        summary_wheel_count = lock_meta.get("wheel_count")
        summary_total_size = lock_meta.get("total_size_bytes")
    else:
        lock_meta = summary
        summary_lock_sha = summary.get("lock_sha256")
        summary_wheel_count = summary.get("wheel_count")
        summary_total_size = summary.get("total_lock_size_bytes", summary.get("total_size_bytes"))
    require(summary_lock_sha == LOCK_SHA256, "wheel summary lock SHA256 mismatch")
    require(summary_wheel_count == WHEEL_COUNT, "wheel summary count mismatch")
    require(summary_total_size == LOCK_SIZE_BYTES, "wheel summary total size mismatch")
    rows = summary.get("rows", [])
    lock_by_filename = check_lock_rows(rows)

    tuf_result = verify_tuf(tuf_dir, now)
    trusted_root = checked_trusted_root((tuf_dir / "trusted_root.json").read_bytes(), tuf_result["target"])
    files = sorted(provenance_dir.glob("*.provenance.json")) + [numpy_provenance]
    require(len(files) == 15, f"expected 14 new + 1 retained NumPy provenance file, found {len(files)}")
    results = []
    seen: set[str] = set()
    for path in files:
        provenance = json.loads(path.read_text(encoding="utf-8"))
        bundle = provenance["attestation_bundles"][0]
        statement = json.loads(base64.b64decode(bundle["attestations"][0]["envelope"]["statement"]))
        subject_name = statement["subject"][0]["name"]
        require(subject_name not in seen, f"duplicate attestation subject: {subject_name}")
        seen.add(subject_name)
        results.append(verify_attestation(provenance, path, lock_by_filename, trusted_root, now))
    require(len(seen) == 15, "attestation subject cardinality mismatch")
    require(canonical_projection_sha256(sorted(seen)) == ATTESTATION_SUBJECTS_SHA256, "fixed attestation subject set mismatch")

    return {
        "schema": 1,
        "verification_time_utc": now.isoformat().replace("+00:00", "Z"),
        "scope": "Offline verification of retained public PEP 740 JSON; no wheel payload access",
        "lock": {
            "sha256": LOCK_SHA256,
            "wheel_count": WHEEL_COUNT,
            "total_size_bytes": LOCK_SIZE_BYTES,
            "pypi_hosted_count": PYPI_HOSTED_COUNT,
            "external_index_count": WHEEL_COUNT - PYPI_HOSTED_COUNT,
            "public_lock_rows_sha256": LOCK_ROWS_SHA256,
            "expected_attestation_subjects_sha256": ATTESTATION_SUBJECTS_SHA256,
        },
        "tuf": {
            "evidence_file": "g0-sigstore-tuf-verification.json",
            "trusted_root_sha256": tuf_result["target"]["sha256"],
            "bootstrap_root_version": tuf_result["official_bootstrap"]["version"],
            "current_root_version": tuf_result["current_root"]["version"],
            "root_rotation_count": len(tuf_result["root_history"]) - 1,
            "root_rotations_verified": tuf_result["all_root_rotations_passed"],
            "trust_anchor_status": tuf_result["trust_anchor_assessment"]["status"],
            "trust_anchor_authenticated": tuf_result["trust_anchor_authenticated"],
            "timestamp_version": tuf_result["metadata_chain"]["timestamp.json"]["version"],
            "snapshot_version": tuf_result["metadata_chain"]["snapshot.json"]["version"],
            "targets_version": tuf_result["metadata_chain"]["targets.json"]["version"],
            "trusted_root_target_verified": tuf_result["trusted_root_target_verified"],
        },
        "attestations": results,
        "summary": {
            "verified_attestation_count": len(results),
            "pypi_hosted_denominator": PYPI_HOSTED_COUNT,
            "verified_attestation_ratio": f"{len(results)}/{PYPI_HOSTED_COUNT}",
            "all_subjects_match_lock": True,
            "all_dsse_signatures_verified": True,
            "all_fulcio_chains_verified": True,
            "all_rekor_set_signatures_verified": True,
            "all_merkle_inclusion_proofs_verified": True,
            "all_rekor_checkpoints_verified": True,
            "all_certificates_valid_at_integrated_time": True,
            "all_oidc_identities_consistent": True,
            "slsa_build_provenance_count": 0,
            "conditional_mathematical_verification_count": len(results),
            "trust_anchor_authenticated": False,
            "formal_independent_cryptographic_verification_count": 0,
        },
        "limitations": [
            "The root-1 self-signature and root-1-to-root-16 rotation chain verify mathematically, but the exact root-1 bytes/key set are not independently pinned to the public ceremony by a separately authenticated digest or external quorum signature; therefore all 15 results remain conditional and the formal independent crypto count stays 0.",
            "PEP 740 Publish Attestation is not SLSA Build Provenance and contains no resolved dependency closure or buildType.",
            "OIDC source repository digest/ref are signed publisher claims; they do not independently prove the exact source checkout or complete source-to-wheel build process.",
            "NumPy's attested source repository is numpy/numpy-release (release orchestration), not numpy/numpy; actual NumPy source checkout commit is not established by this PEP 740 claim.",
            "filelock, packaging, and NumPy attestations use mutable branch refs; the certificate also contains an immutable source-repository digest claim.",
            "The tqdm certificate identifies test.yml; this does not independently establish the workflow's publish/build steps.",
            "The Rekor envelopeHash claim is retained but not reconstructed from the simplified PyPI envelope representation; DSSE payload hash, signature, verifier certificate, SET, Merkle proof, and checkpoint are verified independently.",
            "Fulcio CT SCT and complete RFC 5280 path/policy checks are not implemented; the recorded path signatures, CA constraints, issuer linkage and validity windows are checked.",
            "Publisher environment consistency is checked only when the certificate has the corresponding signed OID; absent claims are not authenticated. OIDC consistency is not an independent publisher authorization pin.",
            "Verification time may be explicitly pinned for historical replay; this does not establish freshness at a later current time.",
            "No wheel archive, RECORD, NOTICE payload, or binary was opened, hashed, installed, or executed.",
            "These cryptographic results do not establish copyright permission, archive notice presence, local execution authorization, or redistribution authorization.",
        ],
        "unchanged_rights_acceptance": {
            "actual_archive_notice_audit": "0/35",
            "execution_permission": "0/35",
            "redistribution_permission": "0/35",
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provenance-dir", type=Path, default=Path("docs/evidence/g0-pypi-attestations"))
    parser.add_argument("--numpy-provenance", type=Path, default=Path("docs/evidence/g0-pypi-attestations/numpy-2.3.5-provenance.json"))
    parser.add_argument("--summary", type=Path, default=Path("docs/evidence/g0-35-wheel-public-provenance.json"))
    parser.add_argument("--tuf-dir", type=Path, default=Path("docs/evidence/g0-sigstore-tuf"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--now", help="verification time (ISO-8601); defaults to current UTC")
    args = parser.parse_args()
    try:
        now = parse_time(args.now) if args.now else None
        result = verify_all(args.provenance_dir, args.numpy_provenance, args.summary, args.tuf_dir, now)
        rendered = json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8", newline="\n")
        sys.stdout.write(rendered)
        return 0
    except Exception as exc:
        sys.stderr.write(json.dumps({"status": "verification_failed", "error": str(exc)}, ensure_ascii=True) + "\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

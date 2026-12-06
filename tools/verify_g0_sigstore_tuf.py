#!/usr/bin/env python3
"""Verify the retained Sigstore TUF bootstrap, metadata chain and trusted root.

This verifier is deliberately offline. It consumes only the public TUF metadata
and trusted_root.json already retained under .g0-wheel-rights-research-20261206.
It does not download, open, hash, install, or execute any wheel or model payload.

The canonical serializer follows securesystemslib / OLPC canonical JSON: only
backslash and quote are escaped in strings; embedded PEM newlines are emitted
as literal UTF-8 LF bytes. TUF key IDs are opaque and are not recomputed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519


REPOSITORY_COMMIT = "c704a1a4b08a35e3c5d6d6a15af8117e4d8daa43"
REPOSITORY = "sigstore/root-signing"
BOOTSTRAP_VERSION = 10
ROOT_BLOBS = {
    1: "dcc71f963a81a192da95cda84e7b632084d0e417",
    2: "386ebe62c1ec30469dd3aacf600e6b4cc69679a4",
    3: "8d69c515f4b7a480325c92b55e77b4bd474e3c02",
    4: "0a055fc7ee2717de6c95f5dcc2282ad9857c2e1f",
    5: "38f80f940473ac167abae3db9bc6a94d0bdb8c4e",
    6: "0b2c06bf83b93454e1d7ae3c8313e82ab62608f8",
    7: "c3ea9cb6a042c0b1419ec0428c1318fb41e9af7f",
    8: "ff40916352016a6cd308de588b54d9330e110038",
    9: "7cca2eb1a9d50b9f87071d7a4d052df12461f096",
    10: "3f18ee74ca6415a3a8dbdc30be69fc1b1703c02f",
    11: "9ef0e031e9d10f8f960d5c09ad7624adcbdc8b66",
    12: "2a373bd6abf9fa9e492dc9f2bd18b278df12b85f",
    13: "a50bcb2335c80981d517128589e776beca62811d",
    14: "93e19f3a081b7a5ff7ae9bba941558f923ddc143",
    15: "55115df1025e64a6be12548bb1a1fa09451fc7f4",
    16: "bc73a8b9bca114d357e4374324d78ec467080b6b",
}
OTHER_BLOBS = {
    "root.json": "bc73a8b9bca114d357e4374324d78ec467080b6b",
    "timestamp.json": "b4ab3e0056e2db5a55291f0deddaf1fb168fb072",
    "snapshot.json": "07325e4a220964f52265f2ce5b5d4ccdb0d78565",
    "targets.json": "5ad0d090f7f08da0031a10ef57c0de21a25b3244",
    "trusted_root.json": "effb0a19e6a0b3f69b3f0a2c72b5c2a02a0ddeea",
}


class VerificationError(ValueError):
    """A verification condition was not met."""


def canonical_json(value: Any) -> bytes:
    """Return securesystemslib/OLPC canonical JSON bytes."""
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, float):
        raise TypeError("TUF canonical JSON does not permit floating-point values")
    if isinstance(value, str):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return b'"' + escaped.encode("utf-8") + b'"'
    if isinstance(value, list):
        return b"[" + b",".join(canonical_json(item) for item in value) + b"]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("TUF JSON object keys must be strings")
        return b"{" + b",".join(
            canonical_json(key) + b":" + canonical_json(value[key])
            for key in sorted(value)
        ) + b"}"
    raise TypeError(f"unsupported TUF JSON type: {type(value).__name__}")


def git_blob_sha1(raw: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise VerificationError(f"metadata expiry lacks timezone: {value}")
    return parsed.astimezone(timezone.utc)


def public_key(key: dict[str, Any]):
    public = key["keyval"]["public"]
    if public.startswith("-----BEGIN"):
        return serialization.load_pem_public_key(public.encode("ascii"))
    if key.get("keytype") in ("ecdsa", "ecdsa-sha2-nistp256"):
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(public))
    if key.get("keytype") == "ed25519":
        return ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
    raise VerificationError(f"unsupported TUF key type: {key.get('keytype')}")


def verify_signature(signature: dict[str, str], key: dict[str, Any], payload: bytes) -> None:
    sig = bytes.fromhex(signature["sig"])
    scheme = key.get("scheme")
    verifier = public_key(key)
    if isinstance(verifier, ed25519.Ed25519PublicKey):
        verifier.verify(sig, payload)
    elif scheme in ("ecdsa", "ecdsa-sha2-nistp256"):
        verifier.verify(sig, payload, ec.ECDSA(hashes.SHA256()))
    else:
        raise VerificationError(f"unsupported TUF signature scheme: {scheme}")


def verify_role(metadata: dict[str, Any], trusted_root: dict[str, Any], role_name: str) -> dict[str, Any]:
    signed = metadata["signed"]
    role = trusted_root["signed"]["roles"][role_name]
    keys = trusted_root["signed"]["keys"]
    payload = canonical_json(signed)
    valid: set[str] = set()
    invalid: list[str] = []
    for signature in metadata.get("signatures", []):
        keyid = signature.get("keyid", "")
        if keyid not in role["keyids"] or keyid not in keys or keyid in valid:
            continue
        try:
            verify_signature(signature, keys[keyid], payload)
            valid.add(keyid)
        except Exception:
            invalid.append(keyid)
    threshold = int(role["threshold"])
    return {
        "role": role_name,
        "valid_signatures": len(valid),
        "threshold": threshold,
        "satisfied": len(valid) >= threshold,
        "valid_keyids": sorted(valid),
        "invalid_keyids": sorted(invalid),
    }


def load_json(path: Path, raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise VerificationError(f"cannot parse {path}: {exc}") from exc
    if not isinstance(value, dict) or not isinstance(value.get("signed"), dict):
        raise VerificationError(f"invalid TUF metadata object: {path}")
    return value


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def check_blob(path: Path, expected: str, raw: bytes) -> dict[str, Any]:
    observed = git_blob_sha1(raw)
    require(observed == expected, f"official Git blob mismatch for {path.name}: {observed} != {expected}")
    return {"path": path.name, "bytes": len(raw), "git_blob_sha1": observed, "matches_official_repo_blob": True}


def verify_tuf(tuf_dir: Path, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    root_history: list[dict[str, Any]] = []
    previous: dict[str, Any] | None = None
    blob_checks: list[dict[str, Any]] = []
    roots: dict[int, tuple[dict[str, Any], bytes]] = {}

    for version in range(1, 17):
        path = tuf_dir / f"root-{version}.json"
        raw = path.read_bytes()
        blob_checks.append(check_blob(path, ROOT_BLOBS[version], raw))
        metadata = load_json(path, raw)
        roots[version] = (metadata, raw)
        signed = metadata["signed"]
        require(signed.get("_type") == "root", f"root-{version} has wrong metadata type")
        require(signed.get("version") == version, f"root-{version} version mismatch")
        if previous is None:
            previous_result = verify_role(metadata, metadata, "root")
        else:
            require(signed["version"] == previous["signed"]["version"] + 1, "root version rollback or gap")
            previous_result = verify_role(metadata, previous, "root")
        self_result = verify_role(metadata, metadata, "root")
        require(previous_result["satisfied"], f"root-{version} previous-root threshold failed")
        require(self_result["satisfied"], f"root-{version} new-root self threshold failed")
        root_history.append({
            "version": version,
            "expires": signed["expires"],
            "previous_root_signature": previous_result,
            "new_root_self_signature": self_result,
        })
        previous = metadata

    latest_path = tuf_dir / "root.json"
    latest_raw = latest_path.read_bytes()
    blob_checks.append(check_blob(latest_path, OTHER_BLOBS["root.json"], latest_raw))
    latest = load_json(latest_path, latest_raw)
    require(latest["signed"]["version"] == 16, "root.json is not version 16")
    require(canonical_json(latest["signed"]) == canonical_json(previous["signed"]), "root.json differs from root-16.json")

    bootstrap, bootstrap_raw = roots[BOOTSTRAP_VERSION]
    bootstrap_expiry = parse_time(bootstrap["signed"]["expires"])
    require(root_history[BOOTSTRAP_VERSION - 1]["previous_root_signature"]["satisfied"], "bootstrap root not chained from prior root")
    require(root_history[BOOTSTRAP_VERSION - 1]["new_root_self_signature"]["satisfied"], "bootstrap root self-signature threshold failed")
    current_expiry = parse_time(latest["signed"]["expires"])
    require(current_expiry > now, "current TUF root is expired")
    root1_raw_sha256 = hashlib.sha256(roots[1][1]).hexdigest()
    bootstrap_raw_sha256 = hashlib.sha256(bootstrap_raw).hexdigest()

    metadata_results: dict[str, Any] = {}
    metadata_objects: dict[str, dict[str, Any]] = {}
    for name, role in (("timestamp.json", "timestamp"), ("snapshot.json", "snapshot"), ("targets.json", "targets")):
        path = tuf_dir / name
        raw = path.read_bytes()
        blob_checks.append(check_blob(path, OTHER_BLOBS[name], raw))
        metadata = load_json(path, raw)
        require(metadata["signed"].get("_type") == role, f"{name} has wrong role type")
        result = verify_role(metadata, latest, role)
        require(result["satisfied"], f"{name} signature threshold failed")
        expiry = parse_time(metadata["signed"]["expires"])
        require(expiry > now, f"{name} is expired")
        metadata_results[name] = {
            "version": metadata["signed"]["version"],
            "expires": metadata["signed"]["expires"],
            "not_expired_at_verification_time": True,
            "signature": result,
        }
        metadata_objects[name] = metadata

    timestamp = metadata_objects["timestamp.json"]["signed"]
    snapshot = metadata_objects["snapshot.json"]["signed"]
    targets = metadata_objects["targets.json"]["signed"]
    timestamp_snapshot = timestamp["meta"]["snapshot.json"]
    require(timestamp_snapshot["version"] == snapshot["version"], "timestamp -> snapshot version mismatch")
    snapshot_targets = snapshot["meta"]["targets.json"]
    require(snapshot_targets["version"] == targets["version"], "snapshot -> targets version mismatch")

    trusted_target = targets["targets"]["trusted_root.json"]
    trusted_bytes = (tuf_dir / "trusted_root.json").read_bytes()
    trusted_sha = hashlib.sha256(trusted_bytes).hexdigest()
    require(len(trusted_bytes) == trusted_target["length"], "trusted_root.json length mismatch")
    require(trusted_sha == trusted_target["hashes"]["sha256"], "trusted_root.json SHA256 mismatch")
    blob_checks.append(check_blob(tuf_dir / "trusted_root.json", OTHER_BLOBS["trusted_root.json"], trusted_bytes))
    trusted_root = json.loads(trusted_bytes.decode("utf-8"))
    require(trusted_root.get("mediaType", "").startswith("application/vnd.dev.sigstore.trustedroot+json"), "unexpected Sigstore trusted root mediaType")

    return {
        "schema": 1,
        "verification_time_utc": now.isoformat().replace("+00:00", "Z"),
        "repository": REPOSITORY,
        "repository_commit": REPOSITORY_COMMIT,
        "repository_commit_signature": "unsigned; TUF signatures conditionally verify the metadata chain, without independent bootstrap authentication",
        "official_bootstrap": {
            "version": BOOTSTRAP_VERSION,
            "path": f"metadata/root_history/{BOOTSTRAP_VERSION}.root.json",
            "raw_sha256": bootstrap_raw_sha256,
            "root10_expires": bootstrap["signed"]["expires"],
            "root10_expired_as_current_metadata": bootstrap_expiry <= now,
            "use_scope": "historical bootstrap trust anchor only; chain advances to current unexpired root-16",
            "official_documentation_url": "https://docs.sigstore.dev/cosign/system_config/installation/",
            "initial_root_ceremony_url": "https://www.youtube.com/watch?v=GEuFsc8Zm9U",
        },
        "trust_anchor_assessment": {
            "status": "conditional_not_independently_authenticated",
            "root1_raw_sha256": root1_raw_sha256,
            "root1_self_signature_threshold_verified": root_history[0]["new_root_self_signature"]["satisfied"],
            "root1_to_root16_signature_chain_verified": True,
            "official_public_ceremony_documented": True,
            "official_ceremony_blog_url": "https://blog.sigstore.dev/sigstore-june-update-6b9c52f86e9d/",
            "official_repository_readme_url": "https://github.com/sigstore/root-signing",
            "independent_root1_key_or_digest_pin_verified": False,
            "reason": "The examined official sources document the June 2021 ceremony and the official root-10 bootstrap procedure, but no separately authenticated pin binding the exact root-1 bytes/key set to that ceremony was independently verified. The root-signing Git commit used for blob comparison is unsigned; this Git blob match is not a trust anchor.",
            "formal_use": "conditional mathematical verification only; do not increment formal independent cryptographic verification count",
        },
        "root_history": root_history,
        "current_root": {
            "version": latest["signed"]["version"],
            "expires": latest["signed"]["expires"],
            "not_expired": True,
            "roles": latest["signed"]["roles"],
        },
        "metadata_chain": metadata_results,
        "target": {
            "name": "trusted_root.json",
            "length": len(trusted_bytes),
            "sha256": trusted_sha,
            "targets_role_signature_verified": True,
            "target_hash_and_length_verified": True,
            "fulcio_ca_count": len(trusted_root.get("certificateAuthorities", [])),
            "rekor_log_count": len(trusted_root.get("tlogs", [])),
        },
        "official_git_blob_checks": blob_checks,
        "all_official_blob_checks_passed": True,
        "all_root_rotations_passed": True,
        "all_current_metadata_signatures_passed": True,
        "all_current_metadata_unexpired": True,
        "trusted_root_target_verified": True,
        "trust_anchor_authenticated": False,
        "scope_note": "The timestamp -> snapshot -> top-level targets -> trusted_root.json path is verified. Other delegated metadata named in snapshot.json is not fetched or evaluated because it is not required to authenticate this top-level target.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tuf-dir", type=Path, default=Path("docs/evidence/g0-sigstore-tuf"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--now", help="verification time (ISO-8601); defaults to current UTC")
    args = parser.parse_args()
    try:
        now = parse_time(args.now) if args.now else None
        result = verify_tuf(args.tuf_dir, now)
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

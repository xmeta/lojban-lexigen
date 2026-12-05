#!/usr/bin/env python3
"""Collect PyPI JSON and PEP 740 Integrity API metadata only; never fetch wheel payloads."""
from __future__ import annotations
import argparse, base64, datetime as dt, hashlib, json, re, time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

EXPECTED_LOCK_SHA256 = "22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
REUSE = {"httpx", "numpy"}
EXTERNAL_INDEX = {"torch"}
USER_AGENT = "lojban-lexigen-g0-public-provenance-audit/1.0 (metadata-only; no wheel downloads)"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_project(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def get_bytes(url: str, timeout: int = 30, accept: str = "application/json") -> tuple[int, bytes, dict[str, str]]:
    req = Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    try:
        with urlopen(req, timeout=timeout) as response:
            return response.status, response.read(), {k.lower(): v for k, v in response.headers.items()}
    except HTTPError as exc:
        return exc.code, exc.read(), {k.lower(): v for k, v in exc.headers.items()}
    except (URLError, TimeoutError) as exc:
        return 0, str(exc).encode("utf-8", "backslashreplace"), {}


def save_raw(root: Path, name: str, body: bytes) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    path.write_bytes(body)
    return {"path": str(path), "bytes": len(body), "sha256": sha256(body)}


def normalize_fulcio_claims(custom: dict[str, str]) -> dict:
    """Normalize Fulcio OIDs without conflating signer, build config, or source repository."""
    root = "1.3.6.1.4.1.57264.1."

    def claim(suffix: int) -> str | None:
        return custom.get(root + str(suffix))

    build_config_uri = claim(18)
    build_config_digest = claim(19)
    return {
        "oidc_issuer": claim(8) or claim(1),
        "build_signer_uri": claim(9),
        "build_signer_digest": claim(10),
        "runner_environment": claim(11),
        "source_repository_uri": claim(12),
        # OID .3 is the deprecated GitHub "sha" claim; it maps to source repository digest,
        # not to the top-level Build Config Digest.
        "source_repository_digest_claimed": claim(13) or claim(3),
        "source_repository_ref": claim(14) or claim(6),
        "source_repository_identifier": claim(15),
        "source_repository_owner_uri": claim(16),
        "source_repository_owner_identifier": claim(17),
        "build_config_uri": build_config_uri,
        "build_config_digest": build_config_digest,
        "build_trigger": claim(20) or claim(2),
        "run_invocation_uri": claim(21),
        "source_repository_visibility": claim(22),
        "deployment_environment": claim(23),
        "token_subject": claim(24),
        "legacy_github_workflow_name": claim(4),
        "legacy_github_workflow_repository": claim(5),
        # Compatibility aliases now intentionally refer to top-level Build Config OIDs.
        "workflow_ref": build_config_uri,
        "workflow_commit": build_config_digest,
    }


def cert_claims(cert_b64: str | None) -> dict:
    if not cert_b64:
        return {}
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID
        cert = x509.load_der_x509_certificate(base64.b64decode(cert_b64))
        result = {"certificate_sha256": sha256(cert.public_bytes(__import__('cryptography').hazmat.primitives.serialization.Encoding.DER)),
                  "issuer": cert.issuer.rfc4514_string(), "not_valid_before_utc": cert.not_valid_before_utc.isoformat(),
                  "not_valid_after_utc": cert.not_valid_after_utc.isoformat()}
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            result["subject_alt_names"] = [str(x.value) for x in san]
        except Exception:
            result["subject_alt_names"] = []
        custom = {}
        for ext in cert.extensions:
            oid = ext.oid.dotted_string
            if oid.startswith("1.3.6.1.4.1.57264.1."):
                raw = getattr(ext.value, "value", b"")
                if isinstance(raw, bytes):
                    # Fulcio GitHub OIDC custom claims are DER UTF8String values.
                    if len(raw) >= 2 and raw[0] == 0x0c:
                        n = raw[1]
                        if n == 0x81 and len(raw) >= 3:
                            offset, n = 3, raw[2]
                        elif n == 0x82 and len(raw) >= 4:
                            offset, n = 4, int.from_bytes(raw[2:4], "big")
                        else:
                            offset = 2
                        raw = raw[offset:offset+n]
                    custom[oid] = raw.decode("utf-8", "replace")
        result["fulcio_oidc_extensions"] = custom
        result.update(normalize_fulcio_claims(custom))
        result["workflow_run_url"] = result["run_invocation_uri"]
        match = re.search(r"/runs/(\d+)(?:/attempts/(\d+))?", result.get("workflow_run_url") or "")
        result["workflow_run_id"] = match.group(1) if match else None
        result["workflow_run_attempt"] = int(match.group(2)) if match and match.group(2) else None
        return result
    except Exception as exc:
        return {"certificate_parse_error": type(exc).__name__ + ": " + str(exc)}


def summarize_provenance(obj: dict, wheel: dict) -> dict:
    bundles_out = []
    all_types, all_subjects, all_source_revs = set(), [], []
    for bundle in obj.get("attestation_bundles", []) or []:
        publisher = bundle.get("publisher") or {}
        attestations_out = []
        for att in bundle.get("attestations", []) or []:
            env = att.get("envelope") or {}
            statement = {}
            statement_raw = b""
            encoded = env.get("statement")
            if encoded:
                try:
                    statement_raw = base64.b64decode(encoded, validate=True)
                    statement = json.loads(statement_raw.decode("utf-8"))
                except Exception as exc:
                    statement = {"parse_error": type(exc).__name__ + ": " + str(exc)}
            predicate_type = statement.get("predicateType")
            if predicate_type:
                all_types.add(predicate_type)
            subjects = statement.get("subject") or []
            for subject in subjects:
                digests = subject.get("digest") or {}
                row = {"name": subject.get("name"), "sha256": digests.get("sha256")}
                all_subjects.append(row)
            predicate = statement.get("predicate") or {}
            # SLSA v1 resolvedDependencies can bind a source repo revision; Publish Attestation has no such predicate.
            bd = predicate.get("buildDefinition") or {}
            for dep in bd.get("resolvedDependencies") or []:
                uri = dep.get("uri")
                digest = dep.get("digest") or {}
                if uri and digest:
                    all_source_revs.append({"uri": uri, "digest": digest})
            vm = att.get("verification_material") or {}
            cert = cert_claims(vm.get("certificate"))
            attestations_out.append({
                "version": att.get("version"), "predicate_type": predicate_type,
                "statement_sha256": sha256(statement_raw) if statement_raw else None,
                "subjects": subjects,
                "signature_present": bool(env.get("signature")),
                "certificate_present": bool(vm.get("certificate")),
                "certificate": cert,
                "transparency_entry_count": len(vm.get("transparency_entries") or []),
                "slsa_build_type": bd.get("buildType"),
                "slsa_resolved_dependencies": all_source_revs[-len(bd.get("resolvedDependencies") or []):] if bd.get("resolvedDependencies") else [],
            })
        bundles_out.append({"publisher": publisher, "attestations": attestations_out})
    subjects_match = bool(all_subjects) and all(x.get("name") == wheel["filename"] and x.get("sha256") == wheel["sha256"] for x in all_subjects)
    return {
        "provenance_version": obj.get("version"), "publisher_identity_bundle_count": len(bundles_out),
        "publisher_identity_present": bool(bundles_out), "bundles": bundles_out,
        "attestation_types": sorted(all_types),
        "pypi_publish_attestation_present": "https://docs.pypi.org/attestations/publish/v1" in all_types,
        "slsa_build_provenance_present": "https://slsa.dev/provenance/v1" in all_types,
        "all_attestation_subjects_match_lock_filename_and_sha256": subjects_match,
        "attestation_subjects": all_subjects,
        "source_revision_dependencies": all_source_revs,
        "independent_cryptographic_verification": "not_performed",
        "cryptographic_verification_note": "The provenance bundle, signature/certificate presence and transparency-entry counts were inspected structurally; signatures, certificate trust chain and transparency proofs were not independently verified. No wheel payload was downloaded or opened.",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--expected-lock-sha256", default=EXPECTED_LOCK_SHA256)
    args = ap.parse_args()
    raw_lock = args.lock.read_bytes()
    lock_sha = sha256(raw_lock)
    if lock_sha != args.expected_lock_sha256:
        raise SystemExit(f"lock SHA mismatch: {lock_sha}")
    lock = json.loads(raw_lock.decode("utf-8"))
    wheels = lock.get("wheels") or []
    if len(wheels) != 35 or sum(int(w["size"]) for w in wheels) != 241117600:
        raise SystemExit("lock census/size does not match the pinned 35-wheel baseline")
    out = args.output
    (out / "pypi-json").mkdir(parents=True, exist_ok=True)
    (out / "provenance").mkdir(parents=True, exist_ok=True)
    rows = []
    for wheel in wheels:
        name = wheel["name"].lower()
        base = {"name": wheel["name"], "version": wheel["version"], "filename": wheel["filename"],
                "platform_tags": "-".join(wheel["filename"].removesuffix(".whl").split("-")[-3:]),
                "lock_sha256": wheel["sha256"], "lock_size_bytes": wheel["size"],
                "archive_downloaded_or_opened_by_this_audit": False,
                "actual_archive_record_notice_audit": False,
                "local_execution_authorized": False, "redistribution_authorized": False}
        if name in REUSE:
            rows.append({**base, "collection_status": "reused_existing_httpx_numpy_evidence", "pypi_query_performed": False,
                         "existing_evidence_file": "docs/evidence/g0-httpx-numpy-public-artifacts.json"})
            continue
        if name in EXTERNAL_INDEX:
            rows.append({**base, "collection_status": "external_index_not_pypi", "pypi_query_performed": False,
                         "index": "PyTorch CPU wheel index", "source_url": "https://download-r2.pytorch.org/whl/cpu/torch/",
                         "pypi_artifact_match": None, "pypi_provenance_status": "not_applicable_to_external_host"})
            continue
        project = normalize_project(wheel["name"])
        api_url = f"https://pypi.org/pypi/{quote(project, safe='')}/{quote(wheel['version'], safe='')}/json"
        status, body, headers = get_bytes(api_url)
        raw_name = f"{project}--{wheel['version']}.json"
        raw_info = save_raw(out / "pypi-json", raw_name, body) if status == 200 else None
        row = {**base, "collection_status": "queried", "index": "PyPI", "pypi_project": project,
               "pypi_json_url": api_url, "pypi_json_http_status": status,
               "pypi_json_raw": raw_info, "pypi_artifact_match": False,
               "pypi_filename_sha256_match": None, "pypi_size_match": None,
               "pypi_upload_time": None, "pypi_download_url": None,
               "pypi_declared_license": None, "pypi_declared_license_expression": None}
        if status == 200:
            try:
                pj = json.loads(body.decode("utf-8"))
                row["pypi_release_version"] = (pj.get("info") or {}).get("version")
                row["pypi_declared_license"] = (pj.get("info") or {}).get("license")
                row["pypi_declared_license_expression"] = (pj.get("info") or {}).get("license_expression")
                match = next((x for x in pj.get("urls", []) if x.get("filename") == wheel["filename"]), None)
                if match:
                    row.update({"pypi_artifact_match": True,
                                "pypi_filename_sha256": (match.get("digests") or {}).get("sha256"),
                                "pypi_filename_sha256_match": (match.get("digests") or {}).get("sha256") == wheel["sha256"],
                                "pypi_size_bytes": match.get("size"),
                                "pypi_size_match": match.get("size") == wheel["size"],
                                "pypi_upload_time": match.get("upload_time_iso_8601") or match.get("upload_time"),
                                "pypi_download_url": match.get("url"),
                                "pypi_packagetype": match.get("packagetype"),
                                "pypi_python_version": match.get("python_version"),
                                "pypi_yanked": match.get("yanked"),
                                "pypi_core_metadata": match.get("core-metadata")})
                else:
                    row["pypi_artifact_match_reason"] = "Exact locked filename not present in release-specific PyPI JSON"
            except Exception as exc:
                row["pypi_json_parse_error"] = type(exc).__name__ + ": " + str(exc)
        else:
            row["pypi_json_error_body_sha256"] = sha256(body)
        integrity_url = f"https://pypi.org/integrity/{quote(project, safe='')}/{quote(wheel['version'], safe='')}/{quote(wheel['filename'], safe='')}/provenance"
        istatus, ibody, iheaders = get_bytes(integrity_url, accept="application/vnd.pypi.integrity.v1+json")
        row["pypi_integrity_url"] = integrity_url
        row["pypi_integrity_http_status"] = istatus
        if istatus == 200:
            raw_info = save_raw(out / "provenance", f"{project}--{wheel['version']}--{wheel['filename']}.provenance.json", ibody)
            row["pypi_provenance_raw"] = raw_info
            try:
                pobj = json.loads(ibody.decode("utf-8"))
                row["provenance"] = summarize_provenance(pobj, wheel)
                row["pypi_provenance_status"] = "present"
            except Exception as exc:
                row["pypi_provenance_status"] = "present_but_parse_error"
                row["provenance_parse_error"] = type(exc).__name__ + ": " + str(exc)
        elif istatus == 404:
            row["pypi_provenance_status"] = "not_found_404"
        elif istatus == 403:
            row["pypi_provenance_status"] = "temporarily_unavailable_403"
        else:
            row["pypi_provenance_status"] = "request_failed"
            row["pypi_provenance_error_body_sha256"] = sha256(ibody)
        rows.append(row)
        time.sleep(0.15)
    summary = {
        "schema": 1, "scope": "35 locked wheel public provenance; metadata-only; no wheel payload fetch/open/install/execution",
        "retrieved_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "lock_sha256": lock_sha, "wheel_count": len(wheels), "total_lock_size_bytes": sum(int(w["size"]) for w in wheels),
        "queried_pypi_count": sum(1 for x in rows if x.get("pypi_query_performed", True) and x.get("collection_status") == "queried"),
        "pypi_provenance_present_count": sum(1 for x in rows if x.get("pypi_provenance_status") == "present"),
        "pypi_provenance_absent_count": sum(1 for x in rows if x.get("pypi_provenance_status") == "not_found_404"),
        "rows": rows,
        "unchanged_formal_metrics": {"actual_archive_notice_audit": "0/35", "local_execution_authorized": "0/35", "redistribution_authorized": "0/35"}
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"lock_sha256": lock_sha, "wheel_count": len(wheels), "total_bytes": summary["total_lock_size_bytes"],
                      "queried_pypi_count": summary["queried_pypi_count"],
                      "provenance_present": summary["pypi_provenance_present_count"],
                      "provenance_absent": summary["pypi_provenance_absent_count"],
                      "http_failures": sum(1 for x in rows if x.get("collection_status") == "queried" and x.get("pypi_json_http_status") != 200)}, ensure_ascii=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
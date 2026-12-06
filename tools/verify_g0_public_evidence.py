"""Validate the fixed public G0 metadata ledger; no downloads or payload access."""
import argparse
import copy
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = "22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
ROWS = "63f5b57d86414f1c469165111bbb9618f05f47036aef7bd437163744f85b384f"
SUBJECTS = "cbef431542a49abc91327c7047e28ad28df6393bb556e6511e0b8298d8495385"
# Fixed normalized JSON evidence pins, not independent validation of original sources.
# New observations require an independently reviewed replacement of these pins.
PINS = {
    "g0-fixed-wheel-lock-projection.json": "6460a673ef2874ee9f00edea2f89ed28624570c8edaca72bab4efce39560bf8e",
    "g0-wheel-source-rights.json": "6b62212c188be26ad9df1b238ccb96460f89b1821b816f5efa435e89e436b164",
    "g0-pypi-attestation-crypto-verification.json": "3998c94c9782e92d22363aa3e5e534a96186bcb1d817a7dd1de9032842e3e250",
    "g0-sigstore-tuf-verification.json": "900393ced3e07e0fe3d2b93eb7f9dda24bbed3e3752b0c6a4565211bacca64b3",
    "g0-public-evidence-followup-20261206.json": "0d86c2988b6680206cd4ac5eb7392604da2f6380412da1dedce7c6460d7ab00c",
    "g0-resource-snapshot-20261206T0018Z.json": "0f2dcfb84dcc26b181a5b07a1c84591ea5ec6b382e15ed94df7b71950d2cbcbc",
    "g0-bekko-fixed-card-observation-20261206.json": "5feb2225a5cb777184eb926a72796765398f0c900455e386db45dacf1fbcac04",
}

GATES = {"project-license","private-rust-assets","dictionary-rights","model-rights",
         "native-wheel-rights","selected-dependency-closure","common-snapshot-diff","runtime-resources"}

def require(value, reason):
    if not value:
        raise ValueError(reason)

def digest(obj):
    return hashlib.sha256(json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()

def load(name):
    return json.loads((ROOT / "docs/evidence" / name).read_bytes())

def verify_pin(name, obj):
    actual = hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",",":"), ensure_ascii=True).encode()).hexdigest()
    require(actual == PINS[name], f"fixed public evidence changed: {name}")

def validate(projection, ledger, crypto, tuf, followup):
    rows = projection["rows"]
    require(projection["lock_sha256"] == LOCK == ledger["lock_sha256"], "wrong lock identity")
    require(len(rows) == 35 and len({r["filename"] for r in rows}) == 35, "wrong row count")
    require(sum(r["lock_size_bytes"] for r in rows) == 241117600, "wrong byte total")
    require(digest(sorted([[r["filename"],r["lock_sha256"],r["lock_size_bytes"]] for r in rows])) == ROWS, "mutated fixed wheel rows")
    expected = sorted(r["filename"] for r in rows if r["attestation_expected"] is True)
    require(len(expected) == 15 and digest(expected) == SUBJECTS, "mutated subject set")
    indexed = {r["filename"]:r for r in ledger["rows"]}
    require(len(ledger["rows"]) == len(indexed) == 35 and set(indexed) == {r["filename"] for r in rows}, "wrong source ledger rows")
    count = 0
    for lock in rows:
        r = indexed[lock["filename"]]
        require(all(r[k] == v for k,v in lock.items()), "source ledger lock mismatch")
        for k in ("actual_archive_notice_verified","execution_permission","redistribution_permission","complete_third_party_notice_census","obligations_complete"):
            require(r[k] is False, "unjustified rights promotion")
        sources = [r["primary_source"]] + r["additional_source_files"]
        require(len({(s["repository"],s["revision"],s["path"]) for s in sources}) == len(sources), "duplicate source record")
        for s in sources:
            for k,n in (("revision",40),("git_blob_sha1",40),("sha256",64)):
                require(re.fullmatch("[0-9a-f]{%d}" % n, s[k]) is not None, "invalid source hash")
            require(type(s["bytes"]) is int and s["bytes"] > 0, "invalid source size")
            require(s["source_url"] == f"https://github.com/{s['repository']}/blob/{s['revision']}/{s['path']}", "source URL mismatch")
        count += len(r["additional_source_files"])
    require(count == ledger["summary"]["additional_source_file_records_verified"] == 33, "extra source count mismatch")
    require(ledger["summary"]["primary_source_file_verified"] == 35, "wrong primary count")
    for k in ("complete_third_party_notice_census","actual_archive_notice_verified","execution_permission","redistribution_permission","formal_independent_crypto_verified"):
        require(type(ledger["summary"][k]) is int and ledger["summary"][k] == 0, "unjustified summary promotion")
    require(ledger["gold_set_count"] == 0 and ledger["freeze_allowed"] is False and ledger["formal_gate_passed"] is False, "ledger gate promoted")
    require(crypto["lock"]["public_lock_rows_sha256"] == ROWS and crypto["lock"]["expected_attestation_subjects_sha256"] == SUBJECTS, "crypto projection mismatch")
    require(crypto["summary"]["conditional_mathematical_verification_count"] == 15 and crypto["summary"]["formal_independent_cryptographic_verification_count"] == 0 and crypto["summary"]["trust_anchor_authenticated"] is False, "crypto status promoted")
    require(crypto["summary"]["slsa_build_provenance_count"] == 0 and tuf["trust_anchor_authenticated"] is False, "trust or SLSA promotion")
    require(crypto["tuf"]["trust_anchor_authenticated"] is False and crypto["tuf"]["trust_anchor_status"] == "conditional_not_independently_authenticated", "nested TUF trust promoted")
    require(crypto["summary"]["verified_attestation_count"] == 15 and crypto["summary"]["pypi_hosted_denominator"] == 34 and crypto["summary"]["verified_attestation_ratio"] == "15/34", "inconsistent attestation counts")
    attestations = crypto["attestations"]
    require(len(attestations) == 15 and sorted(a["subject_filename"] for a in attestations) == expected, "wrong attestation rows")
    for a in attestations:
        lock = indexed[a["subject_filename"]]
        require(a["subject_sha256"] == a["lock_sha256"] == lock["lock_sha256"] and a["lock_size_bytes"] == lock["lock_size_bytes"], "attestation lock mismatch")
        require(all(a[k] is True for k in ("subject_matches_lock","all_checks_passed","dsse_signature_verified")), "attestation row check failed")
        require(a["fulcio_chain"]["verified"] is True, "Fulcio row check failed")
        require(all(a["rekor"][k] is True for k in ("verified","merkle_inclusion_verified","signed_entry_timestamp_verified","checkpoint_signature_verified")), "Rekor row check failed")
        require(a["cryptographic_verification"] == "conditional_under_Sigstore_TUF_chain_without_independent_root1_pin", "attestation trust promoted")
        require(a["is_slsa_build_provenance"] is False and a["slsa_resolved_dependencies_present"] is False and a["rekor"]["envelope_hash_reconstructed"] is False, "unestablished attestation claims")
        require(a["predicate_type"] == "https://docs.pypi.org/attestations/publish/v1", "wrong predicate")
    require(all(crypto["summary"][k] is True for k in ("all_subjects_match_lock","all_dsse_signatures_verified","all_fulcio_chains_verified","all_rekor_set_signatures_verified","all_merkle_inclusion_proofs_verified","all_rekor_checkpoints_verified","all_certificates_valid_at_integrated_time","all_oidc_identities_consistent")), "inconsistent crypto summary")
    require(crypto["tuf"]["root_rotation_count"] == 15 and crypto["tuf"]["trusted_root_sha256"] == tuf["target"]["sha256"], "TUF identity mismatch")
    require([r["version"] for r in tuf["root_history"]] == list(range(1,17)), "wrong root history")
    for r in tuf["root_history"]:
        for role in ("new_root_self_signature","previous_root_signature"):
            s = r[role]
            require(s["satisfied"] is True and s["valid_signatures"] >= s["threshold"] > 0, "root threshold failure")
    for role, version in (("timestamp.json",853),("snapshot.json",166),("targets.json",14)):
        m = tuf["metadata_chain"][role]
        require(m["version"] == version and m["signature"]["satisfied"] is True and m["not_expired_at_verification_time"] is True, "TUF metadata check failure")
        require(m["signature"]["valid_signatures"] >= m["signature"]["threshold"] > 0, "metadata threshold failure")
    require(all(tuf[k] is True for k in ("all_current_metadata_signatures_passed","all_current_metadata_unexpired","all_official_blob_checks_passed","all_root_rotations_passed","trusted_root_target_verified")), "TUF summary check failure")
    require(tuf["trust_anchor_assessment"]["independent_root1_key_or_digest_pin_verified"] is False, "trust anchor promotion")
    require(crypto["unchanged_rights_acceptance"] == {"actual_archive_notice_audit":"0/35","execution_permission":"0/35","redistribution_permission":"0/35"}, "rights promotion in crypto result")
    require(followup["gold0"] is True and followup["gold_set_count"] == 0 and followup["freeze_allowed"] is False and followup["formal_gate"] is False, "follow-up gate promoted")
    require(len(followup["gates"]) == 8 and {g["id"] for g in followup["gates"]} == GATES and all(g["status"] == "blocked" for g in followup["gates"]), "admission gate promoted or missing")
    native = next(g for g in followup["gates"] if g["id"] == "native-wheel-rights")
    require(native["primary_public_source_files_verified"] == 35 and native["additional_public_source_records_verified"] == 33, "wrong follow-up counts")
    require(all(type(native[k]) is int and native[k] == 0 for k in ("archive_notice_audit","execution_permission","redistribution_permission","formal_independent_crypto")), "follow-up rights promoted")
    require(next(g for g in followup["gates"] if g["id"] == "common-snapshot-diff")["actual_comparison"] is None, "common snapshot promoted")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    names=list(PINS)
    observed=[load(n) for n in names]
    inputs=observed[:5]
    validate(*inputs)
    for name,obj in zip(names,observed):
        verify_pin(name,obj)
    resource,model=observed[5:]
    require(resource["formal_resource_recovery_verified"] is False and resource["explicit_execution_authorization"] is False and resource["model_or_build_executed"] is False, "resource authorization promoted")
    require(resource["thresholds"]["native_inference_wsl_pass"] is False, "WSL resource gate promoted")
    require(model["actual_model_files_verified"] is False and model["execution_authorized"] is False and model["redistribution_authorized"] is False, "model rights promoted")
    if args.self_test:
        cases=[
            (0,lambda x:x["rows"][0].update(lock_sha256="0"*64)),
            (1,lambda x:x["rows"][0].update(execution_permission=True)),
            (1,lambda x:x["summary"].update(redistribution_permission=1)),
            (2,lambda x:x["summary"].update(formal_independent_cryptographic_verification_count=15)),
            (2,lambda x:x["attestations"].clear()),
            (2,lambda x:x["attestations"][0].update(subject_sha256="0"*64)),
            (2,lambda x:x["attestations"][0]["rekor"].update(merkle_inclusion_verified=False)),
            (2,lambda x:x["tuf"].update(trust_anchor_authenticated=True)),
            (3,lambda x:x["root_history"].pop()),
            (3,lambda x:x.update(trust_anchor_authenticated=True)),
            (4,lambda x:x.update(freeze_allowed=True)),
            (4,lambda x:x["gates"][0].update(id=x["gates"][1]["id"])),
            (4,lambda x:next(g for g in x["gates"] if g["id"]=="native-wheel-rights").update(execution_permission=1)),
        ]
        for index,mutate in cases:
            changed=copy.deepcopy(inputs)
            mutate(changed[index])
            try:
                validate(*changed)
            except ValueError:
                continue
            raise AssertionError(f"mutation accepted: {index}")
        for name,obj in zip(names,observed):
            changed=copy.deepcopy(obj)
            changed["synthetic_unreviewed_mutation"]=True
            try:
                verify_pin(name,changed)
            except ValueError:
                continue
            raise AssertionError(f"fixed metadata mutation accepted: {name}")
        print(f"{len(cases)} synthetic semantic checks and {len(names)} normalized JSON pin mutation tests passed")
    print("35 fixed public source rows and 33 additional records; 15 conditional, 0 formal crypto; no G0 promotion")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())


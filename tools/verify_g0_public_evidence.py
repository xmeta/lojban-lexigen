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

def require(value, reason):
    if not value:
        raise ValueError(reason)

def digest(obj):
    return hashlib.sha256(json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()

def load(name):
    return json.loads((ROOT / "docs/evidence" / name).read_bytes())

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
    require(crypto["tuf"]["root_rotation_count"] == 15 and crypto["tuf"]["trusted_root_sha256"] == tuf["target"]["sha256"], "TUF identity mismatch")
    require(crypto["unchanged_rights_acceptance"] == {"actual_archive_notice_audit":"0/35","execution_permission":"0/35","redistribution_permission":"0/35"}, "rights promotion in crypto result")
    require(followup["gold0"] is True and followup["gold_set_count"] == 0 and followup["freeze_allowed"] is False and followup["formal_gate"] is False, "follow-up gate promoted")
    require(len(followup["gates"]) == 8 and all(g["status"] == "blocked" for g in followup["gates"]), "admission gate promoted")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    inputs=[load(n) for n in ("g0-fixed-wheel-lock-projection.json","g0-wheel-source-rights.json","g0-pypi-attestation-crypto-verification.json","g0-sigstore-tuf-verification.json","g0-public-evidence-followup-20261206.json")]
    validate(*inputs)
    if args.self_test:
        cases=[
            (0,lambda x:x["rows"][0].update(lock_sha256="0"*64)),
            (1,lambda x:x["rows"][0].update(execution_permission=True)),
            (1,lambda x:x["summary"].update(redistribution_permission=1)),
            (2,lambda x:x["summary"].update(formal_independent_cryptographic_verification_count=15)),
            (3,lambda x:x.update(trust_anchor_authenticated=True)),
            (4,lambda x:x.update(freeze_allowed=True)),
        ]
        for index,mutate in cases:
            changed=copy.deepcopy(inputs)
            mutate(changed[index])
            try:
                validate(*changed)
            except ValueError:
                continue
            raise AssertionError(f"mutation accepted: {index}")
        print(f"{len(cases)} synthetic metadata promotion/mutation tests passed")
    print("35 fixed public source rows and 33 additional records; 15 conditional, 0 formal crypto; no G0 promotion")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())


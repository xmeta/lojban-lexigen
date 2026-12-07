"""Versioned selected-scope G0 ledger; no historical evidence promotion."""
import argparse
import hashlib
import json
from pathlib import Path
import tomllib
import types

ROOT = Path(__file__).resolve().parents[1]
_selected_path = ROOT / "tools/g0_practical_selection_v3.py"
_selected_raw = _selected_path.read_bytes()
if hashlib.sha256(_selected_raw).hexdigest() != "41cd9490f7628b1619c4b5587fa4017b1630192ea723963f213925f0d225ae82":
    raise ValueError("selected policy source pin")
selected = types.ModuleType("_ledger_selected")
selected.__file__ = str(_selected_path)
exec(compile(_selected_raw, str(_selected_path), "exec", dont_inherit=True), selected.__dict__)

EVIDENCE = ROOT / "docs/evidence/g0-admission-ledger-v3-20261208.json"
PINS = {
    "docs/evidence/g0-admission-ledger-v2-20261207.json": "ac8d038939f904c3a3fb0577c7b09df1d719d893610f5ed999d75602c468e965",
    "Cargo.toml": "eebe4900a43915fd6d9bc393d5e2549eea89928db54fc38b21e532c2da4dbc61",
    "Cargo.lock": "07be4169a10fbdd164830f199e17913786130b7800a7626ca08e9b5bc6c42dde",
    "LICENSE": "31ac8b78b67bd9f77ce5d1644dc1a01ca76853ddbbf06831dcf24ef4d6c89e57",
}


def pinned(name):
    raw = (ROOT / name).read_bytes()
    selected.require(hashlib.sha256(raw).hexdigest() == PINS[name], "ledger source pin " + name)
    return raw


def build():
    core, source, numpy = selected.docs()
    old = core.parse(pinned("docs/evidence/g0-admission-ledger-v2-20261207.json"),
                     PINS["docs/evidence/g0-admission-ledger-v2-20261207.json"])
    selected.require(old["gate_count"] == 8 and not old["acceptance"]["formal_g0_accepted"]
                     and not old["acceptance"]["freeze_allowed"], "historical gate boundary")
    manifest = tomllib.loads(pinned("Cargo.toml").decode("utf8"))
    lock = tomllib.loads(pinned("Cargo.lock").decode("utf8"))
    pinned("LICENSE")
    packages = lock["package"]
    external = [r for r in packages if r["name"] != manifest["package"]["name"]]
    selected.require(len(packages) == 49 and len(external) == 48
                     and all(r.get("source") == "registry+https://github.com/rust-lang/crates.io-index"
                             for r in external), "private Rust exclusion")
    pfs = {p: selected.preflight(p, "infer") for p in selected.PROFILES}
    d = source["dictionary"]
    selected.require(d["actual_fixed_sources_rehashed"] and d["normalized_rows"] == 1342
                     and not d["sqlite_import_performed"] and d["actual_comparison"] is None,
                     "dictionary observation boundary")
    selected.require(numpy["selection"]["actual_archive_metadata_matches_public_metadata"] is True
                     and not any(pfs[p]["actual_installed_closure_verified"] for p in pfs),
                     "runtime observation boundary")
    profiles = {p: dict(selected_wheels=f["selection"]["selected_count"],
                        selected_model_files=len(f["model_files"]),
                        selection_sha256=f["selection_sha256"],
                        metadata_closure_complete=f["selection"]["metadata_closure_complete"],
                        inference_rights_assessment_allows=f["rights_assessment_allows"],
                        actual_installed_closure_verified=False)
                for p, f in pfs.items()}
    def gate(status, evidence, remaining):
        return dict(status=status, evidence=evidence, remaining=remaining)
    gates = {
        "private_rust_assets": gate("not-adopted", dict(private_payload_accessed=False,
             public_registry_packages=48, project_packages=1, alternative=source["private_rust"]["alternative"]),
             ["Verify public Rust dependency rights and product behavior in the applicable gates."]),
        "dictionary_rights": gate("blocked", d,
             ["Confirm a Japanese brivla corpus and field-level scope; independently authorize SQLite import."]),
        "model_artifact_rights": gate("blocked", dict(profiles=profiles, selected_public_sources=source["models"],
             unselected=source["not_selected_for_first_comparison"]),
             ["Verify actual chosen model artifacts, notices and applicable conditions; Bekko conversion/tokenizer scope unresolved."]),
        "wheel_rights": gate("blocked", dict(reference_archive_verified=1, profiles=profiles,
             reference_only=True, redistribution_authorized=False),
             ["Review actual selected wheel-specific licenses and notices; no blanket all-candidate receipt."]),
        "dependency_closure": gate("blocked", profiles,
             ["Verify installed selected closure and actual native components; public declarations alone are insufficient."]),
        "common_snapshot_diff": gate("blocked", dict(actual_comparison=None, synthetic_fixture_counted=False),
             ["Obtain one applicable common authorized snapshot and compare real independent projections."]),
        "runtime_resources": gate("blocked", dict(model_inference_observed=False, formal_quality_verified=False,
             formal_performance_verified=False, independent_evaluation_completed=False),
             ["Measure actual selected offline runtime and conduct independent dev96/test144 evaluation."]),
        "project_license": gate("met", dict(scope="project-owned code only", license_sha256=PINS["LICENSE"]),
             ["Does not license any third-party asset."]),
    }
    selected.require(set(gates) == set(old["gates"]), "eight-gate census")
    return dict(schema=3, g0_status="BLOCKED", gate_count=len(gates),
                blocked_gate_count=sum(g["status"] == "blocked" for g in gates.values()),
                not_adopted_gate_count=1, met_gate_count=1, gates=gates,
                source_pins={**PINS, **selected.PINS}, scope="development comparison, not release adoption",
                deferred_additional_assurance=dict(issue=130, version="v0.2+",
                    items=["complete cryptographic provenance", "all-candidate audit", "detailed SBOM completeness"],
                    selected_basic_rights_and_closure_still_required=True),
                acceptance=dict(formal_g0_accepted=False, freeze_allowed=False, formal_gate=False,
                    production_authorized=False, redistribution_authorized=False, gold_set_count=0))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--create", action="store_true")
    args = parser.parse_args()
    raw = (json.dumps(build(), sort_keys=True, ensure_ascii=True, indent=2) + "\n").encode("ascii")
    if args.create:
        with EVIDENCE.open("xb") as f:
            f.write(raw)
    else:
        selected.require(EVIDENCE.read_bytes() == raw, "v3 ledger does not match recomputed evidence")
    print("G0 ledger v3: 8 gates, 6 blocked, 1 not adopted, 1 met; formal_g0_accepted=false")


if __name__ == "__main__":
    main()

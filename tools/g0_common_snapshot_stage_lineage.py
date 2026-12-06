"""Metadata-only lineage between independently pinned common snapshot stages.
No raw data, artifact bytes or actual derivation execution. A pass is not consent.
"""
import hashlib
from pathlib import Path
import types

BLOB="f3ea6f0c660e4ade98961d7868e08d527211a29b"
SHA="93125d598a82ab15eb345e27e5e09aaa74d319c0a9f21f7497576a243ef26cb9"
STAGES=("raw-import","selected-definition")

def require(ok,why):
    if not ok:raise ValueError(why)

def reference():
    p=Path(__file__).with_name("g0_common_snapshot_receipt.py").absolute()
    require(p.resolve(strict=True)==p and p.is_file() and not p.is_symlink(),"reference path")
    with p.open("rb") as f:b=f.read(65537)
    require(len(b)<=65536 and hashlib.sha256(b).hexdigest()==SHA and
            hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==BLOB,"reference pin")
    m=types.ModuleType("_fixed_snapshot_receipt")
    m.__file__=str(p)
    exec(compile(b,str(p),"exec"),m.__dict__)
    return m

def validate(*,stage_bundles,stage_pins,rights_bytes,derivation_bytes,derivation_pins):
    """stage_bundles maps stage to {pins_bytes,envelope_bytes}; external hashes separate.
    Same rights bytes required across stages. Each arm needs a distinct pinned claim.
    """
    m=reference()
    require(type(stage_bundles) is dict and type(stage_pins) is dict
            and set(stage_bundles)==set(stage_pins)==set(STAGES),"stage census")
    require(all(m.pin(h) for h in stage_pins.values()) and len(set(stage_pins.values()))==2,"distinct stage pins")
    bundles={}
    for stage in STAGES:
        v=stage_bundles[stage]
        m.obj(v,"pins_bytes envelope_bytes")
        m.validate_bundle(pins_bytes=v["pins_bytes"],pins_sha256=stage_pins[stage],
                          rights_bytes=rights_bytes,envelope_bytes=v["envelope_bytes"])
        p=m.load(v["pins_bytes"],stage_pins[stage])
        require(p["expected_stage"]==stage,"stage identity")
        bundles[stage]=p
    a,b=(bundles[s] for s in STAGES)
    for k in ("purpose","rights_sha256","expected_source","expected_producers","expected_issuer","expected_evidence_kind"):
        require(a[k]==b[k],"cross-stage "+k)
    require(len(set(a["expected_artifacts"].values())|set(b["expected_artifacts"].values()))==4,"cross-stage artifact reuse")
    require(type(derivation_bytes) is dict and type(derivation_pins) is dict
            and set(derivation_bytes)==set(derivation_pins)==set(m.ARMS),"derivation claim census")
    require(all(m.pin(h) for h in derivation_pins.values()) and len(set(derivation_pins.values()))==2,"distinct derivation pins")
    for arm in m.ARMS:
        d=m.load(derivation_bytes[arm],derivation_pins[arm])
        m.obj(d,"schema arm evidence_kind purpose source rights_sha256 issuer producer parent_stage selected_stage parent_bundle_sha256 selected_bundle_sha256 parent_artifact_sha256 selected_artifact_sha256 fields decision claimant")
        require(type(d["schema"]) is int and d["schema"]==1 and d["arm"]==arm,"derivation arm/schema")
        require(d["evidence_kind"]==a["expected_evidence_kind"] and d["purpose"]==m.PURPOSE
                and d["source"]==a["expected_source"] and d["rights_sha256"]==a["rights_sha256"]
                and d["issuer"]==a["expected_issuer"],"derivation source/rights/purpose")
        m.source(d["source"])
        require(d["producer"]==a["expected_producers"][arm],"derivation producer")
        require(m.ident(d["claimant"]) and d["claimant"].casefold() not in
                {p["identity"].casefold() for p in a["expected_producers"].values()},"independent claimant label")
        require((d["parent_stage"],d["selected_stage"])==STAGES and
                (d["parent_bundle_sha256"],d["selected_bundle_sha256"])==tuple(stage_pins[s] for s in STAGES),"derivation stage/bundle binding")
        require((d["parent_artifact_sha256"],d["selected_artifact_sha256"])==
                (a["expected_artifacts"][arm],b["expected_artifacts"][arm]),"derivation artifact binding")
        require(d["fields"]==list(m.FIELDS),"derivation field census")
        require(d["decision"]=="allow","denied/unknown derivation")
    return {"metadata_consistent":True,"evidence_kind":a["expected_evidence_kind"],
            "stage_bundles_validated":2,"derivation_claims_validated":2,"field_count":13,
            "source_bytes_verified":False,"artifact_bytes_verified":False,
            "rights_authenticated":False,"producer_independence_authenticated":False,
            "derivation_authenticated":False,"actual_derivation_verified":False,
            "comparison_authorized":False,"actual_comparison":None,"formal_g0_accepted":False}


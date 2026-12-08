"""Read-only joint product/quality/measurement preflight (public synthetic only).

No operational authority, formal quality result, test commitment opening,
expert authentication, model or benchmark. All expected evidence pins must
come from outside this invocation. Use only pre-screened public fixtures.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

if __name__=="__main__":
    sys.dont_write_bytecode=True
    from verify_product_user_chain_v2 import reject_side_effect
    sys.addaudithook(reject_side_effect)
import g0_selected_answer_preflight as selected
import g0_measurement_plan_preflight as measurement
import verify_product_user_trusted_chain_v2 as trusted

SCOPE="v2 public synthetic joint product and prospective quality preflight"
ROOT=Path(__file__).resolve().parents[1]
LIMIT=2**20
FIXED={
    "g0_selected_answer_preflight.py":("d79a3c0c654ac74ceec7060ccc2028d3515b9763","f13117658e8efddc86ca7b4e0a1fd0acef54304d56434fcf0513cd0162a94368"),
    "g0_measurement_plan_preflight.py":("38c76d4164038dee40b35ec54a2a1464d6bb81db","365b49f2bc469fbb8dbb83b26f4c07f5d0b4063ba34ad0306eab6c7e4f7950a2"),
    "verify_product_user_trusted_chain_v2.py":("0e3e76f0dc84d040b4a1688b14dee97840791735","8ccc36ebbc5f424d0cefdb4da5380c1786d8919ad5752b4ad11c511b5f1fa46f"),
}

def require(ok,why):
    if not ok:raise ValueError(why)

def sha(b):return hashlib.sha256(b).hexdigest()
def canon(v):return measurement.canon(v)

def sources():
    for module in (selected,measurement,trusted):
        name=Path(module.__file__).name
        path=ROOT/"tools"/name
        require(name in FIXED and Path(module.__file__).resolve()==path and path.resolve()==path,
                "joint fixed module origin")
        with path.open("rb") as f:raw=f.read(LIMIT+1)
        blob,digest=FIXED[name]
        require(len(raw)<=LIMIT and sha(raw)==digest and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,
                "joint fixed source bytes")
    return {k:v[1] for k,v in FIXED.items()}

def arm_projection(binding):
    """The observable public product configuration, not full runtime identity."""
    req=binding["request"]
    selected.obj(req,"query hints retrieval index_sha256 embedding_sha256")
    require(req["retrieval"] in ("lexical","hybrid"),"joint retrieval profile")
    for k in ("product_elf_sha256","corpus_sha256","provenance_sha256"):
        require(selected.pin(binding[k]),"joint product identity")
    if req["retrieval"]=="lexical":
        require(req["index_sha256"] is req["embedding_sha256"] is None,"lexical index")
    else:
        require(selected.pin(req["index_sha256"]) and selected.pin(req["embedding_sha256"]),"hybrid index")
    return dict(scope="public synthetic observable product arm",product_elf_sha256=binding["product_elf_sha256"],
                corpus_sha256=binding["corpus_sha256"],provenance_sha256=binding["provenance_sha256"],
                retrieval=req["retrieval"],index_sha256=req["index_sha256"],embedding_sha256=req["embedding_sha256"])

def _quality(trust_result,*,quality_bytes,quality_bundle_raw,quality_bundle_sha256,measurement_inputs,numeric_source_dir):
    """Internal composition; trust_result must be freshly returned by trusted.verify."""
    src=sources()
    b=selected.load(quality_bundle_raw,quality_bundle_sha256)
    selected.obj(b,"schema scope evidence_kind selected_adoption_binding_sha256 chain_sha256 trust_pins_sha256 measurement_bundle_sha256 arm_id arm_configuration_sha256 quality_pins")
    require(type(b["schema"]) is int and b["schema"]==1 and b["scope"]==SCOPE and b["evidence_kind"]=="public-synthetic","joint synthetic scope")
    adoption=trust_result["selected_adoption_binding"]
    require(b["selected_adoption_binding_sha256"]==trust_result["selected_adoption_binding_sha256"]
            and b["chain_sha256"]==trust_result["chain_sha256"],"joint chain identity")
    require(b["trust_pins_sha256"]==sha(canon(trust_result["external_pins"])),"joint trust pin bundle")
    require(b["measurement_bundle_sha256"]==measurement_inputs["bundle_sha256"],"joint measurement bundle")
    plan=measurement.validate(**measurement_inputs)
    require(plan["metadata_consistent"] is True and plan["evidence_kind"]=="synthetic","joint synthetic measurement")
    mb=selected.load(measurement_inputs["bundle_raw"],measurement_inputs["bundle_sha256"])
    manifest=selected.load(measurement_inputs["manifest_raw"],mb["manifest_sha256"])
    registry=selected.load(measurement_inputs["registry_raw"],mb["registry_sha256"])
    arm=b["arm_id"]
    require(selected.ident(arm) and arm in registry and registry[arm]==b["arm_configuration_sha256"]
            ==sha(canon(arm_projection(adoption))),"joint arm configuration")
    require(manifest["commitments"]["corpus_sha256"]==adoption["corpus_sha256"]
            and manifest["commitments"]["provenance_sha256"]==adoption["provenance_sha256"],"joint original corpus")
    qp=b["quality_pins"]
    q=selected.validate(evidence_bytes=quality_bytes,external_pins=qp,source_dir=numeric_source_dir)
    require(q["metadata_consistent"] is True and q["evidence_kind"]=="public-synthetic","joint selected evidence")
    obs=selected.load(quality_bytes["observation"],qp["observation"])
    sel=selected.load(quality_bytes["selection"],qp["selection"])
    elig=selected.load(quality_bytes["eligibility"],qp["eligibility"])
    require(selected.pin(adoption["request_sha256"]) and obs["query_id"]=="fixture-"+adoption["request_sha256"],
            "joint actual request identity")
    candidates=adoption["candidates"]
    require(type(candidates) is list and bool(candidates),"joint candidate list")
    # Candidate digest uses the actual product canonical encoding, including
    # the full component/rafsi/score fields, not an independently supplied label.
    canonical=trusted.canonical
    ordered=[sha(canonical(c)) for c in candidates]
    require(len(set(ordered))==len(ordered) and ordered==[c["candidate_sha256"] for c in obs["candidate_identities"]],
            "joint actual candidate order")
    chosen=sha(canonical(adoption["candidate"]))
    require(ordered.count(chosen)==1 and sel["candidate_sha256"]==chosen,"joint actual selected candidate")
    require(obs["observation"]["appropriate"]==1,"joint appropriate claim required")
    require(elig["eligibility"]["overlay_fixture_queries"]==0,"joint separate overlay diagnostic")
    for row in obs["observation"]["candidates"]:
        require(all(type(row[k]) is int and row[k] in (0,1) for k in ("meaning","morphology","unknown_rafsi")),
                "joint incomplete candidate judgment")
        require(row["morphology"]==row["unknown_rafsi"]==0,"joint candidate morphology/rafsi violation")
    # These counts are synthetic diagnostics only, not observations on dev96
    # or test144. The old numeric validator supplies the denominators.
    e,counts=selected.numeric_validator(numeric_source_dir)("5",elig["eligibility"],obs["observation"])
    require(sources()==src,"joint source changed")
    return dict(scope=SCOPE,metadata_consistent=True,selected_candidate_sha256=chosen,
                arm_id=arm,arm_configuration_sha256=registry[arm],quality_bundle_sha256=quality_bundle_sha256,
                measurement_plan_sha256=plan["plan_sha256"],selected_adoption_binding_sha256=b["selected_adoption_binding_sha256"],
                historical_chain_sha256=b["chain_sha256"],synthetic_eligibility=e,synthetic_counts=counts,
                actual_candidate_metadata_bound=True,formal_quality_verified=False,expert_authenticated=False,
                full_runtime_configuration_verified=False,baseline_payload_verified=False,
                formal_performance_measurements=0,synthetic_counts_in_formal_denominator=False,
                test_data_accessed=False,gold_set_count=0,freeze=False,freeze_allowed=False,
                formal_gate=False,formal_g0_accepted=False,mutation_authorized=False,operational=False)

def _stage_lookup(n,step,p,result):
    """Bind actual immutable lookup/FTS/export evidence at every accepted stage."""
    c=trusted.chain
    stages=[]
    chosen=result["selected_adoption_binding"]
    for i,s in enumerate(result["stages"]):
        folder,h,pkt,approval=c.stage_documents(n,i,p)
        evidence=c.lookup_evidence(folder,h,pkt,approval,i)
        live=s["operation"]!="revoke"
        require(evidence["current"]["active"] is live and evidence["exact_lookup"]["target_present"] is live
                and evidence["fts"]["live_row_present"] is live
                and evidence["current"]["revision"]["sense_id"]==chosen["sense_id"]
                and evidence["current"]["revision"]["word"]==chosen["candidate"]["word"]
                and len(evidence["history"])==i+1,"joint actual stage lookup")
        stages.append(dict(step=i,operation=s["operation"],active=live,
                           candidate_db_sha256=s["candidate_db_sha256"],
                           lookup_history_export_sha256=evidence["validated_stdout_sha256"]))
    active=sum(s["active"] for s in stages)
    return dict(stages=stages,active_lookup_successes=active,active_lookup_checks=active,
                revoked_absence_checks=len(stages)-active,formal_overlay_measurement=False)

def verify(n,step,p,documents,external_pins,*,quality_bytes,quality_bundle_raw,quality_bundle_sha256,
           measurement_inputs,numeric_source_dir=None):
    """Run actual historical/trust validators, then the joint quality check."""
    sources()
    require(all(type(i) is int and all(selected.load(raw,external_pins[i][k]).get("mode")=="synthetic"
            for k,raw in docs.items()) for i,docs in documents.items()),"joint synthetic trust only")
    result=trusted.verify(n,step,p,documents,external_pins)
    require(result["mutation_authorized"] is False and result["synthetic"] is True,"joint nonoperational trust")
    # Source dir is fixed in CLI; API may supply an isolated verified public copy.
    output=_quality(result,quality_bytes=quality_bytes,quality_bundle_raw=quality_bundle_raw,
                    quality_bundle_sha256=quality_bundle_sha256,measurement_inputs=measurement_inputs,
                    numeric_source_dir=numeric_source_dir or ROOT/"tools")
    output["synthetic_lookup_diagnostics"]=_stage_lookup(n,step,p,result)
    output["selected_tip_active"]=result["historical_chain"]["current"]["active"]
    # Revalidate actual chain after all metadata checks to catch withdrawn or
    # changed predecessor evidence during this read.
    require(trusted.verify(n,step,p,documents,external_pins)==result,"joint chain changed during read")
    return output

def main(argv=None):
    """Single bounded canonical metadata bundle; no referenced paths opened."""
    import base64
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--bundle",type=Path,required=True,action=trusted.chain.Once)
    p.add_argument("--bundle-sha256",required=True,action=trusted.chain.Once)
    a=p.parse_args(argv)
    try:
        path=a.bundle.absolute()
        require(path.resolve()==path and path.is_file() and not path.is_symlink(),"joint metadata path")
        with path.open("rb") as f:raw=f.read(LIMIT+1)
        require(0<len(raw)<=LIMIT and selected.pin(a.bundle_sha256) and sha(raw)==a.bundle_sha256,"joint bundle pin")
        d=json.loads(raw.decode("utf8"),object_pairs_hook=selected.unique,parse_constant=selected.reject)
        selected.obj(d,"schema scope attempt step chain_pins trust_documents trust_pins quality_documents quality_bundle quality_bundle_sha256 measurement_inputs")
        require(type(d["schema"]) is int and d["schema"]==1 and d["scope"]==SCOPE and canon(d)==raw,"joint canonical bundle")
        require(type(d["step"]) is int and d["step"] in (0,1,2),"joint step")
        keys={str(i) for i in range(d["step"]+1)}
        require(set(d["trust_documents"])==set(d["trust_pins"])==keys,"joint stage census")
        def decode(v):
            require(type(v) is str,"joint base64 metadata")
            out=base64.b64decode(v,validate=True)
            require(base64.b64encode(out).decode("ascii")==v and 0<len(out)<=selected.LIMIT,"joint canonical base64")
            return out
        m=d["measurement_inputs"]
        selected.obj(m,"bundle_raw bundle_sha256 manifest_raw registry_raw baseline_raw plan_raw")
        mi={k:(decode(v) if k.endswith("_raw") else v) for k,v in m.items()}
        out=verify(d["attempt"],d["step"],d["chain_pins"],
                   {int(i):{k:decode(v) for k,v in x.items()} for i,x in d["trust_documents"].items()},
                   {int(i):x for i,x in d["trust_pins"].items()},
                   quality_bytes={k:decode(v) for k,v in d["quality_documents"].items()},
                   quality_bundle_raw=decode(d["quality_bundle"]),quality_bundle_sha256=d["quality_bundle_sha256"],
                   measurement_inputs=mi)
        with path.open("rb") as f:require(f.read(LIMIT+1)==raw,"joint bundle changed during read")
        print(json.dumps(out,sort_keys=True,allow_nan=False));return 0
    except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError,OverflowError,sqlite3.Error) as exc:
        print(json.dumps(dict(scope=SCOPE,metadata_consistent=False,mutation_authorized=False,
                              formal_gate=False,formal_g0_accepted=False,error=type(exc).__name__)))
        return 2

if __name__=="__main__":sys.exit(main())

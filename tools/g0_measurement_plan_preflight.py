"""Public metadata-only prospective measurement plan check, never admission.

No benchmark, model, query, gold, baseline payload or test commitment opening.
All numerical choices come from separately pinned declarations, not defaults.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
PINS={
    "tools/preregistration_preflight.py":("adddff21e0f45918c19bf6a1a1ccaa22c6d06a9b","3320e0c432f3b08bdd0dc2848346f7e92269acc7c93e905c89a1e4aea5e9ae6e"),
    "docs/EVALUATION_PROTOCOL.md":("ae45e8d7a15e2777f080ec990630d5af355e1236","17d2cd2ba10c8f6571d26e37f94d97598bce95a3a3a070cde05859d32f45b50e"),
    "docs/evidence/g0-performance-acceptance-contract-20261206.json":("e4be53c1983bb8d207344cfdb0475ee39f8b06c5","023a68d87164e8ccfba0e6d602e7797d9dcf1eed551f122847102b61b9995474"),
}
SCOPE="prospective measurement metadata only"
LIMIT=65536

def require(ok,why):
    if not ok:raise ValueError(why)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def canon(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def bounded(path):
    path=Path(path)
    require(path.is_file() and not path.is_symlink(),"regular metadata file required")
    with path.open("rb") as f:raw=f.read(LIMIT+1)
    require(0<len(raw)<=LIMIT,"metadata size")
    return raw

def source_contract():
    result={}
    for name,(blob,digest) in PINS.items():
        p=ROOT/name
        require(p.resolve()==p,"source path")
        raw=bounded(p).replace(b"\r\n",b"\n")
        require(sha(raw)==digest and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,
                "fixed source pin: "+name)
        result[name]=raw
    # Import only the exact public preregistration validator, after byte checks.
    import preregistration_preflight as pre
    require(Path(pre.__file__).resolve()==ROOT/"tools/preregistration_preflight.py","preregistration import")
    contract=json.loads(result["docs/evidence/g0-performance-acceptance-contract-20261206.json"])
    return pre,contract

def integer(v,low=0,high=10**9):
    require(type(v) is int and low<=v<=high,"integer range")

def load(pre,raw,expected):
    pre.digest(expected)
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and sha(raw)==expected,"external metadata pin")
    return pre.parse(raw)

def validate(*,bundle_raw,bundle_sha256,manifest_raw,registry_raw,baseline_raw,plan_raw):
    pre,contract=source_contract()
    b=load(pre,bundle_raw,bundle_sha256)
    pre.exact(b,{"schema","scope","evidence_kind","manifest_sha256","registry_sha256","baseline_sha256",
                 "plan_sha256","development_sha256","exposure_sha256","independent_registration_sha256"})
    pre.integer(b["schema"],1)
    require(b["scope"]==SCOPE and b["evidence_kind"] in ("synthetic","external-claim"),"bundle scope")
    for k in ("development_sha256","exposure_sha256","independent_registration_sha256"):pre.digest(b[k])
    m=load(pre,manifest_raw,b["manifest_sha256"])
    pre.validate(m,PINS["docs/EVALUATION_PROTOCOL.md"][1])
    pre.verify_anchor(manifest_raw,m,b["manifest_sha256"],b["development_sha256"],b["exposure_sha256"])
    reg=load(pre,registry_raw,b["registry_sha256"])
    require(type(reg) is dict and 1<=len(reg)<=64,"registry census")
    for arm,pin in reg.items():
        require(pre.REFERENCE.fullmatch(arm) is not None,"arm identity");pre.digest(pin)
    require(sha(canon(reg))==m["commitments"]["model_configuration_sha256"],"manifest registry binding")
    base=load(pre,baseline_raw,b["baseline_sha256"])
    pre.exact(base,{"schema","scope","evidence_kind","development_sha256","registry_sha256","dev_strata","arms"})
    pre.integer(base["schema"],1)
    require(base["scope"]=="development baseline claim only" and base["evidence_kind"]==b["evidence_kind"]
            and base["development_sha256"]==b["development_sha256"] and base["registry_sha256"]==b["registry_sha256"],
            "baseline scope/binding")
    pre.exact(base["dev_strata"],pre.STRATA)
    for v in base["dev_strata"].values():pre.integer(v,16)
    pre.exact(base["arms"],set(reg))
    for arm,row in base["arms"].items():
        pre.exact(row,{"configuration_sha256","result_sha256","environment_sha256","status"})
        require(row["configuration_sha256"]==reg[arm] and row["status"]=="completed-dev-claim","baseline arm")
        pre.digest(row["result_sha256"]);pre.digest(row["environment_sha256"])
    p=load(pre,plan_raw,b["plan_sha256"])
    pre.exact(p,{"schema","scope","evidence_kind","manifest_sha256","registry_sha256","baseline_sha256",
                 "independent_registration_sha256","seed","bootstrap_resamples","query_batch_size","test_query_count",
                 "query_order_sha256","cold_starts","cold_includes_process_start","cold_includes_model_load",
                 "warm_passes","warmup_policy_sha256","index_build_repetitions","index_update_repetitions","arms",
                 "quality_gates","timed_stages","separate_measurements","reported_statistics","environment_fields"})
    pre.integer(p["schema"],1)
    require(p["scope"]==SCOPE and p["evidence_kind"]==b["evidence_kind"],"plan scope")
    for k in ("manifest_sha256","registry_sha256","baseline_sha256","independent_registration_sha256"):
        require(p[k]==b[k],"plan external binding")
    require(type(p["seed"]) is int and p["seed"]==m["seed"],"preregistered seed")
    pre.integer(p["bootstrap_resamples"],10000);pre.integer(p["query_batch_size"],1);pre.integer(p["warm_passes"],3)
    integer(p["test_query_count"],144);integer(p["cold_starts"],20)
    require(p["cold_includes_process_start"] is True and p["cold_includes_model_load"] is True,"cold scope")
    for k in ("query_order_sha256","warmup_policy_sha256"):pre.digest(p[k])
    for k in ("index_build_repetitions","index_update_repetitions"):integer(p[k],1)
    mp=contract["performance_measurement_protocol"]
    for k in ("timed_stages","separate_measurements","reported_statistics","environment_fields"):
        require(p[k]==mp[k],"fixed measurement census: "+k)
    require(canon(p["quality_gates"])==canon(contract["quality_gates"]),"fixed quality gates")
    pre.exact(p["arms"],set(reg))
    limits=set(contract["performance_thresholds"])-{"status","reason"}
    for arm,row in p["arms"].items():
        pre.exact(row,{"configuration_sha256","baseline_result_sha256","environment_sha256","budgets"})
        require(row["configuration_sha256"]==reg[arm] and row["baseline_result_sha256"]==base["arms"][arm]["result_sha256"]
                and row["environment_sha256"]==base["arms"][arm]["environment_sha256"],"arm baseline binding")
        pre.exact(row["budgets"],limits)
        for key,v in row["budgets"].items():
            if key.endswith("_bytes_max"):integer(v,0 if key=="peak_vram_bytes_max" else 1,2**63-1)
            else:require(type(v) in (int,float) and 0<v<=86400 and math.isfinite(v),"latency budget")
        require(row["budgets"]["latency_p50_seconds_max"]<=row["budgets"]["latency_p95_seconds_max"],"quantile budget order")
    return {"metadata_consistent":True,"evidence_kind":b["evidence_kind"],"arm_count":len(reg),
            "manifest_sha256":b["manifest_sha256"],"plan_sha256":b["plan_sha256"],
            "declared_cold_samples":p["cold_starts"],"declared_warm_samples":3*p["test_query_count"],
            "source_pins_verified":len(PINS),"baseline_payload_verified":False,
            "registration_authenticated":False,"query_order_verified":False,"budgets_approved":False,
            "formal_performance_measurements":0,"test_data_accessed":False,"gold_set_count":0,
            "freeze":False,"freeze_allowed":False,"formal_gate":False,"formal_g0_accepted":False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--check-source-pins",action="store_true")
    for k in ("bundle","manifest","registry","baseline","plan"):p.add_argument("--"+k,type=Path)
    p.add_argument("--bundle-sha256")
    a=p.parse_args(argv)
    try:
        paths=[getattr(a,k) for k in ("bundle","manifest","registry","baseline","plan")]
        if a.check_source_pins:
            require(all(x is None for x in paths) and a.bundle_sha256 is None,"source mode only")
            source_contract();r={"source_pins_verified":len(PINS),"freeze_allowed":False,"formal_g0_accepted":False}
        else:
            require(all(x is not None for x in paths) and a.bundle_sha256 is not None,"all metadata pins required")
            require(len({x.resolve() for x in paths})==5,"distinct metadata files required")
            r=validate(bundle_sha256=a.bundle_sha256,**{k+"_raw":bounded(x) for k,x in zip(("bundle","manifest","registry","baseline","plan"),paths)})
        print(json.dumps(r,sort_keys=True,allow_nan=False));return 0
    except (ValueError,OSError,TypeError,KeyError,RecursionError,OverflowError) as exc:
        print(json.dumps({"metadata_consistent":False,"freeze_allowed":False,"formal_g0_accepted":False,"error":type(exc).__name__}),file=sys.stderr)
        return 2

if __name__=="__main__":sys.exit(main())

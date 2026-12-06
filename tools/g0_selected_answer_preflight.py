"""Single public synthetic novel-answer preflight; no private observations.
Pins bind claims, not expert identity, correctness, or formal acceptance.
"""
import hashlib
import json
from pathlib import Path
import re
import sys
import types

BASE="9510a8b8310b96078edb330856ac6272ad850722"
PINS={
 "custodian_observation_reference":("9b630202a72909c171a50a3678e59a73206543fd","22136141e2e4dc9625967ebea511c0a257695ac42de6f8a38e009404df3a9302"),
 "custodian_result_builder":("01538e8c2748e842926bb9a8bac9807479fd19c2","75d084af61df7e92abb6363dab2285605c851cf23286ca50fb3d6cc98779bcb8"),
 "public_evaluation_result":("78860d30609546d4a5d1b295903fd36131a20384","5c41c50a09443d4acdc14caaa61096fa882946e8c81c87540c262bddd33b3ea7"),
 "preregistration_preflight":("adddff21e0f45918c19bf6a1a1ccaa22c6d06a9b","3320e0c432f3b08bdd0dc2848346f7e92269acc7c93e905c89a1e4aea5e9ae6e"),
 "custodian_aggregate_reference":("cb9276281171bf5d547778519d2e895866879d3d","14820414abe71e6e061bf550fa514876bb5e66db034a787f284609905fda849a"),
 "grouped_metric_reference":("4c4186b1eee6034f170a41265da6f046d1e56f95","efd2e1ddc9eb0559e69281dffa6035004382f7ff1027f0e2637573abfa286da5"),
}
ORDER=("preregistration_preflight","grouped_metric_reference","public_evaluation_result",
       "custodian_aggregate_reference","custodian_result_builder","custodian_observation_reference")
ROLES=("observation","eligibility","selection","semantic","place")
LIMIT=65536

def require(ok,why):
    if not ok: raise ValueError(why)

def sha(b): return hashlib.sha256(b).hexdigest()

def pin(v):
    return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None and v!="0"*64

def ident(v):
    return type(v) is str and re.fullmatch(r"fixture-[a-z0-9-]{1,64}",v) is not None

def obj(d,keys):
    require(type(d) is dict and set(d)==set(keys.split()),"schema")

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate key")
        d[k]=v
    return d

def reject(_): raise ValueError("nonfinite")

def load(raw,h):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(h) and sha(raw)==h,"external bytes pin")
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject)

def numeric_validator(source_dir):
    """Load exact public bytes in memory; no stale module reuse or pycache writes.
    Caller supplies an isolated directory containing only the six public files.
    Single-threaded synthetic test use only: temporary sys.modules bindings
    are not a concurrent application import mechanism.
    """
    root=Path(source_dir).absolute()
    require(root.resolve(strict=True)==root and not root.is_symlink(),"source directory")
    sources={}
    for name,(blob,h) in PINS.items():
        path=root/(name+".py")
        require(path.resolve(strict=True)==path and path.is_file() and not path.is_symlink(),"source path")
        with path.open("rb") as f: raw=f.read(LIMIT+1)
        require(len(raw)<=LIMIT and sha(raw)==h and hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,"public source pin")
        sources[name]=(raw,str(path))
    prior={n:sys.modules.get(n) for n in ORDER}
    try:
        for n in ORDER:
            raw,path=sources[n]
            m=types.ModuleType(n);m.__file__=path
            sys.modules[n]=m
            exec(compile(raw,path,"exec"),m.__dict__)
        return sys.modules[ORDER[-1]].query_stats
    finally:
        for n,m in prior.items():
            if m is None: sys.modules.pop(n,None)
            else: sys.modules[n]=m

def validate(*, evidence_bytes, external_pins, source_dir):
    """Only public synthetic stratum-5 novel observations, one query.
    External pins must originate outside this call; not generated from its claims.
    No candidate text or payload is accepted. Place rubric required (1..5 items).
    """
    require(type(evidence_bytes) is dict and type(external_pins) is dict
            and set(evidence_bytes)==set(external_pins)==set(ROLES),"evidence census")
    require(all(pin(h) for h in external_pins.values()) and len(set(external_pins.values()))==5,"distinct external pins")
    d={k:load(evidence_bytes[k],external_pins[k]) for k in ROLES}
    for k,v in d.items():
        require(type(v) is dict and v.get("schema")==1 and type(v.get("schema")) is int
                and v.get("kind")=="public-synthetic" and ident(v.get("query_id")),"synthetic scope")
    q=d["observation"]["query_id"]
    require(all(v["query_id"]==q for v in d.values()),"query binding")
    o,e,s,m,p=(d[k] for k in ROLES)
    obj(o,"schema kind query_id stratum observation candidate_identities")
    obj(e,"schema kind query_id stratum eligibility")
    require(o["stratum"]==e["stratum"]=="5","stratum")
    obs=o["observation"]; elig=e["eligibility"]
    require(type(obs) is dict and obs.get("outcome")=="novel" and type(obs.get("appropriate")) is int and obs["appropriate"] in (0,1),"complete novel judgment")
    require(type(elig) is dict and type(elig.get("place_items")) is int and 1<=elig["place_items"]<=5,"place eligibility")
    cs=o["candidate_identities"]
    require(type(cs) is list and 1<=len(cs)<=64 and type(obs.get("candidates")) is list and len(cs)==len(obs["candidates"]),"candidate census")
    by_id={}; hashes=set()
    for i,c in enumerate(cs):
        obj(c,"candidate_id candidate_sha256")
        k,h=c["candidate_id"],c["candidate_sha256"]
        require(ident(k) and pin(h) and k not in by_id and h not in hashes,"duplicate/invalid candidate")
        by_id[k]=i;hashes.add(h)
    common="schema kind query_id observation_sha256 eligibility_sha256 candidate_id candidate_sha256 claimant"
    obj(s,common+" ordered_candidates")
    obj(m,common+" meaning morphology unknown_rafsi")
    obj(p,common+" query_valid items")
    require(all(ident(v["claimant"]) for v in (s,m,p)) and len({v["claimant"] for v in (s,m,p)})==3,"distinct claimant labels")
    for v in (s,m,p):
        require(v["observation_sha256"]==external_pins["observation"] and v["eligibility_sha256"]==external_pins["eligibility"],"claim observation/eligibility binding")
    require(s["ordered_candidates"]==cs,"candidate order binding")
    k=s["candidate_id"]
    require(type(k) is str and k in by_id,"unknown selected candidate")
    i=by_id[k]; h=cs[i]["candidate_sha256"]
    require(all(v["candidate_id"]==k and v["candidate_sha256"]==h for v in (s,m,p)),"selected candidate binding")
    judgment={k:m[k] for k in ("meaning","morphology","unknown_rafsi")}
    require(all(type(v) is int and v in (0,1) for v in judgment.values()),"missing semantic judgment")
    require(judgment==obs["candidates"][i],"selected semantic mismatch")
    rubric={"query_valid":p["query_valid"],"items":p["items"]}
    require(type(rubric["query_valid"]) is int and rubric["query_valid"] in (0,1)
            and type(rubric["items"]) is list and len(rubric["items"])==elig["place_items"]
            and all(type(v) is int and v in (0,1) for v in rubric["items"]),"missing place judgment")
    require(rubric==obs.get("place"),"selected place mismatch")
    # Invoke the original numeric validator; do not duplicate its group rules.
    numeric_validator(source_dir)("5",elig,obs)
    if obs["appropriate"]==1:
        require(judgment==dict(meaning=1,morphology=0,unknown_rafsi=0)
                and rubric["query_valid"]==1 and all(rubric["items"]),"selected answer lacks valid joint evidence")
    return {"metadata_consistent":True,"evidence_kind":"public-synthetic",
            "candidate_count":len(cs),"selected_joint_claims_consistent":True,"public_source_pins_verified":len(PINS),
            "actual_expert_judgment_authenticated":False,"semantic_correctness_verified":False,
            "candidate_payload_verified":False,"formal_quality_verified":False,
            "test_data_accessed":False,"gold_set_count":0,"freeze_allowed":False,
            "formal_gate_pass":False,"formal_g0_accepted":False}


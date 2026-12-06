"""Versioned resolve-only successor to v1 inspect for explicit nonexact dismissals.

Uses the exact v1 inspect verifier, read-only Q replay, separate admission and
receipt namespace. Never adopts or publishes. Operational use requires the
same independent resources/rights authorization as v1; no authorization is
created by this program. No model invocation, new embeddings or evaluation.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys

import product_user_query as v1
import product_user_query_dismissal_v2 as policy

raw=v1.raw
w=v1.w
b=v1.b
o=v1.o
u=v1.u
require=v1.require
equal=v1.equal
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/".local-user-query-dismissal-v2"
SCOPE="current-Q nonexact dismissal resolve v2; non-LLM; no adoption"
FLAGS=dict(v1.FLAGS, adoption_eligible=False, auto_published=False)
STAGES=("baseline","replay")
V1_FIXED={"product_user_query.py":"8d65d8b8d985f033740450f0870f2dfc981b337aa94694ea480822c214f5cad3",
          "product_user_query.sh":"1eeda5fff63e35857189329d346139c78dea2ef6c5d48d1f6e428a9cffc20c44"}
POLICY_FIXED="a113216f750d905cd6a4d896aef9d0c859c606133d8b294df1b35f73997808a3"
NEW=("product_user_query_dismissal_v2.py","product_user_query_resolve_v2.py","product_user_query_resolve_v2.sh")
PINS={"request_sha256","r_build_sha256","baseline_evidence_sha256","selection_sha256"}


def folder(n):
    v1.attempt_ok(n)
    return BASE/("resolve-v"+str(n))


def selection_path(n):
    v1.attempt_ok(n)
    return BASE/("selection-v"+str(n)+".json")


def pins_ok(n,p):
    v1.attempt_ok(n)
    v1.pins_ok("resolve",p)


def sources():
    require(ROOT==v1.ROOT and Path(v1.__file__).resolve()==ROOT/"tools/product_user_query.py"
            and Path(policy.__file__).resolve()==ROOT/"tools/product_user_query_dismissal_v2.py"
            and Path(__file__).resolve()==ROOT/"tools/product_user_query_resolve_v2.py","v2_source_root")
    old=v1.sources()
    require(all(old.get(k)==h for k,h in V1_FIXED.items()),"v2_fixed_v1_source")
    new={n:b.digest(b.safe_under(ROOT,"tools/"+n),2**20) for n in NEW}
    require(new[NEW[0]]==POLICY_FIXED,"v2_fixed_dismissal_policy")
    return dict(old,**new)


def fixed(n,p):
    pins_ok(n,p)
    src=sources()
    f=v1.fixed(n,p["request_sha256"],p["r_build_sha256"])
    require(equal(f["source_sha256"],{k:v for k,v in src.items() if k not in NEW})
            and sources()==src,"v2_fixed_inputs")
    return dict(v1_inputs=f,source_sha256=src)


def reviewed(n,p,f):
    old={k:p[k] for k in ("request_sha256","r_build_sha256")}
    prior=v1.verify_completed(n,"inspect",old,p["baseline_evidence_sha256"])
    require(prior["scope"]==v1.SCOPE and prior["approval"] is False
            and prior["fallback"] is False and prior["explicit_selection"] is False
            and prior["evidence_sha256"]==p["baseline_evidence_sha256"]
            and equal(prior["inputs"],f["v1_inputs"]),"v2_v1_inspect_required")
    path=v1.stage_paths(v1.folder(n,"inspect"),"baseline")[0]
    data=raw.raw_file(path,expected=prior["baseline_sha256"])
    require(equal(v1.baseline_value(raw.ls.strict_json(data),f["v1_inputs"]["request"]),prior["result"]),
            "v2_reviewed_baseline")
    return data


def dismissal(n,p,old,fresh):
    data=raw.raw_file(selection_path(n),expected=p["selection_sha256"])
    return policy.prepare(data,reviewed_baseline_raw=old,fresh_baseline_raw=fresh,
        request_sha256=p["request_sha256"],baseline_evidence_sha256=p["baseline_evidence_sha256"],
        selection_sha256=p["selection_sha256"])


def inputs(n,p):
    f=fixed(n,p)
    old=reviewed(n,p,f)
    # Preflight only. The actual fresh capture is independently checked in
    # child before replay and again by the complete receipt verifier.
    draft=dismissal(n,p,old,old)
    require(equal(fixed(n,p),f),"v2_preflight_changed")
    return f,draft,old


# Exact v1 replay schema/provenance checks, with a distinct v2 outcome:
# mixed nonexact compose must retain existing evidence and remain ambiguous.
def resolved_value(value,q,baseline,decision,morphology):
    req=v1.envelope(value,q)
    require(value.get("index_status")==baseline.get("index_status") and equal(req,baseline["request"])
        and value["request_sha256"]==baseline["request_sha256"],"user_replay_request_changed")
    rr=value["result"];sel=decision["selection"]
    require(isinstance(rr,dict) and set(rr)==raw.REPLAY_FIELDS and rr["model_status"]=="untrusted_decision_validated"
        and rr["approval_status"]=="unapproved" and all(rr[k]=="unknown" for k in ("semantic_status","place_status","syntax_status"))
        and rr["morphology_scope"]==raw.MORPH_SCOPE and rr["gismu_sha256"]==morphology[0] and rr["rafsi_sha256"]==morphology[1]
        and rr["proposed_place_evidence"]==[],"user_replay_unvalidated")
    for key,field in (("model_requested_decision","decision"),("proposed_relation","relation"),("proposed_definition","definition"),
                      ("proposed_places","places"),("proposed_examples","examples"),("uncertainty","uncertainty")):
        require(equal(rr[key],sel[field]),"user_replay_selection")
    require(equal(rr["existing_candidates"],baseline["result"]["existing_candidates"]),"user_existing_changed")
    for name,allowed,ids in (("selected_existing",req["existing"],sel["existing_ids"]),("component_evidence",req["roots"],sel["component_ids"])):
        by={v["id"]:v for v in allowed}
        raw.candidate_evidence(rr[name],[by[i] for i in ids])
    by={v["candidate_id"]:v for v in rr["existing_candidates"]}
    require(all(equal(v,by[v["candidate_id"]]) for v in rr["selected_existing"]),"user_selected_provenance")
    mode=sel["decision"];new=rr["new_candidates"];words=[v["row"]["word"] for v in rr["component_evidence"]]
    require(isinstance(new,list) and len(new)<=12 and (mode=="compose" or not new),"user_candidate_census")
    for item in new:
        require(isinstance(item,dict) and set(item)=={"word","components","rafsi","score"}
            and isinstance(item["word"],str) and re.fullmatch(r"[a-z']{1,30}",item["word"]) is not None
            and equal(item["components"],words) and isinstance(item["rafsi"],list) and len(item["rafsi"])==len(words)
            and all(isinstance(v,str) and re.fullmatch(r"[a-z']{3,5}",v) for v in item["rafsi"])
            and type(item["score"]) is int,"user_candidate_binding")
    require(len({v["word"] for v in new})==len(new),"user_duplicate_candidate")
    drafts=([raw.grounded_draft(v["row"],v["row"]["word"],False) for v in rr["selected_existing"]]
        if mode=="existing" else [raw.grounded_draft(rr["component_evidence"][-1]["row"],v["word"],True) for v in new]
        if mode=="compose" else [])
    require(mode=="compose" and bool(req["existing"]) and bool(new), "v2_nonempty_compose_required")
    require(not {v["word"] for v in new}.intersection(v["row"]["word"] for v in req["existing"]), "v2_existing_word_collision")
    outcome="ambiguous"
    require(rr["outcome"]==outcome and equal(rr["grounded_detail_drafts"],drafts)
        and rr["reason"]==(raw.COMPOSE_REASON if mode=="compose" else raw.MODEL_REASON),"user_outcome_binding")
    return value


def outer_command(n,ap):
    return ["wsl.exe","-d","Ubuntu","--","bash",raw.FIXED_ROOT+"/tools/product_user_query_resolve_v2.sh",str(n),ap]


def admitted(a,n,p):
    pins_ok(n,p)
    require(set(a)=={"scope","attempt","pins","host","disk_free_bytes","inputs","dismissal"}
        and a["scope"]==SCOPE and type(a["attempt"]) is int and a["attempt"]==n
        and equal(a["pins"],p) and v1.host_gate(a["host"],a["disk_free_bytes"],True),"v2_admission")


def command(n,d,q,stage):
    arg="--baseline" if stage=="baseline" else raw.native_path(raw.relative(d)+"/decision.json")
    return v1.command(n,q,arg)


def core(d,c,n,p,f,draft,old):
    require(set(c["processes"])==set(STAGES),"v2_stage_census")
    q=f["v1_inputs"]["request"]
    values={}
    for stage in STAGES:
        sd=d/stage
        raw.checked(sd,True)
        require({v.name for v in sd.iterdir()}=={"baseline-stdout.bin","baseline-stderr.bin"},"v2_stage_files")
        out,err=v1.stage_paths(d,stage)
        data=raw.raw_file(out)
        stderr=raw.raw_file(err)
        w.process_receipt(c["processes"][stage],command(n,d,q,stage),data,stderr,30)
        values[stage]=data
    initial=v1.baseline_value(raw.ls.strict_json(values["baseline"]),q)
    require(equal(dismissal(n,p,old,values["baseline"]),draft),"v2_fresh_dismissal_changed")
    decision=raw.raw_file(d/"decision.json")
    require(decision==u.canonical(draft["decision"]),"v2_decision_changed")
    v=f["v1_inputs"]
    result=resolved_value(raw.ls.strict_json(values["replay"]),q,initial,draft["decision"],
                          (v["gismu_sha256"],v["rafsi_sha256"]))
    # Preserve exact full candidate evidence; no mutation or approval.
    for stage,data in values.items():
        out,err=v1.stage_paths(d,stage)
        raw.raw_file(out,expected=raw.sha(data))
        raw.raw_file(err,expected=raw.sha(b""))
    raw.raw_file(d/"decision.json",expected=raw.sha(decision))
    return dict(result=result,baseline_sha256=raw.sha(values["baseline"]),
                replay_sha256=raw.sha(values["replay"]),decision_sha256=raw.sha(decision),
                dismissal=draft)


def child(n,parent,ap):
    require(sys.platform=="linux" and str(ROOT)==raw.FIXED_ROOT and raw.hash_ok(ap),"v2_native_required")
    d=folder(n)
    raw.checked(d,True)
    names={v.name for v in d.iterdir()}
    require({"admission.json"}<=names<={"admission.json","outer-stdout.bin","outer-stderr.bin"},"v2_attempt_used")
    a=v1.read(d/"admission.json",ap)
    p=a["pins"]
    c=dict(FLAGS,scope=SCOPE,attempt=n,admission_sha256=ap,complete=False,processes={})
    try:
        c.update(namespace=o.wh.namespace(parent),route_probe=o.m.route_probe())
        o.validate_network(c)
        admitted(a,n,p)
        o.sample(d,c,"prerequisites",disk=4*o.GIB)
        f,draft,old=inputs(n,p)
        require(equal(f,a["inputs"]) and equal(draft,a["dismissal"]),"v2_admission_changed")
        env=o.env_for(d)
        v1.write(d/"decision.json",draft["decision"])
        for stage in STAGES:
            o.sample(d,c,stage)
            require(equal(fixed(n,p),f),"v2_pre_stage_changed")
            if stage=="replay":
                fresh=raw.raw_file(v1.stage_paths(d,"baseline")[0])
                stderr=raw.raw_file(v1.stage_paths(d,"baseline")[1])
                w.process_receipt(c["processes"]["baseline"],command(n,d,f["v1_inputs"]["request"],"baseline"),fresh,stderr,30)
                v1.baseline_value(raw.ls.strict_json(fresh),f["v1_inputs"]["request"])
                require(equal(dismissal(n,p,old,fresh),draft)
                        and raw.raw_file(d/"decision.json")==u.canonical(draft["decision"]),"v2_pre_replay_binding")
            sd=d/stage
            sd.mkdir()
            c["processes"][stage]=raw._capture(sd,"baseline",command(n,d,f["v1_inputs"]["request"],stage),env,ROOT,30,native=True)
            raw.success_process(c["processes"][stage])
            require(equal(fixed(n,p),f),"v2_post_stage_changed")
        o.sample(d,c,"post")
        f2,d2,old2=inputs(n,p)
        require(equal(f2,f) and equal(d2,draft) and old2==old
                and equal(o.wh.namespace(parent),c["namespace"]) and equal(o.m.route_probe(),c["route_probe"]),"v2_post_inputs")
        core(d,c,n,p,f,draft,old)
        v1.read(d/"admission.json",ap)
        c["complete"]=True
    except Exception as exc:
        c.update(complete=False,failure=type(exc).__name__)
    ch=v1.write(d/"child.json",c)
    print(json.dumps(dict(child_sha256=ch,complete=c["complete"]),sort_keys=True))
    return 0 if c["complete"] else 2


def validate(n,p,h):
    pins_ok(n,p)
    d=folder(n)
    raw.checked(d,True)
    expected={"admission.json","child.json","outer-stdout.bin","outer-stderr.bin","home","tmp","decision.json",*STAGES}
    require({v.name for v in d.iterdir()} in (expected,expected|{"evidence.json"}),"v2_output_census")
    for name in ("home","tmp"):
        raw.checked(d/name,True)
    require(set(h)==set(FLAGS)|{"scope","attempt","pins","complete","admission_sha256","child_sha256","outer_process",
        "post_host","post_disk_free_bytes"} and h["scope"]==SCOPE and type(h["attempt"]) is int and h["attempt"]==n
        and equal(h["pins"],p) and h["complete"] is True and v1.host_gate(h["post_host"],h["post_disk_free_bytes"]),"v2_host_receipt")
    w.v.s.strict_flags(h,FLAGS)
    a=v1.read(d/"admission.json",h["admission_sha256"])
    admitted(a,n,p)
    c=v1.read(d/"child.json",h["child_sha256"])
    require(set(c)==set(FLAGS)|{"scope","attempt","admission_sha256","complete","processes","namespace","route_probe","wsl_stages"}
        and c["scope"]==SCOPE and type(c["attempt"]) is int and c["attempt"]==n
        and c["complete"] is True and c["admission_sha256"]==h["admission_sha256"],"v2_child_receipt")
    w.v.s.strict_flags(c,FLAGS)
    o.validate_network(c)
    o.validate_stages(c,("prerequisites",*STAGES,"post"))
    require(c["wsl_stages"]["prerequisites"]["disk_free_bytes"]>=4*o.GIB,"v2_initial_disk")
    stdout=raw.raw_file(d/"outer-stdout.bin")
    stderr=raw.raw_file(d/"outer-stderr.bin")
    w.process_receipt(h["outer_process"],outer_command(n,h["admission_sha256"]),stdout,stderr,980)
    require(stdout==c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+
            u.canonical(dict(child_sha256=h["child_sha256"],complete=True)),"v2_outer_binding")
    f,draft,old=inputs(n,p)
    require(equal(f,a["inputs"]) and equal(draft,a["dismissal"]),"v2_admitted_inputs")
    result=core(d,c,n,p,f,draft,old)
    f2,d2,old2=inputs(n,p)
    require(equal(f2,f) and equal(d2,draft) and old2==old,"v2_final_inputs")
    for stage in STAGES:
        sd=d/stage
        raw.checked(sd,True)
        require({v.name for v in sd.iterdir()}=={"baseline-stdout.bin","baseline-stderr.bin"},"v2_final_stage_census")
        out,err=v1.stage_paths(d,stage)
        raw.raw_file(out,expected=result[stage+"_sha256"])
        raw.raw_file(err,expected=raw.sha(b""))
    raw.raw_file(d/"decision.json",expected=result["decision_sha256"])
    v1.read(d/"admission.json",h["admission_sha256"])
    v1.read(d/"child.json",h["child_sha256"])
    raw.raw_file(d/"outer-stdout.bin",expected=raw.sha(stdout))
    raw.raw_file(d/"outer-stderr.bin",expected=raw.sha(stderr))
    require({v.name for v in d.iterdir()} in (expected,expected|{"evidence.json"}),"v2_post_census")
    return dict(FLAGS,scope=SCOPE,attempt=n,pins=p,inputs=f,explicit_dismissal=True,
                fallback=False,**result)


def verify_completed(n,p,pin):
    """Read-only; caller must independently admit current resources/rights."""
    require(raw.hash_ok(pin),"v2_evidence_pin")
    d=folder(n)
    h=v1.read(d/"evidence.json",pin)
    result=validate(n,p,h)
    v1.read(d/"evidence.json",pin)
    return dict(result,evidence_sha256=pin)


def host(n,p):
    require(os.name=="nt","v2_windows_host")
    pins_ok(n,p)
    d=folder(n)
    BASE.mkdir(exist_ok=True)
    raw.checked(BASE,True)
    d.mkdir()
    h=dict(FLAGS,scope=SCOPE,attempt=n,pins=p,complete=False)
    try:
        from openvino_reference import resource_gate
        g=resource_gate()
        disk=shutil.disk_usage(d).free
        require(v1.host_gate(g,disk,True),"v2_host_gate")
        f,draft,_=inputs(n,p)
        a=dict(scope=SCOPE,attempt=n,pins=p,host=g,disk_free_bytes=disk,inputs=f,dismissal=draft)
        admitted(a,n,p)
        ap=v1.write(d/"admission.json",a)
        h["admission_sha256"]=ap
        h["outer_process"]=raw._capture(d,"outer",outer_command(n,ap),None,ROOT,980)
        raw.success_process(h["outer_process"])
        g2=resource_gate()
        disk2=shutil.disk_usage(d).free
        require(v1.host_gate(g2,disk2),"v2_post_host_gate")
        h.update(post_host=g2,post_disk_free_bytes=disk2,child_sha256=raw.sha(raw.raw_file(d/"child.json")),complete=True)
        validate(n,p,h)
    except Exception as exc:
        h.update(complete=False,failure=type(exc).__name__)
    pin=v1.write(d/"evidence.json",h)
    print(json.dumps(dict(complete=h["complete"],evidence_sha256=pin,approval=False,adoption_eligible=False)))
    return 0 if h["complete"] else 2


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--resolve",action="store_true")
    mode.add_argument("--child",nargs=3)
    parser.add_argument("--attempt",type=int)
    for k in sorted(PINS):
        parser.add_argument("--"+k.replace("_","-"))
    args=parser.parse_args()
    if args.child:
        sys.exit(child(int(args.child[0]),*args.child[1:]))
    sys.exit(host(args.attempt,{k:getattr(args,k) for k in PINS}))

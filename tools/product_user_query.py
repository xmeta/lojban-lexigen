"""User-directed current-Q analysis, separate from the fixed W experiment.

No model, acquisition, registration, or evaluation. Explicit user input and
selection are local files; hashes bind contents, not the identity of a person.
Run only after independent resource recovery and applicable local-use rights.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
import io

import product_native_decision_replay as w
import native_product_lookup_measure as r

raw=w.raw;b=w.b;o=w.o;u=w.v.u
ROOT=w.ROOT;BASE=ROOT/".local-user-query"
SCOPE="current-Q explicit user query v1; non-LLM; no adoption"
FLAGS=dict(new_model_inference=False,external_llm_calls=0,formal_quality_gate=False,
    formal_performance_gate=False,formal_offline_gate=False,approval=False,
    formal_release_gate=False,freeze_allowed=False,evaluation_credit=False,
    external_input_identity_verified=False,external_rights_authenticity_verified=False)
G=".local-source-audit/gismu.txt";R=".local-source-audit/rafsi.txt"
DB=raw.old.DB
CAP=512*2**20
require=w.require;equal=raw.equal
FIXED_FIELDS={"query","hints","retrieval","index_sha256","embedding_sha256"}
SELECTION_FIELDS={"scope","request_sha256","baseline_evidence_sha256","baseline_request_sha256",
                  "mode","ids","relation","definition"}
STAGES={"inspect":("baseline",),"resolve":("baseline","replay")}


def attempt_ok(n):
    require(type(n) is int and 1<=n<=999,"user_attempt")


def folder(n,mode):
    attempt_ok(n);require(mode in STAGES,"user_mode")
    return BASE/(mode+"-v"+str(n))


def request_path(n):
    attempt_ok(n);return BASE/("request-v"+str(n)+".json")


def selection_path(n):
    attempt_ok(n);return BASE/("selection-v"+str(n)+".json")


def input_path(n,name):
    attempt_ok(n);require(name in ("index.sqlite","embedding.json"),"user_input_name")
    return BASE/("input-v"+str(n))/name


def read(path,pin):
    return u.json_file(path.parent,path.name,pin)[0]


def write(path,doc):
    return o.bootstrap.write_new(path,doc)


def valid_text(v,empty=False):
    return isinstance(v,str) and (empty or bool(v.strip())) and "\0" not in v and len(v.encode("utf-8"))<=4096


def request(doc):
    require(isinstance(doc,dict) and set(doc)==FIXED_FIELDS and valid_text(doc["query"])
        and isinstance(doc["hints"],list) and len(doc["hints"])<=6 and all(valid_text(x) for x in doc["hints"]),
        "user_request")
    require(doc["retrieval"] in ("lexical","hybrid"),"user_retrieval")
    if doc["retrieval"]=="lexical":
        require(doc["index_sha256"] is None and doc["embedding_sha256"] is None,"lexical_has_index")
    else:
        require(raw.hash_ok(doc["index_sha256"]) and raw.hash_ok(doc["embedding_sha256"]),"external_index_pins")
    return doc


def no_sidecars(path):
    raw.checked(path)
    require(all(not Path(str(path)+s).exists() and not Path(str(path)+s).is_symlink()
        for s in ("-wal","-shm","-journal")),"user_sidecar")


def sources():
    names=("product_user_query.py","product_user_query.sh","native_worker_raw.py",
        "product_native_decision_replay.py","native_product_lookup_measure.py",
        "native_product_build.py","native_product_build.sh","local_semantic.py")
    actual={n:b.digest(b.safe_under(ROOT,"tools/"+n),2**20) for n in names}
    fixed={"native_worker_raw.py":"d6065e540f68e1fcf9e8b4437c9ca63335d1d52970757674e4fd0f8d4afa1933",
        "product_native_decision_replay.py":"daa9936fe88bbc318343c7cf852796f64fe2ded065dbee4f8b409073539669c0",
        "local_semantic.py":"3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1"}
    require(all(actual[k]==v for k,v in fixed.items()),"user_fixed_runner_source")
    return actual


def fixed(n,request_pin,build_pin):
    """Only after resource admission; no evaluation assets or model payloads."""
    require(raw.hash_ok(request_pin) and raw.hash_ok(build_pin),"user_external_pins")
    src=sources();q=request(read(request_path(n),request_pin))
    build=r.verified_build(build_pin)
    require(build["elf_path"]==w.Q_PATH and build["q_manifest_sha256"]==b.Q_SHA,"user_Q_build")
    db=ROOT/DB;no_sidecars(db)
    for name in (DB,G,R):
        require(b.digest(b.safe_under(ROOT,name),CAP)==raw.old.PINS[name],"user_fixed_input")
    if q["retrieval"]=="hybrid":
        no_sidecars(input_path(n,"index.sqlite"))
        require(b.digest(input_path(n,"index.sqlite"),CAP)==q["index_sha256"]
            and b.digest(input_path(n,"embedding.json"),raw.CAP)==q["embedding_sha256"],"user_index_pin")
    no_sidecars(db)
    require(equal(read(request_path(n),request_pin),q) and sources()==src,"user_input_changed")
    return dict(request=q,request_sha256=request_pin,build=build,source_sha256=src,
        db_sha256=raw.old.PINS[DB],gismu_sha256=raw.old.PINS[G],rafsi_sha256=raw.old.PINS[R])


def command(n,q,decision="--baseline"):
    base=[raw.native_path(w.Q_PATH),"analyze","file:"+raw.native_path(DB)+"?mode=ro&immutable=1",
        raw.native_path(G),raw.native_path(R),q["query"]]
    if q["retrieval"]=="hybrid":
        base[1]="analyze-index"
        base.extend(raw.native_path(raw.relative(input_path(n,name))) for name in ("index.sqlite","embedding.json"))
    return base+[decision,*q["hints"]]


def envelope(value,q):
    expected={"request","request_sha256","result"}|({"index_status"} if q["retrieval"]=="hybrid" else set())
    require(isinstance(value,dict) and set(value)==expected,"user_envelope")
    req=raw.ls.validate_worker_request(value)
    require(req["query"]==q["query"] and equal(req["hints"],q["hints"]),"user_query_binding")
    mode=req["retrieval"]
    if q["retrieval"]=="lexical":require(mode=="lexical","user_lexical_scope")
    else:
        require((mode,value["index_status"]) in (("hybrid","validated_index"),
            ("lexical","index_unavailable_invalid_or_stale_lexical_fallback")),"user_index_scope")
    return req


def baseline_value(value,q):
    req=envelope(value,q);rr=value["result"]
    require(isinstance(rr,dict) and set(rr)==raw.BASE_FIELDS and rr["reason"]==raw.BASE_REASON
        and rr["model_status"]=="not_requested" and rr["approval_status"]=="unapproved"
        and all(rr[k]=="unknown" for k in ("semantic_status","place_status","syntax_status"))
        and rr["new_candidates"]==[] and rr["outcome"]==("ambiguous" if req["existing"] else "abstain"),
        "user_neutral_baseline")
    raw.candidate_evidence(rr["existing_candidates"],req["existing"])
    return value


def selection(doc,baseline,request_pin,baseline_pin):
    require(isinstance(doc,dict) and set(doc)==SELECTION_FIELDS and doc["scope"]==SCOPE
        and doc["request_sha256"]==request_pin and doc["baseline_evidence_sha256"]==baseline_pin
        and doc["baseline_request_sha256"]==baseline["request_sha256"],"user_stale_selection")
    require(baseline.get("index_status","validated_index")=="validated_index","user_fallback_nonadoptable")
    req=baseline["request"];mode=doc["mode"];ids=doc["ids"]
    require(isinstance(ids,list) and all(isinstance(i,str) for i in ids),"user_ids")
    require(mode in ("existing","compose","abstain"),"user_selection_mode")
    exact={v["id"] for v in req["existing"] if v["row"]["word"]==req["query"] or v["row"]["gloss"]==req["query"]}
    if mode=="existing":
        require(len(ids)==1 and set(ids)<={v["id"] for v in req["existing"]}
            and (not exact or ids[0] in exact) and doc["relation"]==doc["definition"]=="","user_existing_selection")
    elif mode=="compose":
        # Existing candidates (even non-exact) require review; this limited
        # user path never promotes a new word over a retrieved candidate.
        require(not req["existing"] and 2<=len(ids)<=6 and set(ids)<={v["id"] for v in req["roots"]}
            and valid_text(doc["relation"]) and valid_text(doc["definition"]),"user_compose_selection")
    else:require(ids==[] and doc["relation"]==doc["definition"]=="","user_abstain_selection")
    return dict(request_sha256=baseline["request_sha256"],selection=dict(decision=mode,
        existing_ids=ids if mode=="existing" else [],component_ids=ids if mode=="compose" else [],
        relation=doc["relation"],definition=doc["definition"],places=[],examples=[],
        uncertainty="Explicit user selection; meaning, relation, places and syntax are not verified; not approval."))


def resolved_value(value,q,baseline,decision,morphology):
    req=envelope(value,q)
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
    outcome="existing_candidate" if mode=="existing" else "proposed" if mode=="compose" and new else "ambiguous" if req["existing"] else "abstain"
    require(rr["outcome"]==outcome and equal(rr["grounded_detail_drafts"],drafts)
        and rr["reason"]==(raw.COMPOSE_REASON if mode=="compose" else raw.MODEL_REASON),"user_outcome_binding")
    return value


def host_gate(g,disk,initial=False):
    return o.bootstrap.admitted(g,disk) and disk>=(4*o.GIB if initial else o.GIB)


def outer_command(n,mode,ap):
    return ["wsl.exe","-d","Ubuntu","--","bash",raw.FIXED_ROOT+"/tools/product_user_query.sh",str(n),mode,ap]


def pins_ok(mode,p):
    fields={"request_sha256","r_build_sha256"}|({"baseline_evidence_sha256","selection_sha256"} if mode=="resolve" else set())
    require(mode in STAGES and isinstance(p,dict) and set(p)==fields and all(raw.hash_ok(v) for v in p.values()),"user_pins")


def admitted(a,n,mode,p):
    require(set(a)=={"scope","attempt","mode","pins","host","disk_free_bytes","inputs","selection"}
        and a["scope"]==SCOPE and type(a["attempt"]) is int and a["attempt"]==n and a["mode"]==mode
        and equal(a["pins"],p) and host_gate(a["host"],a["disk_free_bytes"],True),"user_admission")
    pins_ok(mode,p)


def stage_paths(d,stage):
    return d/stage/"baseline-stdout.bin",d/stage/"baseline-stderr.bin"


def baseline_prior(n,p):
    old={"request_sha256":p["request_sha256"],"r_build_sha256":p["r_build_sha256"]}
    return verify_completed(n,"inspect",old,p["baseline_evidence_sha256"])


def inputs(n,mode,p):
    pins_ok(mode,p)
    f=fixed(n,p["request_sha256"],p["r_build_sha256"])
    if mode=="inspect":return f,None,None
    prior=baseline_prior(n,p);sel=selection(read(selection_path(n),p["selection_sha256"]),prior["result"],
        p["request_sha256"],p["baseline_evidence_sha256"])
    require(equal(prior["inputs"],f),"user_prior_input_changed")
    return f,sel,prior


def core(d,c,a,n,mode,p,f,sel,prior):
    require(set(c["processes"])==set(STAGES[mode]),"user_stage_census")
    q=f["request"];values={}
    for stage in STAGES[mode]:
        sd=d/stage;raw.checked(sd,True)
        require({v.name for v in sd.iterdir()}=={"baseline-stdout.bin","baseline-stderr.bin"},"user_stage_files")
        out,err=stage_paths(d,stage)
        data=raw.raw_file(out);stderr=raw.raw_file(err)
        arg="--baseline" if stage=="baseline" else raw.native_path(raw.relative(d)+"/decision.json")
        w.process_receipt(c["processes"][stage],command(n,q,arg),data,stderr,30)
        values[stage]=raw.ls.strict_json(data)
    initial=baseline_value(values["baseline"],q)
    if mode=="inspect":return initial
    require(equal(initial,prior["result"]) and raw.sha(raw.raw_file(stage_paths(d,"baseline")[0]))==prior["baseline_sha256"],"user_fresh_baseline_changed")
    require(equal(raw.ls.strict_json(raw.raw_file(d/"decision.json")),sel)
        and raw.raw_file(d/"decision.json")==u.canonical(sel),"user_decision_changed")
    return resolved_value(values["replay"],q,initial,sel,(f["gismu_sha256"],f["rafsi_sha256"]))


def child(n,mode,parent,ap):
    require(sys.platform=="linux" and str(ROOT)==raw.FIXED_ROOT,"user_native_required")
    d=folder(n,mode);raw.checked(d,True)
    names={v.name for v in d.iterdir()}
    require({"admission.json"}<=names<={"admission.json","outer-stdout.bin","outer-stderr.bin"},"user_attempt_used")
    a=read(d/"admission.json",ap);p=a["pins"]
    c=dict(FLAGS,scope=SCOPE,attempt=n,mode=mode,admission_sha256=ap,complete=False,processes={})
    try:
        c.update(namespace=o.wh.namespace(parent),route_probe=o.m.route_probe());o.validate_network(c)
        admitted(a,n,mode,p);o.sample(d,c,"prerequisites",disk=4*o.GIB)
        f,sel,prior=inputs(n,mode,p)
        require(equal(f,a["inputs"]) and equal(sel,a["selection"]),"user_admission_changed")
        env=o.env_for(d)
        if sel is not None:write(d/"decision.json",sel)
        for stage in STAGES[mode]:
            o.sample(d,c,stage)
            require(equal(fixed(n,p["request_sha256"],p["r_build_sha256"]),f),"user_pre_stage_changed")
            if stage=="replay":
                require(equal(selection(read(selection_path(n),p["selection_sha256"]),prior["result"],
                    p["request_sha256"],p["baseline_evidence_sha256"]),sel),"user_selection_changed")
                require(equal(baseline_value(raw.ls.strict_json(raw.raw_file(stage_paths(d,"baseline")[0])),f["request"]),prior["result"])
                    and raw.sha(raw.raw_file(stage_paths(d,"baseline")[0]))==prior["baseline_sha256"],"user_fresh_baseline_changed")
            sd=d/stage;sd.mkdir()
            arg="--baseline" if stage=="baseline" else raw.native_path(raw.relative(d)+"/decision.json")
            c["processes"][stage]=raw._capture(sd,"baseline",command(n,f["request"],arg),env,ROOT,30,native=True)
            raw.success_process(c["processes"][stage])
            require(equal(fixed(n,p["request_sha256"],p["r_build_sha256"]),f),"user_post_stage_changed")
        o.sample(d,c,"post")
        f2,s2,_=inputs(n,mode,p)
        require(equal(f2,f) and equal(s2,sel) and equal(o.wh.namespace(parent),c["namespace"])
            and equal(o.m.route_probe(),c["route_probe"]),"user_post_inputs")
        core(d,c,a,n,mode,p,f,sel,prior);read(d/"admission.json",ap);c["complete"]=True
    except Exception as exc:c.update(complete=False,failure=type(exc).__name__)
    ch=write(d/"child.json",c)
    print(json.dumps(dict(child_sha256=ch,complete=c["complete"]),sort_keys=True))
    return 0 if c["complete"] else 2


def validate(n,mode,p,h):
    pins_ok(mode,p);d=folder(n,mode);raw.checked(d,True)
    expected={"admission.json","child.json","outer-stdout.bin","outer-stderr.bin","home","tmp",*STAGES[mode]}
    if mode=="resolve":expected.add("decision.json")
    require({v.name for v in d.iterdir()} in (expected,expected|{"evidence.json"}),"user_output_census")
    for name in ("home","tmp"):raw.checked(d/name,True)
    require(set(h)==set(FLAGS)|{"scope","attempt","mode","pins","complete","admission_sha256","child_sha256","outer_process",
        "post_host","post_disk_free_bytes"} and h["scope"]==SCOPE and type(h["attempt"]) is int and h["attempt"]==n
        and h["mode"]==mode and equal(h["pins"],p) and h["complete"] is True and host_gate(h["post_host"],h["post_disk_free_bytes"]),
        "user_host_receipt")
    w.v.s.strict_flags(h,FLAGS)
    a=read(d/"admission.json",h["admission_sha256"]);admitted(a,n,mode,p)
    c=read(d/"child.json",h["child_sha256"])
    require(set(c)==set(FLAGS)|{"scope","attempt","mode","admission_sha256","complete","processes","namespace","route_probe","wsl_stages"}
        and c["scope"]==SCOPE and type(c["attempt"]) is int and c["attempt"]==n and c["mode"]==mode
        and c["complete"] is True and c["admission_sha256"]==h["admission_sha256"],"user_child_receipt")
    w.v.s.strict_flags(c,FLAGS);o.validate_network(c);o.validate_stages(c,("prerequisites",*STAGES[mode],"post"))
    require(c["wsl_stages"]["prerequisites"]["disk_free_bytes"]>=4*o.GIB,"user_initial_disk")
    stdout=raw.raw_file(d/"outer-stdout.bin");stderr=raw.raw_file(d/"outer-stderr.bin")
    w.process_receipt(h["outer_process"],outer_command(n,mode,h["admission_sha256"]),stdout,stderr,980)
    require(stdout==c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+u.canonical(dict(child_sha256=h["child_sha256"],complete=True)),
        "user_outer_binding")
    f,sel,prior=inputs(n,mode,p)
    require(equal(f,a["inputs"]) and equal(sel,a["selection"]),"user_admitted_inputs")
    result=core(d,c,a,n,mode,p,f,sel,prior)
    basepin=raw.sha(raw.raw_file(stage_paths(d,"baseline")[0]))
    require(equal(fixed(n,p["request_sha256"],p["r_build_sha256"]),f),"user_final_inputs")
    if mode=="resolve":
        require(equal(selection(read(selection_path(n),p["selection_sha256"]),prior["result"],
            p["request_sha256"],p["baseline_evidence_sha256"]),sel),"user_final_selection")
    read(d/"admission.json",h["admission_sha256"]);read(d/"child.json",h["child_sha256"])
    raw.raw_file(d/"outer-stdout.bin",expected=raw.sha(stdout));raw.raw_file(d/"outer-stderr.bin",expected=raw.sha(stderr))
    require({v.name for v in d.iterdir()} in (expected,expected|{"evidence.json"}),"user_post_census")
    return dict(FLAGS,scope=SCOPE,inputs=f,result=result,baseline_sha256=basepin,
        fallback=result.get("index_status")=="index_unavailable_invalid_or_stale_lexical_fallback",
        explicit_selection=mode=="resolve")


def verify_completed(n,mode,p,pin):
    """Read-only; caller has independently admitted current resources."""
    require(raw.hash_ok(pin),"user_evidence_pin");d=folder(n,mode)
    h=read(d/"evidence.json",pin);v=validate(n,mode,p,h);read(d/"evidence.json",pin)
    return dict(v,evidence_sha256=pin)


def host(n,mode,p):
    require(os.name=="nt","user_windows_host");pins_ok(mode,p)
    d=folder(n,mode);BASE.mkdir(exist_ok=True);raw.checked(BASE,True);d.mkdir()
    h=dict(FLAGS,scope=SCOPE,attempt=n,mode=mode,pins=p,complete=False)
    try:
        from openvino_reference import resource_gate
        g=resource_gate();disk=shutil.disk_usage(d).free;require(host_gate(g,disk,True),"user_host_gate")
        f,sel,_=inputs(n,mode,p)
        a=dict(scope=SCOPE,attempt=n,mode=mode,pins=p,host=g,disk_free_bytes=disk,inputs=f,selection=sel)
        admitted(a,n,mode,p);ap=write(d/"admission.json",a);h["admission_sha256"]=ap
        h["outer_process"]=raw._capture(d,"outer",outer_command(n,mode,ap),None,ROOT,980)
        raw.success_process(h["outer_process"])
        g2=resource_gate();disk2=shutil.disk_usage(d).free;require(host_gate(g2,disk2),"user_post_host_gate")
        h.update(post_host=g2,post_disk_free_bytes=disk2,child_sha256=raw.sha(raw.raw_file(d/"child.json")),complete=True)
        validate(n,mode,p,h)
    except Exception as exc:h.update(complete=False,failure=type(exc).__name__)
    pin=write(d/"evidence.json",h)
    print(json.dumps(dict(complete=h["complete"],evidence_sha256=pin,approval=False)))
    return 0 if h["complete"] else 2


class Tests(unittest.TestCase):
    def test_current_public_source_pins(self):
        self.assertEqual(sources()["local_semantic.py"],"3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1")

    def test_query_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=raw.Tests.public_fixture(Path(tmp).resolve()/".local-slice-v/fixture")
            q=request(dict(query=f["q"],hints=[],retrieval="lexical",index_sha256=None,embedding_sha256=None))
            baseline=baseline_value(f["b"],q)
            d=dict(scope=SCOPE,request_sha256="a"*64,baseline_evidence_sha256="b"*64,
                baseline_request_sha256=baseline["request_sha256"],mode="abstain",ids=[],relation="",definition="")
            s=selection(d,baseline,"a"*64,"b"*64)
            v=json.loads(json.dumps(f["r"]))
            v["result"]["uncertainty"]=s["selection"]["uncertainty"]
            resolved_value(v,q,baseline,s,(raw.old.PINS[G],raw.old.PINS[R]))
            for bad in (dict(d,baseline_evidence_sha256="0"*64),dict(d,mode="compose",ids=["g0","g1"]),dict(d,mode="existing",ids=["s999"])):
                with self.assertRaises(ValueError):selection(bad,baseline,"a"*64,"b"*64)
            hybrid=dict(q,retrieval="hybrid",index_sha256="c"*64,embedding_sha256="d"*64)
            fallback=baseline_value(dict(baseline,index_status="index_unavailable_invalid_or_stale_lexical_fallback"),hybrid)
            with self.assertRaisesRegex(ValueError,"fallback"):selection(d,fallback,"a"*64,"b"*64)
            with self.assertRaises(ValueError):resolved_value(dict(v,result=dict(v["result"],approval_status="approved_local_only")),q,baseline,s,(raw.old.PINS[G],raw.old.PINS[R]))

    def test_complete_inspect_and_resolve_receipts(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as tmp,ExitStack() as st:
            root=Path(tmp).resolve();base=root/".local-user-query";base.mkdir()
            st.enter_context(patch(__name__+".ROOT",root));st.enter_context(patch(__name__+".BASE",base))
            st.enter_context(patch.object(raw,"ROOT",root))
            f=raw.Tests.public_fixture(root/".local-slice-v/fixture")
            q=dict(query=f["q"],hints=[],retrieval="lexical",index_sha256=None,embedding_sha256=None)
            qp=write(request_path(1),q)
            pins=dict(request_sha256=qp,r_build_sha256="b"*64)
            source=dict(request=q,request_sha256=qp,build={"fixture":True},source_sha256={"fixture":"c"*64},
                db_sha256="d"*64,gismu_sha256=raw.old.PINS[G],rafsi_sha256=raw.old.PINS[R])
            st.enter_context(patch(__name__+".fixed",return_value=source))
            gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=4*o.GIB,
                gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
            resources=dict(cpu_percent=20,available_ram_bytes=4*o.GIB,disk_free_bytes=10*o.GIB)
            net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
            def proc(cmd,data,err=b""):
                return dict(exit_code=0,elapsed_seconds=.1,timeout=False,overflow=False,complete=True,
                    command_sha256=raw.sha(raw.wire(cmd)),streams=dict(stdout=raw.identity(data),stderr=raw.identity(err)))
            def fixture(mode,p,sel=None):
                d=folder(1,mode);d.mkdir();(d/"home").mkdir();(d/"tmp").mkdir()
                a=dict(scope=SCOPE,attempt=1,mode=mode,pins=p,host=gate,disk_free_bytes=10*o.GIB,inputs=source,selection=sel)
                ap=write(d/"admission.json",a)
                values={"baseline":f["b"]}
                if mode=="resolve":
                    v=json.loads(json.dumps(f["r"]));v["result"]["uncertainty"]=sel["selection"]["uncertainty"]
                    values["replay"]=v;write(d/"decision.json",sel)
                processes={}
                for stage,val in values.items():
                    (d/stage).mkdir()
                    stdout,stderr=stage_paths(d,stage);data=raw.wire(val)
                    raw.write_new(stdout,data);raw.write_new(stderr,b"")
                    arg="--baseline" if stage=="baseline" else raw.native_path(raw.relative(d)+"/decision.json")
                    processes[stage]=proc(command(1,q,arg),data)
                c=dict(FLAGS,scope=SCOPE,attempt=1,mode=mode,admission_sha256=ap,complete=True,processes=processes,
                    namespace=net,route_probe=dict(ipv4=101,ipv6=99),
                    wsl_stages={k:resources for k in ("prerequisites",*STAGES[mode],"post")})
                ch=write(d/"child.json",c)
                stdout=b"net:[1]\n"+u.canonical(dict(child_sha256=ch,complete=True))
                raw.write_new(d/"outer-stdout.bin",stdout);raw.write_new(d/"outer-stderr.bin",b"")
                h=dict(FLAGS,scope=SCOPE,attempt=1,mode=mode,pins=p,complete=True,admission_sha256=ap,child_sha256=ch,
                    outer_process=proc(outer_command(1,mode,ap),stdout),post_host=gate,post_disk_free_bytes=10*o.GIB)
                return write(d/"evidence.json",h)
            bp=fixture("inspect",pins)
            prior=verify_completed(1,"inspect",pins,bp)
            self.assertFalse(prior["explicit_selection"])
            sd=dict(scope=SCOPE,request_sha256=qp,baseline_evidence_sha256=bp,baseline_request_sha256=prior["result"]["request_sha256"],
                mode="abstain",ids=[],relation="",definition="")
            sp=write(selection_path(1),sd)
            p=dict(pins,baseline_evidence_sha256=bp,selection_sha256=sp)
            sel=selection(sd,prior["result"],qp,bp)
            ep=fixture("resolve",p,sel)
            v=verify_completed(1,"resolve",p,ep)
            self.assertTrue(v["explicit_selection"]);self.assertFalse(v["approval"])
            self.assertEqual(v["result"]["result"]["outcome"],"abstain")
            for path in (selection_path(1),folder(1,"inspect")/"baseline/baseline-stdout.bin",
                         folder(1,"resolve")/"replay/baseline-stdout.bin",folder(1,"resolve")/"outer-stdout.bin"):
                before=path.read_bytes();path.write_bytes(before+b"x")
                with self.assertRaises(ValueError):verify_completed(1,"resolve",p,ep)
                path.write_bytes(before)
            with self.assertRaises((ValueError,OSError)):verify_completed(2,"resolve",p,ep)
            self.assertEqual(verify_completed(1,"resolve",p,ep),v)

    def test_refusal_before_inputs(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp,patch(__name__+".BASE",Path(tmp).resolve()/".local-user-query"), \
                patch(__name__+".os",SimpleNamespace(name="nt")),patch.object(shutil,"disk_usage",return_value=SimpleNamespace(free=4*o.GIB)), \
                patch("openvino_reference.resource_gate",return_value=dict(admitted=False,cpu_percent=10,available_ram_bytes=1,gpu_observation=[])), \
                patch(__name__+".inputs") as i,patch.object(raw,"_capture") as c,redirect_stdout(io.StringIO()):
            self.assertEqual(host(1,"inspect",dict(request_sha256="a"*64,r_build_sha256="b"*64)),2)
            i.assert_not_called();c.assert_not_called()
            self.assertFalse((folder(1,"inspect")/"admission.json").exists())


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    g=parser.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--inspect",action="store_true")
    g.add_argument("--resolve",action="store_true");g.add_argument("--child",nargs=4)
    parser.add_argument("--attempt",type=int)
    for k in ("request_sha256","r_build_sha256","baseline_evidence_sha256","selection_sha256"):
        parser.add_argument("--"+k.replace("_","-"))
    a=parser.parse_args()
    if a.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.child:sys.exit(child(int(a.child[0]),*a.child[1:]))
    mode="inspect" if a.inspect else "resolve"
    sys.exit(host(a.attempt,mode,{k:getattr(a,k) for k in ("request_sha256","r_build_sha256","baseline_evidence_sha256","selection_sha256") if getattr(a,k) is not None}))

"""Separate v2 local adoption of one explicitly reviewed nonexact dismissal.
The resolve receipt remains unapproved and non-adoptable. A distinct packet
and externally pinned canonical approval are required. Only exclusive copies
may be modified. Identity, rights, semantic correctness and release remain
external; never infer consent from a selection or resolve receipt.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys

import product_user_query_resolve_v2 as v2
import product_user_query as v1
import product_native_user_adoption as x

ROOT=v2.ROOT
raw=v2.raw; w=v2.w; b=v2.b; o=v2.o; u=v2.u
require=v2.require; equal=v2.equal
BASE=ROOT/".local-user-adoption-v2"
SCOPE="current-Q nonexact dismissal local adoption v2; unpublished candidate snapshot"
PINS=v2.PINS|{"resolve_evidence_sha256"}
FLAGS={k:v for k,v in v2.FLAGS.items() if k not in ("approval","adoption_eligible")}
FLAGS.update(user_identity_authenticated=False,semantic_certified=False,place_certified=False,syntax_certified=False)
STAGES=x.STAGES
FIXED={
    "product_user_query.py":"8d65d8b8d985f033740450f0870f2dfc981b337aa94694ea480822c214f5cad3",
    "product_user_query.sh":"1eeda5fff63e35857189329d346139c78dea2ef6c5d48d1f6e428a9cffc20c44",
    "native_worker_raw.py":"d6065e540f68e1fcf9e8b4437c9ca63335d1d52970757674e4fd0f8d4afa1933",
    "product_native_decision_replay.py":"daa9936fe88bbc318343c7cf852796f64fe2ded065dbee4f8b409073539669c0",
    "native_product_lookup_measure.py":"43b563153a11ffb3dfa1c14c3f08eabe3c6e8747d95b3795811592638d09e473",
    "native_product_build.py":"e1ac46e9cd5ceac1fc813ce114da213dd0f8f5cd9289b4a701355da0a1a929da",
    "native_product_build.sh":"0867bb7384965795421ebba95f2784207ef3a0e652ce5a590a1b69388ce3146e",
    "local_semantic.py":"3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1",
    "product_user_query_resolve_v2.py":"cf78a8f016a8929917beb231311e4b2dc604669ae783610b51fe840c191f5e5d",
    "product_user_query_resolve_v2.sh":"9b6e4a7f046631a2fd370a7bc0fb492549fda45067d18625fe175369a03e225d",
    "product_user_query_dismissal_v2.py":"a113216f750d905cd6a4d896aef9d0c859c606133d8b294df1b35f73997808a3",
}
# Exact public helpers at the merged PR82 commit; independent X SQL and
# checkpoint functions run unchanged. No historical W adoption is invoked.
ADOPTION_FIXED={
    "product_native_user_adoption.py":"4fadc953ae4a435d27e7bb1bd4f6f6f6e43299943856bdb7889f2efa3c4880c9",
    "product_native_user_adoption.sh":"34625812d4116eba77dac09b02e0924807cd6ec79910ed370da74c2f66a34549",
    "product_workflow_checkpointed.py":"c259ec41e6789d1e56a2e6f14b737bc10e01da24ba3839b7b1cc50a532cabdcb",
    "product_workflow_checkpoints.py":"dd8b08d4abfca277776cc740b9dcd2833cbcca8ddd4b89df3c21d9ce47fc40af",
    "offline_qwen_native.py":"0073ad55189f34c7881b745cc00d0524f506c4d170dff6ae87b7ac6cc5a20193",
    "native_runtime_install.py":"e10e9059958d3349c5e1bdcf650c564432f0e56acc669796848bbdfc7a758e6f",
    "native_runtime_inference_acceptance.py":"4d6780096046c772b9f150ea0a1c9d9bb01e022c3db6961316bd3682a3b09545",
    "native_runtime_admitted_install.py":"ef656e019927d2d831220e924c04743038fd75e59906a8d95eaba489a52d2a4d",
    "native_runtime_venv.py":"5b066acbf463a7de684be70f262e18af43f709a86d8464a9b7b80edbba80e5d3",
    "native_runtime_wheelhouse.py":"33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e",
    "native_lexical_cold_v4.py":"63d71f5c5600bfd85d97a7164c534a684b39d226c205749a2e7acd612831148d",
    "openvino_reference.py":"386a4fbf174cee92cfb835244b7d113b3b6247819a8c615e24de72115c1a90fa",
}
NEW=("product_user_adoption_v2.py","product_user_adoption_v2.sh")
APPROVAL_FIELDS={"scope","packet_sha256","resolve_evidence_sha256","base_db_sha256","candidate","definition","sense_id","confirm_local_adoption"}
read=v1.read
write=v1.write
db_hash=x.db_hash
collision=x.collision
state=x.state
check_cli=x.check_cli


def pins_ok(attempt,p):
    v1.attempt_ok(attempt)
    require(isinstance(p,dict) and set(p)==PINS and all(raw.hash_ok(h) for h in p.values()),"v2_adoption_external_pins")
    v2.pins_ok(attempt,{k:p[k] for k in v2.PINS})


def sources():
    require(ROOT==v1.ROOT==v2.ROOT==x.ROOT and Path(__file__).resolve()==ROOT/"tools"/NEW[0]
            and Path(x.__file__).resolve()==ROOT/"tools/product_native_user_adoption.py","v2_adoption_source_root")
    current=v2.sources()
    require(equal(current,FIXED),"v2_adoption_fixed_resolve_sources")
    extra={n:b.digest(b.safe_under(ROOT,"tools/"+n),2**20) for n in (*ADOPTION_FIXED,*NEW)}
    require(all(extra[n]==h for n,h in ADOPTION_FIXED.items()),"v2_adoption_fixed_helpers")
    for mod in (raw,w,b,o,u,w.v.s,x.u,x.u.ck,raw.old,o.wh,o.bootstrap,w.u.cold,v1.r,raw.ls):
        require(Path(mod.__file__).resolve()==ROOT/"tools"/(mod.__name__+".py"),"v2_adoption_helper_origin")
    return dict(current,**extra)


def review_dir(attempt):
    v1.attempt_ok(attempt)
    return BASE/("review-v"+str(attempt))


def output(attempt):
    v1.attempt_ok(attempt)
    return BASE/("adoption-v"+str(attempt))


def approval_path(attempt):
    v1.attempt_ok(attempt)
    return BASE/("approval-v"+str(attempt)+".json")


def read_canonical(path,pin):
    require(raw.hash_ok(pin),"v2_adoption_pin")
    data=raw.raw_file(path,expected=pin)
    doc=raw.ls.strict_json(data)
    require(data==u.canonical(doc),"v2_adoption_canonical")
    return doc


def packet(attempt,p):
    """Only after resource admission; validate actual v2, never self-authorize."""
    pins_ok(attempt,p)
    src=sources()
    rp={k:p[k] for k in v2.PINS}
    accepted=v2.verify_completed(attempt,rp,p["resolve_evidence_sha256"])
    require(accepted["scope"]==v2.SCOPE and type(accepted["attempt"]) is int and accepted["attempt"]==attempt
            and equal(accepted["pins"],rp) and accepted["evidence_sha256"]==p["resolve_evidence_sha256"]
            and accepted["explicit_dismissal"] is True and accepted["fallback"] is False,"v2_adoption_resolve_scope")
    w.v.s.strict_flags(accepted,v2.FLAGS)
    f=accepted["inputs"]["v1_inputs"]
    require(equal(accepted["inputs"]["source_sha256"],{k:v for k,v in src.items() if k not in (*NEW,*ADOPTION_FIXED)}),
            "v2_adoption_resolve_sources")
    d=v2.folder(attempt)
    baseline=raw.raw_file(v1.stage_paths(d,"baseline")[0],expected=accepted["baseline_sha256"])
    replay=raw.raw_file(v1.stage_paths(d,"replay")[0],expected=accepted["replay_sha256"])
    decision=raw.raw_file(d/"decision.json",expected=accepted["decision_sha256"])
    initial=v1.baseline_value(raw.ls.strict_json(baseline),f["request"])
    draft=accepted["dismissal"]
    require(equal(v2.dismissal(attempt,rp,baseline,baseline),draft)
            and draft["adoption_eligible"] is False and draft["approval_status"]=="unapproved"
            and decision==u.canonical(draft["decision"]),"v2_adoption_dismissal")
    result=v2.resolved_value(raw.ls.strict_json(replay),f["request"],initial,draft["decision"],(f["gismu_sha256"],f["rafsi_sha256"]))
    require(equal(result,accepted["result"]),"v2_adoption_replay_binding")
    req=result["request"]; rr=result["result"];existing=rr["existing_candidates"]
    dismissed=draft["dismissed_existing_ids"]
    require(rr["outcome"]=="ambiguous" and rr["approval_status"]=="unapproved" and bool(existing)
            and rr["model_requested_decision"]=="compose" and bool(rr["new_candidates"])
            and len(dismissed)==len(existing) and set(dismissed)=={v["candidate_id"] for v in existing}
            and equal(existing,initial["result"]["existing_candidates"])
            and not any(v["row"]["word"]==req["query"] or v["row"]["gloss"]==req["query"] for v in existing),
            "v2_adoption_nonexact_census")
    require(f["db_sha256"]==raw.old.PINS[v1.DB] and f["gismu_sha256"]==raw.old.PINS[x.G]
            and f["rafsi_sha256"]==raw.old.PINS[x.R] and f["build"]["elf_path"]==w.Q_PATH
            and raw.hash_ok(f["build"]["elf_sha256"]) and sources()==src,"v2_adoption_fixed_inputs")
    v1.read(d/"evidence.json",p["resolve_evidence_sha256"])
    return dict(scope=SCOPE,attempt=attempt,pins=p,sources=src,resolve_receipt=accepted,
        base_db_sha256=f["db_sha256"],product_elf_sha256=f["build"]["elf_sha256"],
        request=f["request"],request_sha256=result["request_sha256"],
        corpus_sha256=req["corpus_sha256"],provenance_sha256=req["provenance_sha256"],
        baseline_sha256=raw.sha(baseline),replay_sha256=raw.sha(replay),decision_sha256=raw.sha(decision),
        query=req["query"],candidates=rr["new_candidates"],component_evidence=rr["component_evidence"],
        grounded_detail_drafts=rr["grounded_detail_drafts"],proposed_definition=rr["proposed_definition"],
        dismissed_existing_ids=dismissed,existing_candidates=existing,
        semantic_status="unknown",place_status="unknown",syntax_status="unknown",approval_status="unapproved")


def validate_approval(doc,pkt,pin):
    require(isinstance(doc,dict) and set(doc)==APPROVAL_FIELDS and doc["scope"]==SCOPE
            and pkt["scope"]==SCOPE and pkt["approval_status"]=="unapproved"
            and raw.hash_ok(pin) and doc["packet_sha256"]==pin
            and doc["resolve_evidence_sha256"]==pkt["pins"]["resolve_evidence_sha256"]
            and doc["confirm_local_adoption"] is True and doc["base_db_sha256"]==pkt["base_db_sha256"],
            "v2_adoption_explicit_approval")
    require(sum(equal(doc["candidate"],c) for c in pkt["candidates"])==1,"v2_adoption_candidate_not_reviewed")
    require(v1.valid_text(doc["definition"]) and isinstance(doc["sense_id"],str)
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",doc["sense_id"]),"v2_adoption_approval_text")
    return doc


def inputs(attempt,p,packet_pin,approval_pin):
    pins_ok(attempt,p)
    pkt=read_canonical(review_dir(attempt)/"packet.json",packet_pin)
    require(pkt.get("scope")==SCOPE and type(pkt.get("attempt")) is int and pkt["attempt"]==attempt
            and equal(pkt.get("pins"),p),"v2_adoption_packet_binding")
    ap=validate_approval(read_canonical(approval_path(attempt),approval_pin),pkt,packet_pin)
    require(equal(packet(attempt,p),pkt),"v2_adoption_stale_packet")
    require(equal(read_canonical(review_dir(attempt)/"packet.json",packet_pin),pkt)
            and equal(read_canonical(approval_path(attempt),approval_pin),ap),"v2_adoption_approval_changed")
    return pkt,ap


def commands(folder,pkt,ap):
    # Use identical Q request/hints/index arguments on the exclusive DB copy.
    n=pkt["attempt"];q=pkt["request"];exe=raw.native_path(w.Q_PATH)
    g=raw.native_path(v1.G);r=raw.native_path(v1.R)
    db=raw.native_path(raw.relative(folder)+"/candidate.sqlite");uri="file:"+db+"?mode=ro&immutable=1"
    base=v1.command(n,q);replay=v1.command(n,q,raw.native_path(raw.relative(folder)+"/decision.json"))
    base[2]=replay[2]=uri
    word=ap["candidate"]["word"];sid=ap["sense_id"]
    return dict(baseline=base,replay=replay,decompose=[exe,"decompose-multi",g,r,word],
        approve=[exe,"approve-multi",db,g,r,word,ap["definition"],sid,*ap["candidate"]["components"],"--approve"],
        lookup=[exe,"lookup",uri,word],history=[exe,"history",uri,sid],export=[exe,"export-approved",uri,"--local-export"])


def execution_inputs(folder,pkt,expected_db):
    p=pkt["pins"]; n=pkt["attempt"]
    fixed=v2.fixed(n,{k:p[k] for k in v2.PINS})
    require(equal(fixed,pkt["resolve_receipt"]["inputs"]) and sources()==pkt["sources"]
            and b.elf_identity(b.safe_under(ROOT,w.Q_PATH))==pkt["product_elf_sha256"],"v2_adoption_source_or_elf_changed")
    require(db_hash(ROOT/v1.DB)==db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"]
            and db_hash(folder/"candidate.sqlite")==expected_db
            and raw.sha(raw.raw_file(folder/"decision.json"))==pkt["decision_sha256"],"v2_adoption_snapshot_or_decision_changed")


def child(attempt,parent,admission_pin):
    v1.attempt_ok(attempt)
    require(sys.platform=="linux" and str(ROOT)==raw.FIXED_ROOT and raw.hash_ok(admission_pin),"v2_adoption_linux_required")
    folder=output(attempt);raw.checked(folder,True);a=read(folder/"admission.json",admission_pin)
    c=dict(FLAGS,scope=SCOPE,attempt=attempt,admission_sha256=admission_pin,complete=False,processes={},db_chain={})
    try:
        require({x.name for x in folder.iterdir()}<={"admission.json","outer-stdout.bin","outer-stderr.bin"},"exclusive_child")
        validate_admission(a,attempt);c.update(namespace=raw.old.namespace(parent),route_probe=raw.old.route_probe());o.validate_network(c)
        o.sample(folder,c,"prerequisites",ram=3*o.GIB,disk=4*o.GIB);pkt,ap=inputs(attempt,a["pins"],a["packet_sha256"],a["approval_sha256"])
        require(equal(pkt,a["packet"]) and equal(ap,a["approval"]),"admission_input_changed")
        base=ROOT/raw.old.DB;collision(base,ap)
        o.sample(folder,c,"copy",ram=3*o.GIB,disk=2*base.stat().st_size+1024**3)
        x.u.ck.copy_checkpoint(base,folder/"initial.sqlite",pkt["base_db_sha256"])
        x.u.ck.copy_checkpoint(folder/"initial.sqlite",folder/"candidate.sqlite",pkt["base_db_sha256"])
        raw.write_new(folder/"decision.json",raw.raw_file(v2.folder(attempt)/"decision.json",expected=pkt["decision_sha256"]))
        env=o.env_for(folder);cmd=commands(folder,pkt,ap);before=pkt["base_db_sha256"]
        for stage in STAGES:
            o.sample(folder,c,stage,ram=3*o.GIB);execution_inputs(folder,pkt,before)
            if stage=="approve":
                # Refuse changed/withdrawn approval before the only mutation.
                p3,ap3=inputs(attempt,a["pins"],a["packet_sha256"],a["approval_sha256"])
                require(equal(p3,pkt) and equal(ap3,ap),"approval_changed_before_mutation")
                execution_inputs(folder,pkt,before)
                require(equal(read_canonical(approval_path(attempt),a["approval_sha256"]),ap),"approval_withdrawn_before_mutation")
            d=folder/stage;d.mkdir();c["processes"][stage]=raw._capture(d,"baseline",cmd[stage],env,ROOT,30,native=True)
            out=raw.raw_file(d/"baseline-stdout.bin");err=raw.raw_file(d/"baseline-stderr.bin")
            w.process_receipt(c["processes"][stage],cmd[stage],out,err,30)
            after=db_hash(folder/"candidate.sqlite")
            require((after!=before)==(stage=="approve"),"unexpected_db_mutation")
            c["db_chain"][stage]=dict(before=before,after=after);before=after
            check_cli(stage,out,pkt,ap,state(folder/"initial.sqlite",folder/"candidate.sqlite",ap) if stage in ("lookup","export") else None)
        o.sample(folder,c,"post",ram=3*o.GIB);execution_inputs(folder,pkt,before)
        p2,ap2=inputs(attempt,a["pins"],a["packet_sha256"],a["approval_sha256"])
        require(equal(p2,pkt) and equal(ap2,ap) and equal(raw.old.namespace(parent),c["namespace"]) and equal(raw.old.route_probe(),c["route_probe"]),"post_inputs_changed")
        c["db_sha256"]=before;validate_core(folder,c,pkt,ap);read(folder/"admission.json",admission_pin);c["complete"]=True
    except Exception as exc:c.update(complete=False,failure=type(exc).__name__)
    ch=write(folder/"child.json",c);print(json.dumps(dict(child_sha256=ch,complete=c["complete"]),sort_keys=True));return 0 if c["complete"] else 2


def validate_admission(a,attempt):
    require(set(a)=={"scope","attempt","pins","packet_sha256","approval_sha256","packet","approval","host","disk_free_bytes"}
        and a["scope"]==SCOPE and type(a["attempt"]) is int and a["attempt"]==attempt and v1.host_gate(a["host"],a["disk_free_bytes"],True),"v2_adoption_admission")
    pins_ok(attempt,a["pins"]);require(raw.hash_ok(a["packet_sha256"]) and raw.hash_ok(a["approval_sha256"]),"v2_adoption_pins")
    validate_approval(a["approval"],a["packet"],a["packet_sha256"])


def validate_core(folder,c,pkt,ap):
    require(set(c["processes"])==set(c["db_chain"])==set(STAGES),"stage_census")
    require(db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"] and db_hash(folder/"candidate.sqlite")==c["db_sha256"],"snapshot_precheck")
    expected=state(folder/"initial.sqlite",folder/"candidate.sqlite",ap);cmd=commands(folder,pkt,ap);before=pkt["base_db_sha256"]
    for stage in STAGES:
        d=folder/stage;raw.checked(d,True);require({x.name for x in d.iterdir()}=={"baseline-stdout.bin","baseline-stderr.bin"},"stage_files")
        out=raw.raw_file(d/"baseline-stdout.bin");err=raw.raw_file(d/"baseline-stderr.bin")
        w.process_receipt(c["processes"][stage],cmd[stage],out,err,30);check_cli(stage,out,pkt,ap,expected)
        chain=c["db_chain"][stage];require(set(chain)=={"before","after"} and chain["before"]==before and raw.hash_ok(chain["after"])
            and ((chain["after"]!=before)==(stage=="approve")),"db_chain")
        before=chain["after"]
    require(before==c["db_sha256"] and db_hash(folder/"candidate.sqlite")==before and db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"],"sealed_snapshot")
    require(raw.sha(raw.raw_file(folder/"decision.json"))==pkt["decision_sha256"],"decision_pin")
    return before


def outer_command(attempt,admission_pin):return ["wsl.exe","-d","Ubuntu","--","bash",raw.FIXED_ROOT+"/tools/product_user_adoption_v2.sh",str(attempt),admission_pin]


def validate(folder,h,attempt,p,packet_pin,approval_pin):
    pins_ok(attempt,p)
    require(folder==output(attempt),"v2_adoption_output_path")
    raw.checked(folder,True)
    require(set(h)==set(FLAGS)|{"scope","attempt","pins","packet_sha256","approval_sha256","admission_sha256","child_sha256","outer_process","post_host","post_disk_free_bytes","complete","candidate_db_sha256","quarantined"}
        and h["scope"]==SCOPE and h["complete"] is True and type(h["attempt"]) is int and h["attempt"]==attempt and equal(h["pins"],p)
        and h["quarantined"] is False and h["packet_sha256"]==packet_pin and h["approval_sha256"]==approval_pin and v1.host_gate(h["post_host"],h["post_disk_free_bytes"]),"v2_adoption_host_receipt")
    w.v.s.strict_flags(h,FLAGS);a=read(folder/"admission.json",h["admission_sha256"]);validate_admission(a,attempt)
    require(equal(a["pins"],p) and a["packet_sha256"]==packet_pin and a["approval_sha256"]==approval_pin,"v2_adoption_host_binding")
    c=read(folder/"child.json",h["child_sha256"])
    require(set(c)==set(FLAGS)|{"scope","attempt","admission_sha256","complete","processes","db_chain","namespace","route_probe","wsl_stages","db_sha256"}
        and c["scope"]==SCOPE and c["complete"] is True and type(c["attempt"]) is int and c["attempt"]==attempt and c["admission_sha256"]==h["admission_sha256"],"v2_adoption_child_receipt")
    w.v.s.strict_flags(c,FLAGS);o.validate_network(c);o.validate_stages(c,("prerequisites","copy",*STAGES,"post"),3*o.GIB)
    require(c["wsl_stages"]["prerequisites"]["disk_free_bytes"]>=4*o.GIB,"v2_adoption_initial_disk")
    out=raw.raw_file(folder/"outer-stdout.bin");err=raw.raw_file(folder/"outer-stderr.bin")
    w.process_receipt(h["outer_process"],outer_command(attempt,h["admission_sha256"]),out,err,980)
    require(out==c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+w.v.u.canonical(dict(child_sha256=h["child_sha256"],complete=True)),"outer_child_binding")
    pkt,ap=inputs(attempt,p,packet_pin,approval_pin);require(equal(pkt,a["packet"]) and equal(ap,a["approval"]),"v2_adoption_admitted_inputs")
    require(c["wsl_stages"]["copy"]["disk_free_bytes"]>=2*(ROOT/raw.old.DB).stat().st_size+1024**3,"v2_adoption_copy_disk")
    names={"admission.json","child.json","outer-stdout.bin","outer-stderr.bin","initial.sqlite","candidate.sqlite","decision.json","home","tmp",*STAGES}
    require({x.name for x in folder.iterdir()} in (names,names|{"evidence.json"}),"v2_adoption_census")
    for n in ("home","tmp"):raw.checked(folder/n,True)
    pin=validate_core(folder,c,pkt,ap);execution_inputs(folder,pkt,pin)
    require(pin==h["candidate_db_sha256"],"candidate_db_pin")
    read(folder/"admission.json",h["admission_sha256"]);read(folder/"child.json",h["child_sha256"])
    p2,ap2=inputs(attempt,p,packet_pin,approval_pin);require(equal(p2,pkt) and equal(ap2,ap),"v2_final_adoption_inputs")
    execution_inputs(folder,pkt,pin)
    raw.raw_file(folder/"outer-stdout.bin",expected=raw.sha(out));raw.raw_file(folder/"outer-stderr.bin",expected=raw.sha(err))
    require({x.name for x in folder.iterdir()} in (names,names|{"evidence.json"}),"v2_adoption_post_census")
    return dict(FLAGS,scope=SCOPE,attempt=attempt,local_adoption_verified=True,candidate_db_sha256=pin,
        resolve_evidence_sha256=p["resolve_evidence_sha256"],packet_sha256=packet_pin,approval_sha256=approval_pin,
        dismissed_existing_ids=pkt["dismissed_existing_ids"],existing_candidates=pkt["existing_candidates"],
        approval_status="approved_local_only",semantic_status="unknown",place_status="unknown",syntax_status="unknown")


def gate(folder):
    from openvino_reference import resource_gate
    g=resource_gate();disk=shutil.disk_usage(folder).free;require(v1.host_gate(g,disk,True),"v2_adoption_host_gate");return g,disk


def inspect(attempt,p):
    require(os.name=="nt","v2_adoption_windows_host");pins_ok(attempt,p);gate(ROOT)
    pkt=packet(attempt,p);BASE.mkdir(exist_ok=True);raw.checked(BASE,True);folder=review_dir(attempt);folder.mkdir()
    pin=write(folder/"packet.json",pkt);print(json.dumps(dict(packet_sha256=pin,approval_required=True,candidates=len(pkt["candidates"]))));return 0


def host(attempt,p,packet_pin,approval_pin):
    require(os.name=="nt","v2_adoption_windows_host");pins_ok(attempt,p);require(raw.hash_ok(packet_pin) and raw.hash_ok(approval_pin),"external_approval_required")
    folder=output(attempt);raw.checked(BASE,True);folder.mkdir();h=dict(FLAGS,scope=SCOPE,attempt=attempt,pins=p,packet_sha256=packet_pin,approval_sha256=approval_pin,complete=False,quarantined=True)
    try:
        g,disk=gate(folder);pkt,ap=inputs(attempt,p,packet_pin,approval_pin)
        a=dict(scope=SCOPE,attempt=attempt,pins=p,packet_sha256=packet_pin,approval_sha256=approval_pin,packet=pkt,approval=ap,host=g,disk_free_bytes=disk)
        ah=write(folder/"admission.json",a);h["admission_sha256"]=ah
        h["outer_process"]=raw._capture(folder,"outer",outer_command(attempt,ah),None,ROOT,980);raw.success_process(h["outer_process"])
        g,disk=gate(folder);h.update(post_host=g,post_disk_free_bytes=disk)
        ch=raw.raw_file(folder/"child.json");h.update(child_sha256=raw.sha(ch),candidate_db_sha256=raw.ls.strict_json(ch)["db_sha256"],complete=True,quarantined=False)
        validate(folder,h,attempt,p,packet_pin,approval_pin)
    except Exception as exc:h.update(complete=False,quarantined=True,failure=type(exc).__name__)
    pin=write(folder/"evidence.json",h);print(json.dumps(dict(complete=h["complete"],evidence_sha256=pin,auto_published=False)));return 0 if h["complete"] else 2


def verify_completed(attempt,p,packet_pin,approval_pin,evidence_pin):
    require(os.name=="nt" and raw.hash_ok(evidence_pin),"external_v2_adoption_pin");pins_ok(attempt,p);gate(ROOT)
    folder=output(attempt);h=read(folder/"evidence.json",evidence_pin);result=validate(folder,h,attempt,p,packet_pin,approval_pin);read(folder/"evidence.json",evidence_pin)
    return dict(result,evidence_sha256=evidence_pin)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--inspect",action="store_true")
    group.add_argument("--apply",action="store_true")
    group.add_argument("--child",nargs=3)
    parser.add_argument("--attempt",type=int)
    parser.add_argument("--packet-sha256")
    parser.add_argument("--approval-sha256")
    for key in sorted(PINS):
        parser.add_argument("--"+key.replace("_","-"))
    a=parser.parse_args()
    if a.child:
        sys.exit(child(int(a.child[0]),a.child[1],a.child[2]))
    p={k:getattr(a,k) for k in PINS}
    sys.exit(inspect(a.attempt,p) if a.inspect else host(a.attempt,p,a.packet_sha256,a.approval_sha256))

"""W: reapply an accepted V decision using the exact R-built Q executable.

No model invocation, new query, approval or write to any prior DB/evidence.
Operational entry requires an independently established resource recovery and
authentic external rights, not merely well-formed receipt hashes. Public tests
use only synthetic inputs. This module cannot certify meaning or release.
"""
import argparse
from contextlib import ExitStack, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

import native_runtime_raw_inference as v
import native_worker_raw as raw
import product_workflow_checkpointed as u

ROOT=v.ROOT
OUT=ROOT/".local-slice-w/q-v-replay-v1"
o=v.o;b=u.b;r=u.r;require=v.require;equal=raw.equal
SCOPE="Q accepted V decision replay; one previously exposed lexical request"
PINS=set(v.t.PIN_FIELDS)|{"v_sha256","u_sha256","r_lookup_sha256","r_build_sha256"}
FLAGS=dict(new_model_inference=False,approval=False,private_test_accessed=False,new_exposures=0,
    external_llm_calls=0,full_model_result_acceptance=False,raw_generated_tokens_available=False,
    external_rights_authenticity_verified=False,formal_quality_gate=False,formal_performance_gate=False,
    formal_offline_gate=False,formal_release_gate=False,freeze_allowed=False)
Q_PATH=".local-slice-r/native-product-build-v1/target/debug/lexigen"
V_FIXED={"native_worker_raw.py":"d6065e540f68e1fcf9e8b4437c9ca63335d1d52970757674e4fd0f8d4afa1933",
    "native_runtime_raw_inference.py":"94344cdd22670e8bd9e16d850f18aa9368dee70b937d390fa2936edc84151770",
    "native_runtime_raw_inference.sh":"a54806c180a0805835bc253908a2d6d3276677124384954f96ee041d0c0e6b38"}
CORE_FILES={"decision.json","baseline-stdout.bin","baseline-stderr.bin","replay-stdout.bin","replay-stderr.bin"}
NAMES={"admission.json","child.json","outer-stdout.bin","outer-stderr.bin","core"}


def pins_ok(p,attempt):
    require(type(attempt) is int and 1<=attempt<=999 and isinstance(p,dict) and set(p)==PINS
        and all(raw.hash_ok(x) for x in p.values()),"eight_external_pins_required")


def sources():
    vs=v.sources();require(all(vs.get(k)==h for k,h in V_FIXED.items()),"W_V_source_pin")
    return {**vs,**{"product/"+k:h for k,h in u.sources().items()},
        **{"tools/"+n:b.digest(ROOT/"tools"/n,2**20) for n in ("product_native_decision_replay.py","product_native_decision_replay.sh")}}


def gate_ok(g,disk):
    return u.cold.admission(g,disk) and o.bootstrap.admitted(g,disk) and g["available_ram_bytes"]>=o.m.MIN_RAM


def source_delta(j,q):
    # R verifies each complete tree before this comparison. Do not accept an
    # unexplained semantic/morphology/dependency change or a new test-only ELF.
    require(set(j)==b.J_NAMES and set(q)==b.Q_NAMES and all(raw.hash_ok(x) for x in (*j.values(),*q.values())),"J_Q_source_census")
    changed={n for n in j if j[n]!=q[n]}
    require(changed=={"src/lib.rs","src/main.rs","src/store.rs","tests/cli.rs"} and set(q)-set(j)=={"src/concept.rs","tests/resident_lookup.rs"},"J_Q_unexpected_source_delta")
    return dict(changed=sorted(changed),added=sorted(set(q)-set(j)),shared_unchanged=len(j)-len(changed))


def bound_v(attempt,p):
    """Caller has a fresh gate; reuse the full V verifier without another probe."""
    folder=v.out(attempt);h,_=v.u.json_file(folder,"evidence.json",p["v_sha256"])
    require(h["attempt"]==attempt,"V_attempt_binding")
    result=v.validate(folder,h,{k:p[k] for k in v.t.PIN_FIELDS})
    require(result["worker_response_chain_verified"] is True and result["raw_worker_result_verified"] is True
        and result["full_model_result_acceptance"] is False,"V_chain_required")
    c,_=v.u.json_file(folder,"child.json",h["child_sha256"]);n=c["native_result"]
    files=n["files"];d=folder/"worker-raw"
    values={k:raw.raw_file(d/k,expected=files[k]["sha256"]) for k in
        ("baseline-stdout.bin","response.json","decision.json","replay-stdout.bin")}
    q=raw.pinned_query();base=raw.baseline_value(values["baseline-stdout.bin"],q)
    response=raw.response_value(values["response.json"],base,n["artifact_manifest"])
    require(values["decision.json"]==raw.wire(response["decision"]) and
        raw.sha(values["response.json"])==result["worker_response_sha256"] and
        raw.sha(values["replay-stdout.bin"])==result["replay_stdout_sha256"] and
        base["request_sha256"]==result["request_sha256"],"V_raw_binding")
    replay=raw.replay_value(values["replay-stdout.bin"],base,response)
    v.u.json_file(folder,"evidence.json",p["v_sha256"])
    return dict(q=q,baseline=base,response=response,replay=replay,decision=values["decision.json"],
        identity=dict(evidence_sha256=p["v_sha256"],request_sha256=base["request_sha256"],
            **{k:raw.sha(x) for k,x in values.items()}))


def prerequisites(attempt,p):
    """Actual R/U/V acceptance; only callable after the current resource gate."""
    pins_ok(p,attempt)
    workflow=u.verify_completed(p["u_sha256"],p["r_lookup_sha256"])
    require(type(workflow["steps"]) is int and workflow["steps"]==21 and workflow["r_evidence_sha256"]==p["r_lookup_sha256"] and
        workflow["evidence_sha256"]==p["u_sha256"] and set(workflow["checkpoint_sha256"])=={"initial","approve","edit","revoke"} and
        all(raw.hash_ok(x) for x in workflow["checkpoint_sha256"].values()) and
        workflow["checkpoint_sha256"]["revoke"]==workflow["final_db_sha256"],"U_workflow_required")
    rr=b.read_json(r.OUT/"evidence.json",p["r_lookup_sha256"])
    ra=b.read_json(r.OUT/"admission.json",rr["admission_sha256"])
    build=r.verified_build(p["r_build_sha256"])
    require(equal(build,ra["build"]) and build["elf_path"]==Q_PATH,"R_build_lookup_binding")
    j=b.manifest(b.safe_under(ROOT,".local-slice-j/source-sha256.txt"),b.J_SHA,b.J_NAMES)
    delta=source_delta(j,build["source_sha256"])
    raw.fixed_inputs()
    prior=bound_v(attempt,p)
    summary=dict(build=build,workflow=dict(evidence_sha256=p["u_sha256"],steps=21,
        checkpoint_sha256=workflow["checkpoint_sha256"],final_db_sha256=workflow["final_db_sha256"]),
        v=prior["identity"],db_sha256=raw.old.PINS[raw.old.DB],source_delta=delta)
    return summary,prior


def commands(folder,q):
    # Exactly the fixed original DB used by V, never a modified U checkpoint.
    base=[raw.native_path(Q_PATH),"analyze","file:"+raw.native_path(raw.old.DB)+"?mode=ro&immutable=1",
        raw.native_path(".local-source-audit/gismu.txt"),raw.native_path(".local-source-audit/rafsi.txt"),q]
    return dict(baseline=base+["--baseline"],replay=base+[raw.native_path(raw.relative(folder)+"/core/decision.json")])


def execution_inputs(folder,summary,prior):
    # Rebind mutable filesystem paths immediately before/after each Q call.
    # This is an observation, not a filesystem immutability proof.
    require(b.elf_identity(b.safe_under(ROOT,Q_PATH))==summary["build"]["elf_sha256"],"Q_elf_changed")
    raw.fixed_inputs()
    require(raw.raw_file(folder/"core/decision.json")==prior["decision"],"V_decision_bytes_changed")


def parity(prior,base_raw,replay_raw,decision):
    require(decision==prior["decision"],"V_decision_bytes_changed")
    base=raw.baseline_value(base_raw,prior["q"])
    require(equal(base,prior["baseline"]),"Q_J_baseline_changed")
    replay=raw.replay_value(replay_raw,base,prior["response"])
    require(equal(replay,prior["replay"]),"Q_J_replay_changed")
    return dict(request_sha256=base["request_sha256"],decision_sha256=raw.sha(decision),
        baseline_sha256=raw.sha(base_raw),replay_sha256=raw.sha(replay_raw),q_j_parity_verified=True)


def process_receipt(proc,cmd,stdout,stderr,seconds):
    raw.success_process(proc)
    require(type(proc["elapsed_seconds"]) in (int,float) and 0<proc["elapsed_seconds"]<=seconds+5 and
        equal(proc,dict(exit_code=0,elapsed_seconds=proc["elapsed_seconds"],timeout=False,overflow=False,
            complete=True,command_sha256=raw.sha(raw.wire(cmd)),streams={"stdout":raw.identity(stdout),"stderr":raw.identity(stderr)})),"Q_process_binding")
    require(not stderr,"Q_unexpected_stderr")


def core_validate(folder,c,prior):
    core=folder/"core";raw.checked(core,True)
    require({x.name for x in core.iterdir()}==CORE_FILES|{"home","tmp"},"Q_core_census")
    for n in ("home","tmp"):raw.checked(core/n,True)
    data={k:raw.raw_file(core/k) for k in CORE_FILES};cmd=commands(folder,prior["q"])
    require(set(c["processes"])==set(cmd),"Q_process_census")
    for k in cmd:process_receipt(c["processes"][k],cmd[k],data[k+"-stdout.bin"],data[k+"-stderr.bin"],30)
    result=parity(prior,data["baseline-stdout.bin"],data["replay-stdout.bin"],data["decision.json"])
    require(equal(c["parity"],result) and equal(c["files"],{k:raw.identity(x) for k,x in data.items()}),"Q_raw_chain")
    for k,x in data.items():raw.raw_file(core/k,expected=raw.sha(x))
    require({x.name for x in core.iterdir()}==CORE_FILES|{"home","tmp"},"Q_post_census")
    return result


def header(a,attempt,p):
    pins_ok(p,attempt)
    require(set(a)=={"scope","attempt","pins","host","disk_free_bytes","sources","prerequisites"} and
        a["scope"]==SCOPE and type(a["attempt"]) is int and a["attempt"]==attempt and equal(a["pins"],p)
        and gate_ok(a["host"],a["disk_free_bytes"]),"W_admission")


def child(attempt,parent,ap):
    require(sys.platform=="linux" and str(ROOT)==raw.FIXED_ROOT and raw.hash_ok(ap),"W_linux_required")
    raw.checked(OUT,True);names={x.name for x in OUT.iterdir()}
    require({"admission.json"}<=names<={"admission.json","outer-stdout.bin","outer-stderr.bin"},"W_exclusive_attempt")
    for n in names:raw.checked(OUT/n)
    a,_=v.u.json_file(OUT,"admission.json",ap,2**20);p=a["pins"]
    c=dict(FLAGS,scope=SCOPE,attempt=attempt,admission_sha256=ap,complete=False,processes={},q_j_parity_verified=False)
    try:
        header(a,attempt,p);c.update(namespace=raw.old.namespace(parent),route_probe=raw.old.route_probe());o.validate_network(c)
        o.sample(OUT,c,"prerequisites",ram=o.m.MIN_RAM)
        require(sources()==a["sources"],"W_source_binding")
        before,prior=prerequisites(attempt,p);require(equal(before,a["prerequisites"]) and sources()==a["sources"],"W_prerequisites_changed")
        core=OUT/"core";core.mkdir();env=o.env_for(core);cmd=commands(OUT,prior["q"])
        raw.write_new(core/"decision.json",prior["decision"])
        for stage in ("baseline","replay"):
            o.sample(core,c,stage,ram=o.m.MIN_RAM)
            execution_inputs(OUT,before,prior)
            c["processes"][stage]=raw._capture(core,stage,cmd[stage],env,ROOT,30,native=True)
            raw.success_process(c["processes"][stage])
            require(not raw.raw_file(core/(stage+"-stderr.bin")),"Q_unexpected_stderr")
            if stage=="baseline":require(equal(raw.baseline_value(raw.raw_file(core/"baseline-stdout.bin"),prior["q"]),prior["baseline"]),"Q_J_baseline_changed")
        o.sample(core,c,"post",ram=o.m.MIN_RAM)
        execution_inputs(OUT,before,prior)
        after,post=prerequisites(attempt,p);require(equal(after,before) and post["decision"]==prior["decision"]
            and sources()==a["sources"] and equal(raw.old.namespace(parent),c["namespace"]) and
            equal(raw.old.route_probe(),c["route_probe"]),"W_post_inputs_changed")
        v.u.json_file(OUT,"admission.json",ap,2**20)
        c["files"]={k:raw.identity(raw.raw_file(core/k)) for k in CORE_FILES}
        c["parity"]=parity(prior,raw.raw_file(core/"baseline-stdout.bin"),raw.raw_file(core/"replay-stdout.bin"),raw.raw_file(core/"decision.json"))
        core_validate(OUT,c,prior);c.update(complete=True,q_j_parity_verified=True)
    except Exception as exc:
        c.update(complete=False,q_j_parity_verified=False,failure=type(exc).__name__)
    ch=o.bootstrap.write_new(OUT/"child.json",c)
    print(json.dumps(dict(child_sha256=ch,complete=c["complete"]),sort_keys=True))
    return 0 if c["complete"] else 2


def outer_command(attempt,ap):
    return ["wsl.exe","-d","Ubuntu","--","bash",raw.FIXED_ROOT+"/tools/product_native_decision_replay.sh",str(attempt),ap]


def validate(folder,h,p):
    """Current resource admission is mandatory before this read-only verifier."""
    raw.checked(folder,True);require({x.name for x in folder.iterdir()} in (NAMES,NAMES|{"evidence.json"}),"W_census")
    require(set(h)==set(FLAGS)|{"scope","attempt","pins","complete","q_j_parity_verified","admission_sha256","child_sha256","outer_process","post_host","post_disk_free_bytes"}
        and h["scope"]==SCOPE and h["complete"] is True and h["q_j_parity_verified"] is True and equal(h["pins"],p),"W_success_required")
    v.s.strict_flags(h,FLAGS);attempt=h["attempt"];pins_ok(p,attempt)
    require(gate_ok(h["post_host"],h["post_disk_free_bytes"]),"W_post_gate")
    a,_=v.u.json_file(folder,"admission.json",h["admission_sha256"],2**20);header(a,attempt,p)
    c,_=v.u.json_file(folder,"child.json",h["child_sha256"])
    require(set(c)==set(FLAGS)|{"scope","attempt","admission_sha256","complete","q_j_parity_verified","processes","namespace","route_probe","wsl_stages","files","parity"}
        and c["scope"]==SCOPE and type(c["attempt"]) is int and c["attempt"]==attempt and c["admission_sha256"]==h["admission_sha256"]
        and c["complete"] is True and c["q_j_parity_verified"] is True,"W_child_binding")
    v.s.strict_flags(c,FLAGS);o.validate_network(c);o.validate_stages(c,("prerequisites","baseline","replay","post"),o.m.MIN_RAM)
    stdout=raw.raw_file(folder/"outer-stdout.bin");stderr=raw.raw_file(folder/"outer-stderr.bin")
    process_receipt(h["outer_process"],outer_command(attempt,h["admission_sha256"]),stdout,stderr,980)
    expected=c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+v.u.canonical(dict(child_sha256=h["child_sha256"],complete=True))
    require(stdout==expected and sources()==a["sources"],"W_outer_or_source_binding")
    summary,prior=prerequisites(attempt,p);require(equal(summary,a["prerequisites"]),"W_prerequisite_binding")
    result=core_validate(folder,c,prior)
    # Both callers admitted before validation. Re-check fixed execution input
    # pins and bound external envelopes after reading Q raw files. The full
    # prerequisite verifiers themselves already re-check their payloads.
    execution_inputs(folder,summary,prior)
    for path,pin in ((v.out(attempt)/"evidence.json",p["v_sha256"]),(u.OUT/"evidence.json",p["u_sha256"]),
        (r.OUT/"evidence.json",p["r_lookup_sha256"]),(b.OUT/"evidence.json",p["r_build_sha256"])):
        raw.raw_file(path,expected=pin)
    require(sources()==a["sources"] and equal(core_validate(folder,c,prior),result),"W_post_raw")
    v.u.json_file(folder,"admission.json",h["admission_sha256"],2**20);v.u.json_file(folder,"child.json",h["child_sha256"])
    raw.raw_file(folder/"outer-stdout.bin",expected=raw.sha(stdout));raw.raw_file(folder/"outer-stderr.bin",expected=raw.sha(stderr))
    require({x.name for x in folder.iterdir()} in (NAMES,NAMES|{"evidence.json"}),"W_post_census")
    return dict(FLAGS,**result,scope=SCOPE,accepted_u_steps=21,q_replay_calls=2,external_pins=p,product_elf_sha256=summary["build"]["elf_sha256"])


def host(attempt,p):
    require(os.name=="nt","W_windows_required");pins_ok(p,attempt)
    OUT.parent.mkdir(exist_ok=True);raw.checked(OUT.parent,True);OUT.mkdir()
    h=dict(FLAGS,scope=SCOPE,attempt=attempt,pins=p,complete=False,q_j_parity_verified=False)
    try:
        from openvino_reference import resource_gate
        g=resource_gate();disk=shutil.disk_usage(OUT).free;h.update(host=g,disk_free_bytes=disk)
        require(gate_ok(g,disk),"W_host_gate")
        src=sources();summary,_=prerequisites(attempt,p);require(sources()==src,"W_source_binding")
        a=dict(scope=SCOPE,attempt=attempt,pins=p,host=g,disk_free_bytes=disk,sources=src,prerequisites=summary)
        ap=o.bootstrap.write_new(OUT/"admission.json",a);h["admission_sha256"]=ap
        h["outer_process"]=raw._capture(OUT,"outer",outer_command(attempt,ap),None,ROOT,980)
        raw.success_process(h["outer_process"])
        h["child_sha256"]=raw.sha(raw.raw_file(OUT/"child.json"))
        g2=resource_gate();d2=shutil.disk_usage(OUT).free;h.update(post_host=g2,post_disk_free_bytes=d2)
        require(gate_ok(g2,d2),"W_post_gate")
        h.pop("host");h.pop("disk_free_bytes");h.update(complete=True,q_j_parity_verified=True)
        validate(OUT,h,p)
    except Exception as exc:h.update(complete=False,q_j_parity_verified=False,failure=type(exc).__name__)
    pin=o.bootstrap.write_new(OUT/"evidence.json",h)
    print(json.dumps(dict(complete=h["complete"],evidence_sha256=pin)))
    return 0 if h["complete"] else 2


def verify_completed(attempt,p,pin):
    require(os.name=="nt" and raw.hash_ok(pin),"W_external_evidence_required");pins_ok(p,attempt)
    from openvino_reference import resource_gate
    require(gate_ok(resource_gate(),shutil.disk_usage(ROOT).free),"W_verify_gate")
    h,_=v.u.json_file(OUT,"evidence.json",pin);require(h["attempt"]==attempt,"W_attempt_binding")
    result=validate(OUT,h,p);v.u.json_file(OUT,"evidence.json",pin)
    return dict(result,evidence_sha256=pin)


def public_cli_uri_test(binary):
    """Actual CI-built production CLI URI compatibility, not fixed J/R ELF.

    Synthetic input only. Real analyze reaches the fixed morphology pin and
    refuses the synthetic source; this does not claim a production morphology
    success or run any test-only bridge.
    """
    require(sys.platform=="linux","public_Linux_CLI_required");binary=Path(binary).resolve()
    # Cargo's public build artifact can legitimately be hardlinked to deps/.
    # Operational Q identity is checked separately with the strict R verifier.
    require(binary.is_file() and os.access(binary,os.X_OK),"public_cli_executable")
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp).resolve();db=folder/"dictionary.sqlite";calls=0
        def run(*args,ok=True):
            nonlocal calls
            calls+=1;out=folder/("call-"+str(calls));out.mkdir()
            proc=raw._capture(out,"baseline",[str(binary),*map(str,args)],None,folder,10,native=True)
            require(proc["complete"] is True and proc["timeout"] is False and proc["overflow"] is False and type(proc["exit_code"]) is int,"public_process")
            stdout=raw.raw_file(out/"baseline-stdout.bin");stderr=raw.raw_file(out/"baseline-stderr.bin")
            require((proc["exit_code"]==0 and not stderr) if ok else (proc["exit_code"]!=0 and bool(stderr)),"public_exit")
            return stdout if ok else stderr
        def data(sense,gloss):
            rows=[dict(source_id="fixture",sense_id=sense,word="melbi",language="ja",kind="gismu",gloss=gloss)]
            rp=folder/(sense+"-rows.json");mp=folder/(sense+"-manifest.json");payload=raw.wire(rows)
            raw.write_new(rp,payload);raw.write_new(mp,raw.wire(dict(schema_version=1,sha256=raw.sha(payload),row_count=1,source_id="fixture",language="ja",canonical_url="https://example.invalid/fixture",revision="public-"+sense,license_status="local_use_permitted")))
            return mp,rp
        mp,rp=data("a","美しい");run("import",db,mp,rp)
        before=raw.sha(db.read_bytes());uri="file:"+db.as_posix()+"?mode=ro&immutable=1"
        plain=run("lookup",db,"美しい");readonly=run("lookup",uri,"美しい")
        require(equal(raw.ls.strict_json(plain),raw.ls.strict_json(readonly)) and len(raw.ls.strict_json(readonly)["candidates"])>0,"public_uri_lookup_parity")
        mp,rp=data("b","別の語義")
        require(b"readonly" in run("import",uri,mp,rp,ok=False).lower(),"public_uri_write_refusal")
        g=folder/"gismu.txt";rf=folder/"rafsi.txt";raw.write_new(g,b"melbi");raw.write_new(rf,b"mel melbi")
        require(b"dictionary hash mismatch" in run("analyze",uri,g,rf,"美しい","--baseline",ok=False),"public_production_morphology_pin")
        missing=folder/"missing.sqlite";run("lookup","file:"+missing.as_posix()+"?mode=ro&immutable=1","美しい",ok=False)
        require(not missing.exists(),"public_uri_missing_created")
        require(raw.sha(db.read_bytes())==before,"public_uri_db_changed");u.ck.no_sidecars(db)
        print(json.dumps(dict(scope="public synthetic actual CI Rust CLI URI",cli_calls=calls,readonly_lookup_parity=True,write_refused=True,
            production_morphology_success=False,fixed_j_elf_executed=False,real_q_elf_executed=False,new_model_inference=False)))


class Tests(unittest.TestCase):
    def test_parity_and_nonadoption(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=raw.Tests.public_fixture(Path(tmp).resolve()/".local-slice-v/fixture")
            p=dict(q=f["q"],baseline=f["b"],response=f["v"],replay=f["r"],decision=f["data"]["decision.json"])
            b0=f["data"]["baseline-stdout.bin"];r0=f["data"]["replay-stdout.bin"]
            self.assertTrue(parity(p,b0,r0,p["decision"])["q_j_parity_verified"])
            with self.assertRaises(ValueError):parity(p,b0,r0,p["decision"]+b" ")
            with self.assertRaises(ValueError):parity(p,b0,raw.wire(dict(f["r"],result=dict(f["r"]["result"],approval_status="approved"))),p["decision"])
            with self.assertRaises(ValueError):parity(p,raw.wire(dict(f["b"],request_sha256="0"*64)),r0,p["decision"])
            self.assertFalse(FLAGS["new_model_inference"]);self.assertFalse(FLAGS["approval"]);self.assertFalse(FLAGS["full_model_result_acceptance"])

    def test_external_pin_census(self):
        p={k:"a"*64 for k in PINS};pins_ok(p,1)
        for key in p:
            with self.assertRaises(ValueError):pins_ok({k:x for k,x in p.items() if k!=key},1)
        with self.assertRaises(ValueError):pins_ok(p,True)

    def test_actual_capture_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve();cmd=[sys.executable,"-B","-c","print('public')"]
            receipt=raw._capture(folder,"baseline",cmd,None,folder,5)
            out=raw.raw_file(folder/"baseline-stdout.bin");err=raw.raw_file(folder/"baseline-stderr.bin")
            process_receipt(receipt,cmd,out,err,5)
            with self.assertRaises(ValueError):process_receipt(dict(receipt,command_sha256="0"*64),cmd,out,err,5)
            with self.assertRaises(ValueError):process_receipt(receipt,cmd,out+b"x",err,5)

    def test_prerequisite_crosswalk(self):
        p={k:raw.sha(k.encode()) for k in PINS};f={"identity":{"fixture":True}}
        checkpoints={k:raw.sha(k.encode()) for k in ("initial","approve","edit","revoke")}
        wf=dict(steps=21,evidence_sha256=p["u_sha256"],r_evidence_sha256=p["r_lookup_sha256"],checkpoint_sha256=checkpoints,final_db_sha256=checkpoints["revoke"])
        j={n:raw.sha(n.encode()) for n in b.J_NAMES};q=dict(j,**{"src/main.rs":"a"*64,"src/store.rs":"b"*64,"src/lib.rs":"e"*64,"tests/cli.rs":"d"*64,"tests/resident_lookup.rs":"c"*64,"src/concept.rs":"f"*64})
        build=dict(evidence_sha256=p["r_build_sha256"],elf_path=Q_PATH,elf_sha256="a"*64,source_sha256=q)
        with ExitStack() as st:
            st.enter_context(patch.object(u,"verify_completed",return_value=wf))
            st.enter_context(patch.object(b,"read_json",side_effect=lambda path,pin:dict(admission_sha256="b"*64) if path.name=="evidence.json" else dict(build=build)))
            br=st.enter_context(patch.object(r,"verified_build",return_value=build))
            st.enter_context(patch.object(b,"safe_under",return_value=Path("synthetic-manifest")));st.enter_context(patch.object(b,"manifest",return_value=j))
            st.enter_context(patch.object(raw,"fixed_inputs"));bv=st.enter_context(patch(__name__+".bound_v",return_value=f))
            accepted,prior=prerequisites(1,p);self.assertEqual(accepted["build"],build);self.assertIs(prior,f)
            bv.reset_mock();br.return_value=dict(build,elf_sha256="c"*64)
            with self.assertRaisesRegex(ValueError,"R_build_lookup_binding"):prerequisites(1,p)
            bv.assert_not_called()
        self.assertEqual(source_delta(j,q)["shared_unchanged"],11)
        without_cli=dict(q);without_cli["tests/cli.rs"]=j["tests/cli.rs"]
        with self.assertRaisesRegex(ValueError,"J_Q_unexpected_source_delta"):source_delta(j,without_cli)
        with self.assertRaisesRegex(ValueError,"J_Q_unexpected_source_delta"):source_delta(j,dict(q,**{"src/semantic.rs":"e"*64}))

    def test_host_child_parent_chain(self):
        # Mock only physical/external prerequisites and Q launch. Real bytes,
        # child/parent schemas, process hashes, replay/parity and census validate.
        from types import SimpleNamespace
        p={k:raw.sha(k.encode()) for k in PINS};src={"fixture":"a"*64}
        gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
        denied=dict(gate,available_ram_bytes=o.m.MIN_RAM-1)
        net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
        stages=dict(cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,disk_free_bytes=10*o.GIB)
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as st:
            root=Path(tmp).resolve();folder=root/".local-slice-w/q-v-replay-v1"
            f=raw.Tests.public_fixture(root/".local-slice-v/fixture")
            prior=dict(q=f["q"],baseline=f["b"],response=f["v"],replay=f["r"],decision=f["data"]["decision.json"])
            summary=dict(build=dict(elf_sha256="a"*64),fixture=True)
            st.enter_context(patch(__name__+".ROOT",root));st.enter_context(patch(__name__+".OUT",folder));st.enter_context(patch.object(raw,"ROOT",root))
            st.enter_context(patch.object(raw,"FIXED_ROOT",str(root)));st.enter_context(patch(__name__+".sources",return_value=src))
            pre=st.enter_context(patch(__name__+".prerequisites",return_value=(summary,prior)))
            st.enter_context(patch(__name__+".execution_inputs"))
            # External success receipts are not present in the public fixture.
            actual_raw_file=raw.raw_file
            outside={v.out(1)/"evidence.json",u.OUT/"evidence.json",r.OUT/"evidence.json",b.OUT/"evidence.json"}
            st.enter_context(patch.object(raw,"raw_file",side_effect=lambda path,*a,**kw:b"mock external receipt" if path in outside else actual_raw_file(path,*a,**kw)))
            st.enter_context(patch(__name__+".os",SimpleNamespace(name="nt")))
            st.enter_context(patch.object(shutil,"disk_usage",return_value=SimpleNamespace(free=10*o.GIB)))
            gm=st.enter_context(patch("openvino_reference.resource_gate",return_value=gate))
            st.enter_context(patch.object(raw.old,"namespace",return_value=net));st.enter_context(patch.object(raw.old,"route_probe",return_value=dict(ipv4=101,ipv6=99)))
            st.enter_context(patch.object(o,"sample",side_effect=lambda folder,report,stage,ram:report.setdefault("wsl_stages",{}).update({stage:stages})))
            def receipt(path,stage,cmd,out,err=b""):
                raw.write_new(path/(stage+"-stdout.bin"),out);raw.write_new(path/(stage+"-stderr.bin"),err)
                return dict(exit_code=0,elapsed_seconds=.1,timeout=False,overflow=False,complete=True,command_sha256=raw.sha(raw.wire(cmd)),streams={"stdout":raw.identity(out),"stderr":raw.identity(err)})
            def capture(path,stage,cmd,env,cwd,seconds,**kwargs):
                if stage!="outer":return receipt(path,stage,cmd,f["data"][stage+"-stdout.bin"])
                with patch(__name__+".sys",SimpleNamespace(platform="linux")),redirect_stdout(io.StringIO()) as emitted:
                    self.assertEqual(child(1,"net:[1]",cmd[-1]),0)
                return receipt(path,stage,cmd,b"net:[1]\n"+emitted.getvalue().encode("ascii"))
            cap=st.enter_context(patch.object(raw,"_capture",side_effect=capture))
            with redirect_stdout(io.StringIO()):self.assertEqual(host(1,p),0)
            self.assertEqual(cap.call_count,3);h=raw.raw_file(folder/"evidence.json");pin=raw.sha(h)
            result=verify_completed(1,p,pin);self.assertEqual(result["q_replay_calls"],2);self.assertEqual(result["accepted_u_steps"],21)
            self.assertFalse(result["new_model_inference"]);self.assertFalse(result["approval"])
            for k in ("decision.json","baseline-stdout.bin","replay-stdout.bin"):
                path=folder/"core"/k;data=path.read_bytes();path.write_bytes(data+b"x")
                with self.assertRaises(ValueError):verify_completed(1,p,pin)
                path.write_bytes(data)
            gm.return_value=denied;pre.reset_mock();cap.reset_mock()
            with self.assertRaisesRegex(ValueError,"W_verify_gate"):verify_completed(1,p,pin)
            pre.assert_not_called();cap.assert_not_called()


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__);g=parser.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true");g.add_argument("--child",nargs=3);g.add_argument("--public-cli-test",metavar="BINARY")
    parser.add_argument("--attempt",type=int)
    for k in sorted(PINS):parser.add_argument("--"+k.replace("_","-"))
    a=parser.parse_args()
    if a.self_test:raise SystemExit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.public_cli_test:public_cli_uri_test(a.public_cli_test);raise SystemExit(0)
    if a.child:raise SystemExit(child(int(a.child[0]),a.child[1],a.child[2]))
    raise SystemExit(host(a.attempt,{k:getattr(a,k) for k in PINS}))

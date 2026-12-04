"""U: actual Q workflow with independently replayable SQLite state transitions.

Retains T/S receipt formats in a separate core directory; no historical
output/source edits. Explicit host admission, no new queries or inference.
"""
import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path
import tempfile
from unittest.mock import patch

import product_workflow_checkpoints as ck

t=ck.t;s=ck.s;b=ck.b;r=s.r;cold=s.cold;require=s.require
ROOT=s.ROOT
OUT=ROOT/".local-slice-u/product-workflow-v1"
CORE=OUT/"core"
CHILD=CORE/"child"
CHECK=OUT/"checkpoints"
FLAGS=dict(t.FLAGS,formal_stage_performance_gate=False)
SCOPE="U Q exposed workflow, four actual SQLite state checks; diagnostic stage times only"
FIXED_T={"product_workflow_admission.py":"84b18805a16e925fe714a3fff06040639db5f04af55259be34a89a86fb16c1c1",
         "product_workflow_admission.sh":"8fb215f2d4bfa05f3cf43931849189e612466b09e5277eae499a677e734b2b27"}


def sources():
    old=t.runner_pins();require(all(old.get(k)==v for k,v in FIXED_T.items()),"T_source_pin")
    return dict(old,**{n:b.digest(b.safe_under(ROOT,"tools/"+n),2**20) for n in
         ("product_workflow_checkpoints.py","product_workflow_checkpointed.py","product_workflow_checkpointed.sh")})


def timing_ok(x):
    return type(x) in (int,float) and math.isfinite(x) and 0<x<=800


def child(parent,ap):
    require(sys.platform=="linux","linux_required")
    for folder in (OUT,CORE,CHILD,CHECK):b.checked(folder,True)
    require({p.name for p in OUT.iterdir()}=={"admission.json","core","checkpoints"} and
            {p.name for p in CORE.iterdir()}=={"admission.json","child"} and
            {p.name for p in CHILD.iterdir()}=={"admission.json"} and not list(CHECK.iterdir()),"exclusive_output")
    outer=b.read_json(OUT/"admission.json",ap)
    require(set(outer)=={"sources","core_admission_sha256","r_evidence_sha256"} and outer["sources"]==sources(),"u_admission")
    ca=b.read_json(CORE/"admission.json",outer["core_admission_sha256"])
    require(set(ca)=={"runner","child_admission_sha256","r_evidence_sha256"} and ca["runner"]==t.runner_pins() and ca["r_evidence_sha256"]==outer["r_evidence_sha256"],"core_binding")
    sap=ca["child_admission_sha256"];a=b.read_json(CHILD/"admission.json",sap)
    report=dict(s.FLAGS,complete=False,scope=s.SCOPE,admission_sha256=sap,steps=[])
    extra=dict(complete=False,admission_sha256=ap,cli_elapsed_s={},checkpoint_elapsed_s={},checkpoint_sha256={})
    s.OUT=CHILD
    admitted=False
    def stage_gate():
        nonlocal admitted
        admitted=False
        sample=s.resources()
        admitted=True
        return sample
    try:
        require(set(a)=={"host","disk","r","sources"} and cold.admission(a["host"],a["disk"]) and a["r"]["r_evidence_sha256"]==outer["r_evidence_sha256"],"s_admission")
        report["namespace"]=cold.namespace(parent);report["route_probe"]=cold.route_probe()
        r.network_ok(report["namespace"],report["route_probe"])
        report["resources"]=stage_gate()
        require(s.pins()==a["sources"] and s.accept_r(outer["r_evidence_sha256"])==a["r"],"input_binding")
        s.m.readonly();c=s.fixture_context()
        db=CHILD/"fixture.sqlite";cold.prior.snapshot(ROOT/s.m.DB,db)
        report["initial_db_sha256"]=s.db_hash(db)
        def checkpoint(name,expected):
            nonlocal admitted
            stage_gate();start=time.perf_counter()
            try:ck.copy_checkpoint(db,CHECK/(name+".sqlite"),expected)
            except Exception:
                admitted=False
                raise
            extra["checkpoint_elapsed_s"][name]=time.perf_counter()-start
            extra["checkpoint_sha256"][name]=expected
        checkpoint("initial",report["initial_db_sha256"])
        exe=ROOT/a["r"]["build"]["elf_path"]
        def call(name,args,ok=True,mutates=False):
            sample=stage_gate();before=s.db_hash(db);code=None;failure=None
            start=time.perf_counter()
            try:
                with (CHILD/(name+".out")).open("xb") as out,(CHILD/(name+".err")).open("xb") as err:
                    code=s.capture([str(exe),*map(str,args)],out,err)
            except Exception as exc:failure=type(exc).__name__
            extra["cli_elapsed_s"][name]=time.perf_counter()-start
            _,out=b.digest(CHILD/(name+".out"),s.CAP,True);_,err=b.digest(CHILD/(name+".err"),s.CAP,True)
            row=dict(name=name,command_sha256=s.command_sha(args),expected_exit=0 if ok else 1,
                exit_code=code,stdout_sha256=s.sha(out),stderr_sha256=s.sha(err),db_before=before,
                db_after=s.db_hash(db),resources=sample)
            if failure is not None:row["failure"]=failure
            cold.write_new(CHILD/(name+".json"),row);report["steps"].append(name)
            require(failure is None,"capture_failed")
            value=s.validate_step(row,name,args,ok,mutates,before,out,err)
            if name in ("approve","edit"):checkpoint(name,row["db_after"])
            return value
        def invalid(model,bad):
            p=CHILD/(model+"-invalid.json");s.write_raw(p,r.canonical(bad));return p
        report["classifications"]=s.workflow(call,CHILD,c,invalid)
        report["final_db_sha256"]=s.db_hash(db);r.check_backup(db)
        stage_gate()
        require(cold.namespace(parent)==report["namespace"],"namespace_changed")
        extra["checkpoint_sha256"]["revoke"]=report["final_db_sha256"]
        report["complete"]=extra["complete"]=True
    except Exception as exc:
        report.update(complete=False,failure=type(exc).__name__);extra.update(complete=False,failure=type(exc).__name__)
    finally:
        try:
            require(sources()==outer["sources"] and
                    b.digest(CHILD/"admission.json",65536)==sap and b.digest(CORE/"admission.json",65536)==outer["core_admission_sha256"] and
                    b.digest(OUT/"admission.json",65536)==ap,"post_pins")
            # A failed stage gate must not initiate further real artifact reads.
            if admitted:
                require(s.pins()==a["sources"],"post_pins")
            else:
                extra["private_postpins_unchecked"]=True
        except Exception:
            report.update(complete=False,failure="post_pins_failed");extra.update(complete=False,failure="post_pins_failed")
    h=cold.write_new(CHILD/"child.json",report)
    extra["child_sha256"]=h;cold.write_new(OUT/"checkpoint-report.json",extra)
    print(json.dumps(dict(child_sha256=h,complete=report["complete"])))
    return 0 if report["complete"] else 2


def check_extra(folder,extra,ap,core_report,expected_r):
    require(set(extra)=={"complete","admission_sha256","cli_elapsed_s","checkpoint_elapsed_s","checkpoint_sha256","child_sha256"} and
            extra["complete"] is True and extra["admission_sha256"]==ap and extra["child_sha256"]==core_report["child_sha256"],"checkpoint_receipt")
    require(set(extra["cli_elapsed_s"])==set(ck.NAMES) and set(extra["checkpoint_elapsed_s"])==set(ck.CHECKPOINTS) and
            all(timing_ok(v) for v in (*extra["cli_elapsed_s"].values(),*extra["checkpoint_elapsed_s"].values())),"stage_times")
    core=folder/"core";ch=core/"child";report=b.read_json(ch/"child.json",extra["child_sha256"])
    h=b.digest(ch/"history.out",s.CAP,True)[1];history=s.m.ls.strict_json(h)["history"]
    # Actual state verification, not only equality of receipt strings.
    pins=ck.verify(folder/"checkpoints",ch,r.OUT/"fixture.sqlite",s.fixture_context(),report,history)
    require(pins==extra["checkpoint_sha256"],"checkpoint_receipt_pins")
    return pins


def check_proof(folder):
    ch=folder/"core"/"child"
    def read(name):return s.m.ls.strict_json(b.digest(ch/(name+".out"),s.CAP,True)[1])
    ck.proof_binding(s.fixture_context(),read("history")["history"],read("compose"),read("decompose"),read("approve"),
                     [read("lookup_approved"),read("lookup_edited")],tuple(s.m.PINS[n] for n in
                      (".local-source-audit/gismu.txt",".local-source-audit/rafsi.txt")))


def validate(folder,report,expected_r):
    require(set(report)==set(FLAGS)|{"complete","scope","admission_sha256","core_evidence_sha256","checkpoint_report_sha256"} and
            report["complete"] is True and report["scope"]==SCOPE and all(type(report[k]) is type(v) and report[k]==v for k,v in FLAGS.items()),"u_success")
    b.checked(folder,True)
    names={p.name for p in folder.iterdir()};expected={"admission.json","core","checkpoints","checkpoint-report.json"}
    require(names==expected or names==expected|{"evidence.json"},"u_census")
    ap=report["admission_sha256"];a=b.read_json(folder/"admission.json",ap)
    require(set(a)=={"sources","core_admission_sha256","r_evidence_sha256"} and a["r_evidence_sha256"]==expected_r and a["sources"]==sources(),"u_binding")
    core=folder/"core";tr=b.read_json(core/"evidence.json",report["core_evidence_sha256"])
    require(tr["admission_sha256"]==a["core_admission_sha256"],"core_admission_pin")
    result=t.check_success(core,tr,expected_r)
    extra=b.read_json(folder/"checkpoint-report.json",report["checkpoint_report_sha256"])
    pins=check_extra(folder,extra,ap,tr,expected_r)
    check_proof(folder)
    require(b.digest(folder/"admission.json",65536)==ap and sources()==a["sources"] and
            b.digest(core/"evidence.json",65536)==report["core_evidence_sha256"] and
            b.digest(folder/"checkpoint-report.json",65536)==report["checkpoint_report_sha256"] and
            t.manifest(core/"child")==tr["child_files"],"u_post_pins")
    return dict(result,checkpoint_sha256=pins,cli_elapsed_s=extra["cli_elapsed_s"],checkpoint_elapsed_s=extra["checkpoint_elapsed_s"],**{"formal_stage_performance_gate":False})


def verify_completed(pin,expected_r):
    """Read-only, externally anchored; only after independent resource admission."""
    require(all(isinstance(h,str) and b.HEX.fullmatch(h) for h in (pin,expected_r)),"external_pins")
    result=validate(OUT,b.read_json(OUT/"evidence.json",pin),expected_r)
    require(b.digest(OUT/"evidence.json",65536)==pin,"evidence_changed")
    return dict(result,evidence_sha256=pin)


def host(pin):
    require(os.name=="nt" and isinstance(pin,str) and b.HEX.fullmatch(pin),"host_pin")
    OUT.parent.mkdir(exist_ok=True);b.checked(OUT.parent,True);OUT.mkdir()
    report=dict(FLAGS,complete=False,scope=SCOPE)
    try:
        from openvino_reference import resource_gate
        g=resource_gate();disk=shutil.disk_usage(OUT).free
        require(cold.admission(g,disk),"host_gate")
        CORE.mkdir();CHILD.mkdir();CHECK.mkdir()
        sa=dict(host=g,disk=disk,r=s.accept_r(pin),sources=s.pins())
        sap=cold.write_new(CHILD/"admission.json",sa)
        ca=dict(runner=t.runner_pins(),child_admission_sha256=sap,r_evidence_sha256=pin)
        cap=cold.write_new(CORE/"admission.json",ca)
        ap=cold.write_new(OUT/"admission.json",dict(sources=sources(),core_admission_sha256=cap,r_evidence_sha256=pin))
        report["admission_sha256"]=ap
        try:
            proc=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash","/mnt/d/Codex/lojban-lexigen/tools/product_workflow_checkpointed.sh",ap],cwd=ROOT,capture_output=True,timeout=800)
            out,err,code=proc.stdout,proc.stderr,proc.returncode
        except subprocess.TimeoutExpired as e:out,err,code=e.stdout or b"",e.stderr or b"",None
        op=s.write_raw(CORE/"stdout.raw",out[:t.STREAM_CAP]);ep=s.write_raw(CORE/"stderr.raw",err[:t.STREAM_CAP])
        report["child_exit_code_observed"]=code
        require(len(out)<=t.STREAM_CAP and len(err)<=t.STREAM_CAP,"shell_stream_cap")
        cp=b.digest(CHILD/"child.json",65536);parent=t.shell_binding(out,err,code,cp)
        # Fresh stage gate, only within the admitted attempt. No retry if refused.
        require(cold.admission(resource_gate(),shutil.disk_usage(OUT).free),"host_post_gate")
        tr=dict(t.FLAGS,complete=True,scope=t.SCOPE,admission_sha256=cap,child_sha256=cp,
            stdout_sha256=op,stderr_sha256=ep,child_exit_code=code,shell_parent_namespace=parent,child_files=t.manifest(CHILD))
        # Only publish the T-compatible core receipt after its full replay.
        t.check_success(CORE,tr,pin)
        require(cold.admission(resource_gate(),shutil.disk_usage(OUT).free),"host_checkpoint_gate")
        eh=b.digest(OUT/"checkpoint-report.json",65536)
        check_extra(OUT,b.read_json(OUT/"checkpoint-report.json",eh),ap,tr,pin)
        check_proof(OUT)
        require(b.digest(OUT/"admission.json",65536)==ap and sources()==b.read_json(OUT/"admission.json",ap)["sources"] and
                b.digest(OUT/"checkpoint-report.json",65536)==eh and t.manifest(CHILD)==tr["child_files"],"u_host_post_pins")
        ch=cold.write_new(CORE/"evidence.json",tr)
        report.pop("child_exit_code_observed")
        report.update(complete=True,core_evidence_sha256=ch,checkpoint_report_sha256=eh)
    except Exception as e:
        report.update(complete=False,failure=type(e).__name__)
        if "admission_sha256" not in report and "g" in locals():report.update(host_gate=g,disk_free_bytes=disk)
    h=cold.write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(complete=report["complete"],evidence_sha256=h)))
    return 0 if report["complete"] else 2


class Tests(unittest.TestCase):
    def test_times(self):
        for v in (True,0,-1,float("inf"),float("nan"),801,"1"):self.assertFalse(timing_ok(v))
        self.assertTrue(timing_ok(.01))

    def test_checkpoints_reject_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);ref=p/"reference.sqlite";ref.write_bytes(b"synthetic")
            with self.assertRaisesRegex(ValueError,"step_census"):ck.verify(p,p,p,{},dict(steps=[]),[])
            with self.assertRaisesRegex(ValueError,"checkpoint_census"):ck.verify(p,p,ref,{},dict(steps=list(ck.NAMES)),[])

    def test_full_public_checkpoint_chain(self):
        # S and T's existing full synthetic workflow. Reuse actual DB writes,
        # S parent replay and real U checkpoint verification (no native ELF).
        import product_workflow_regression as reg
        import sqlite3
        from contextlib import closing
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);core=folder/"core";core.mkdir();ch=core/"child";ch.mkdir()
            checkpoints=folder/"checkpoints";checkpoints.mkdir()
            reference=folder/"reference";reference.mkdir()
            reg.setup_db(reference/"fixture.sqlite")
            original=reg.cli_fixture
            def capture(name,db,c):
                if name==ck.NAMES[0]:ck.copy_checkpoint(db,checkpoints/"initial.sqlite",s.db_hash(db))
                result=original(name,db,c)
                if name=="approve":
                    # T mock used jbo, real Rust stores und for local lujvo.
                    with closing(sqlite3.connect(db)) as conn:
                        conn.execute("UPDATE senses SET language='und' WHERE source_id='approved'");conn.commit()
                if name in ("approve","edit"):ck.copy_checkpoint(db,checkpoints/(name+".sqlite"),s.db_hash(db))
                return result
            with patch.object(reg,"cli_fixture",side_effect=capture):report,ap,c=reg.fixture(ch)
            reg.replay(ch,report,ap,c)
            history=s.m.ls.strict_json((ch/"history.out").read_bytes())["history"]
            pins=ck.verify(checkpoints,ch,reference/"fixture.sqlite",c,report,history)
            self.assertEqual(set(pins),{"initial","approve","edit","revoke"})
            cp=b.digest(ch/"child.json",65536);outer="e"*64
            extra=dict(complete=True,admission_sha256=outer,cli_elapsed_s={n:.01 for n in ck.NAMES},
                       checkpoint_elapsed_s={n:.01 for n in ck.CHECKPOINTS},checkpoint_sha256=pins,child_sha256=cp)
            with patch.object(r,"OUT",reference),patch.object(s,"fixture_context",return_value=c):
                self.assertEqual(check_extra(folder,extra,outer,dict(child_sha256=cp),"a"*64),pins)
                with self.assertRaisesRegex(ValueError,"stage_times"):
                    check_extra(folder,dict(extra,cli_elapsed_s={}),outer,dict(child_sha256=cp),"a"*64)
            p=checkpoints/"edit.sqlite"
            with closing(sqlite3.connect(p)) as conn:
                conn.execute("UPDATE senses SET gloss='tampered' WHERE source_id='approved'");conn.commit()
            with self.assertRaisesRegex(ValueError,"checkpoint_hash"):ck.verify(checkpoints,ch,reference/"fixture.sqlite",c,report,history)
            # Rehash the affected stage and all subsequent unchanged receipts.
            old=pins["edit"];new=s.db_hash(p)
            for name in ck.NAMES:
                path=ch/(name+".json");row=b.read_json(path)
                for field in ("db_before","db_after"):
                    if row[field]==old:row[field]=new
                path.write_bytes(r.canonical(row))
            with self.assertRaisesRegex(ValueError,"live_row"):ck.verify(checkpoints,ch,reference/"fixture.sqlite",c,report,history)


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true");g.add_argument("--child",nargs=2)
    p.add_argument("--r-evidence-sha256");a=p.parse_args()
    if a.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.child:sys.exit(child(*a.child))
    sys.exit(host(a.r_evidence_sha256))

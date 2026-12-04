"""T: retain independently observed shell framing and bind all S child files.

Explicit future host execution only. Historical S output and runner untouched.
No formal quality/performance credit or authority to disclose local evidence.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import product_workflow_replay as s

ROOT=s.ROOT
OUT=ROOT/".local-slice-t/product-workflow-v1"
CHILD=OUT/"child"
b=s.b
r=s.r
cold=s.cold
require=s.require
FLAGS=dict(s.FLAGS,formal_release_gate=False)
S_PINS={"product_workflow_replay.py":"8e1725eb6795060540bb20bb45159cbf516313205f931330a55ac516215c0d93",
        "product_workflow_replay.sh":"1da58c46d55fb3779797aad7ee76c9501813a77c690eac6df8c3768eff5f870f"}
STREAM_CAP=65536
SCOPE="T retained parent framing and all S workflow child artifacts; exposed regression only"


def runner_pins():
    result={n:b.digest(b.safe_under(ROOT,"tools/"+n),2**20) for n in
            (*S_PINS,"product_workflow_admission.py","product_workflow_admission.sh")}
    require(all(result[n]==h for n,h in S_PINS.items()),"s_runner_pin")
    return result


def manifest(folder):
    b.checked(folder,True)
    files=list(folder.iterdir())
    require(0<len(files)<=70,"child_file_budget")
    result={}
    for p in files:
        name=p.name
        require(name=="fixture.sqlite" or (name.endswith((".json",".out",".err")) and
                name.replace("_","").replace("-","").replace(".","").isascii() and
                name.replace("_","").replace("-","").replace(".","").isalnum()),"child_filename")
        cap=512*2**20 if name=="fixture.sqlite" else s.CAP if name.endswith((".out",".err")) else 65536
        result[name]=b.digest(p,cap)
    return result


def base_parity(final,reference):
    """Compare logical dictionary and provenance contents after CRUD.

    Never write either DB. History is checked separately by S.replay.
    FTS token rows are compared, not SQLite physical page layout.
    """
    for p in (final,reference):
        b.checked(p)
    tables={"senses":"id,source_id,sense_id,word,language,kind,gloss,approved",
            "snapshots":"sha256,row_count,manifest",
            "snapshot_senses":"sha256,sense_row",
            "search_fts":"rowid,tokens"}
    with closing(sqlite3.connect(final.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        db.execute("ATTACH DATABASE ? AS prior",(reference.resolve().as_uri()+"?mode=ro&immutable=1",))
        db.execute("PRAGMA query_only=ON")
        for table,cols in tables.items():
            a="SELECT "+cols+" FROM main."+table
            z="SELECT "+cols+" FROM prior."+table
            require(db.execute("SELECT count(*) FROM main."+table).fetchone()==
                    db.execute("SELECT count(*) FROM prior."+table).fetchone(),"base_count_changed")
            require(db.execute(a+" EXCEPT "+z+" LIMIT 1").fetchone() is None and
                    db.execute(z+" EXCEPT "+a+" LIMIT 1").fetchone() is None,"base_content_changed")


def shell_binding(out,err,code,cp):
    require(type(code) is int and code==0 and not err,"child_process")
    require(isinstance(cp,str) and b.HEX.fullmatch(cp),"child_sha")
    parent,msg=r.shell_message(out)
    require(msg==dict(child_sha256=cp,complete=True) and msg.get("complete") is True,"shell_child_binding")
    return parent


def check_success(folder,report,expected_r):
    """Revalidate an admitted host outcome; caller must first meet resource gate."""
    require(set(report)==set(FLAGS)|{"complete","scope","admission_sha256","child_sha256",
            "stdout_sha256","stderr_sha256","child_exit_code","shell_parent_namespace","child_files"}
            and report["complete"] is True and report["scope"]==SCOPE and
            all(type(report[k]) is type(v) and report[k]==v for k,v in FLAGS.items()),"t_success_schema")
    b.checked(folder,True)
    expected={"admission.json","child","stdout.raw","stderr.raw"}
    names={p.name for p in folder.iterdir()}
    require(names==expected or names==expected|{"evidence.json"},"t_output_census")
    a=b.read_json(folder/"admission.json",report["admission_sha256"])
    require(set(a)=={"runner","child_admission_sha256","r_evidence_sha256"} and
            a["runner"]==runner_pins() and a["r_evidence_sha256"]==expected_r,"t_admission")
    child=folder/"child"; ap=a["child_admission_sha256"]
    admission=b.read_json(child/"admission.json",ap)
    require(set(admission)=={"host","disk","r","sources"} and
            cold.admission(admission["host"],admission["disk"]) and
            admission["sources"]==s.pins() and admission["r"]==s.accept_r(expected_r),"s_admission")
    h,out=b.digest(folder/"stdout.raw",STREAM_CAP,True)
    k,err=b.digest(folder/"stderr.raw",STREAM_CAP,True)
    require(h==report["stdout_sha256"] and k==report["stderr_sha256"],"parent_stream_pin")
    cp=report["child_sha256"]
    parent=shell_binding(out,err,report["child_exit_code"],cp)
    require(parent==report["shell_parent_namespace"],"parent_namespace_pin")
    require(manifest(child)==report["child_files"],"all_child_files_pin")
    cr=b.read_json(child/"child.json",cp)
    s.replay(child,cr,admission,ap,parent,s.fixture_context())
    base_parity(child/"fixture.sqlite",r.OUT/"fixture.sqlite")
    require(manifest(child)==report["child_files"] and
            b.digest(folder/"admission.json",65536)==report["admission_sha256"] and
            b.digest(folder/"stdout.raw",STREAM_CAP)==h and b.digest(folder/"stderr.raw",STREAM_CAP)==k and
            runner_pins()==a["runner"] and s.pins()==admission["sources"] and
            s.accept_r(expected_r)==admission["r"],"t_post_pins")
    return dict(r_evidence_sha256=expected_r,child_sha256=cp,steps=len(cr["steps"]),
                final_db_sha256=cr["final_db_sha256"],**FLAGS)


def verify_completed(pin,expected_r):
    """External successful T and R SHA required, no implicit execution or retry."""
    require(all(isinstance(h,str) and b.HEX.fullmatch(h) for h in (pin,expected_r)),"external_pins")
    report=b.read_json(OUT/"evidence.json",pin)
    require((OUT/"evidence.json").is_file(),"evidence_missing")
    result=check_success(OUT,report,expected_r)
    require(b.digest(OUT/"evidence.json",65536)==pin,"t_evidence_changed")
    return dict(result,evidence_sha256=pin)


def child(parent,ap):
    require(sys.platform=="linux","linux_required")
    b.checked(OUT,True);b.checked(CHILD,True)
    require({p.name for p in OUT.iterdir()}=={"admission.json","child"},"t_child_census")
    a=b.read_json(OUT/"admission.json",ap)
    require(set(a)=={"runner","child_admission_sha256","r_evidence_sha256"} and a["runner"]==runner_pins(),"t_child_admission")
    require(b.read_json(CHILD/"admission.json",a["child_admission_sha256"])["r"]["r_evidence_sha256"]==a["r_evidence_sha256"],"t_child_r_binding")
    s.OUT=CHILD
    return s.child(parent,a["child_admission_sha256"])


def host(pin):
    require(os.name=="nt","windows_required")
    require(isinstance(pin,str) and b.HEX.fullmatch(pin),"external_r_pin")
    OUT.parent.mkdir(exist_ok=True);b.checked(OUT.parent,True);OUT.mkdir()
    report=dict(FLAGS,complete=False,scope=SCOPE)
    try:
        from openvino_reference import resource_gate
        gate=resource_gate();disk=shutil.disk_usage(OUT).free
        require(cold.admission(gate,disk),"host_gate")
        CHILD.mkdir()
        sa=dict(host=gate,disk=disk,r=s.accept_r(pin),sources=s.pins())
        a=dict(runner=runner_pins(),child_admission_sha256=cold.write_new(CHILD/"admission.json",sa),r_evidence_sha256=pin)
        ap=cold.write_new(OUT/"admission.json",a)
        report["admission_sha256"]=ap
        # Fixed shell emits two small lines. Retain capped partial output even
        # on timeout. subprocess.run bounds elapsed time, not live pipe bytes.
        try:
            proc=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash",
                "/mnt/d/Codex/lojban-lexigen/tools/product_workflow_admission.sh",ap],
                cwd=ROOT,capture_output=True,timeout=800)
            out,err,code=proc.stdout,proc.stderr,proc.returncode
        except subprocess.TimeoutExpired as e:
            out,err,code=e.stdout or b"",e.stderr or b"",None
        report.update(stdout_sha256=s.write_raw(OUT/"stdout.raw",out[:STREAM_CAP]),
                      stderr_sha256=s.write_raw(OUT/"stderr.raw",err[:STREAM_CAP]),child_exit_code=code)
        require(len(out)<=STREAM_CAP and len(err)<=STREAM_CAP,"parent_stream_cap")
        cp=b.digest(CHILD/"child.json",65536)
        report.update(child_sha256=cp,shell_parent_namespace=shell_binding(out,err,code,cp),
                      child_files=manifest(CHILD),complete=True)
        check_success(OUT,report,pin)
    except Exception as e:
        report.update(complete=False,failure=type(e).__name__)
        if "admission_sha256" not in report and "gate" in locals():
            report.update(host_gate=gate,disk_free_bytes=disk)
    h=cold.write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(complete=report["complete"],evidence_sha256=h)))
    return 0 if report["complete"] else 2


class Tests(unittest.TestCase):
    def test_shell(self):
        h="a"*64;out=b'net:[123]\n'+r.canonical(dict(child_sha256=h,complete=True))+b'\n'
        self.assertEqual(shell_binding(out,b"",0,h),"net:[123]")
        for v in ((out,b"warning",0,h),(out,b"",1,h),(out,b"",0,"b"*64),(out+b"x\n",b"",0,h)):
            with self.assertRaises(ValueError):shell_binding(*v)

    def test_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);p=d/"trial.json";p.write_bytes(b"{}")
            before=manifest(d);p.write_bytes(b"[]")
            self.assertNotEqual(manifest(d),before)
            (d/"private.txt").write_bytes(b"x")
            with self.assertRaises(ValueError):manifest(d)

    def test_acceptance_binding(self):
        # Finite public fixture: mock only upstream S/R and the already tested
        # DB parity. Exercise the real outer receipt, raw and census checks.
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);ch=folder/"child";ch.mkdir()
            pin="a"*64;runner={"synthetic":"b"*64};src={"s":"c"*64}
            gate=dict(admitted=True,cpu_percent=1,available_ram_bytes=4*1024**3,
                      gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
            sa=dict(host=gate,disk=2*1024**3,r={"r_evidence_sha256":pin},sources=src)
            ap=cold.write_new(ch/"admission.json",sa)
            cp=cold.write_new(ch/"child.json",dict(steps=list(range(21)),final_db_sha256="d"*64))
            out=b'net:[123]\n'+r.canonical(dict(child_sha256=cp,complete=True))+b'\n'
            op=s.write_raw(folder/"stdout.raw",out);ep=s.write_raw(folder/"stderr.raw",b"")
            a=cold.write_new(folder/"admission.json",dict(runner=runner,child_admission_sha256=ap,r_evidence_sha256=pin))
            report=dict(FLAGS,complete=True,scope=SCOPE,admission_sha256=a,child_sha256=cp,
                        stdout_sha256=op,stderr_sha256=ep,child_exit_code=0,
                        shell_parent_namespace="net:[123]",child_files=manifest(ch))
            with patch(__name__+".runner_pins",return_value=runner),patch.object(s,"pins",return_value=src),\
                 patch.object(s,"accept_r",return_value=sa["r"]),patch.object(s,"fixture_context",return_value={}),\
                 patch.object(s,"replay") as replay,patch(__name__+".base_parity"):
                self.assertEqual(check_success(folder,report,pin)["steps"],21)
                self.assertEqual(replay.call_count,1)
                for altered in (dict(report,shell_parent_namespace="net:[456]"),
                                dict(report,child_files={}),dict(report,complete=False)):
                    with self.assertRaises(ValueError):check_success(folder,altered,pin)
                (ch/"trial.json").write_bytes(b"{}")
                with self.assertRaisesRegex(ValueError,"all_child_files_pin"):check_success(folder,report,pin)

    def test_base_parity(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths=[Path(tmp)/n for n in ("a.sqlite","b.sqlite")]
            for p in paths:
                with closing(sqlite3.connect(p)) as db:
                    db.executescript("CREATE TABLE senses(id,source_id,sense_id,word,language,kind,gloss,approved);"
                       "CREATE TABLE snapshots(sha256,row_count,manifest);CREATE TABLE snapshot_senses(sha256,sense_row);"
                       "CREATE VIRTUAL TABLE search_fts USING fts5(tokens);"
                       "INSERT INTO senses VALUES(1,'s','a','w','ja','g','old',0);"
                       "INSERT INTO snapshots VALUES('h',1,'m');INSERT INTO snapshot_senses VALUES('h',1);"
                       "INSERT INTO search_fts(rowid,tokens) VALUES(1,'old');")
                    db.commit()
            base_parity(*paths)
            with closing(sqlite3.connect(paths[0])) as db:
                db.execute("UPDATE senses SET gloss='changed'");db.commit()
            with self.assertRaisesRegex(ValueError,"base_content_changed"):base_parity(*paths)
            with closing(sqlite3.connect(paths[0])) as db:
                db.execute("UPDATE senses SET gloss='old'");db.execute("UPDATE search_fts SET tokens='changed'");db.commit()
            with self.assertRaisesRegex(ValueError,"base_content_changed"):base_parity(*paths)


def main():
    p=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true");g.add_argument("--child",nargs=2)
    p.add_argument("--r-evidence-sha256");a=p.parse_args()
    if a.self_test:return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.child:return child(*a.child)
    return host(a.r_evidence_sha256)


if __name__=="__main__":raise SystemExit(main())

"""R: one-shot, exposed-query Q product lookup measurement, not formal evaluation."""
import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import native_product_build as build
import native_lexical_cold_v4 as cold

ROOT=build.ROOT
OUT=ROOT/".local-slice-r/native-product-lookup-v1"
N=20
IDS=(100,101,102,103)
MAX_OUTPUT=4*1024**2
MAX_ERR=65536
TIMEOUT=15
SCOPE="one exposed development query; fresh process, OS cache not cleared; resident first and three repeats; no formal warm benchmark"
RSS_SCOPE="sampled Linux VmHWM; cumulative within resident; final observation through EOF; null if no sample"
FLAGS=dict(formal_performance_gate=False,formal_quality_gate=False,
           formal_offline_gate=False,model_inference=False,new_exposures=0,external_llm_calls=0)
require=build.require


def hash_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,
                      separators=(",",":")).encode("utf-8")


def summarize(values,n):
    require(len(values)==n and all(type(x) in (int,float) and math.isfinite(x) and x>0 for x in values),
            "timing_census")
    vals=sorted(values)
    return dict(n=n,p50=vals[math.ceil(.5*n)-1],p95=vals[math.ceil(.95*n)-1])


def runner_pins():
    names=("native_product_lookup_measure.py","native_product_lookup_measure.sh",
           "native_product_build.py","native_product_build.sh")
    return dict(cold.source_pins(),**{"tools/"+n:build.digest(ROOT/"tools"/n,2**20) for n in names})


def verified_build(pin):
    b=build.verify_completed_build(pin)
    require(set(b)=={"evidence_sha256","elf_sha256","q_manifest_sha256","source_sha256","elf_path"}
            and b["evidence_sha256"]==pin and b["q_manifest_sha256"]==build.Q_SHA
            and b["elf_path"]==".local-slice-r/native-product-build-v1/target/debug/lexigen"
            and build.HEX.fullmatch(b["elf_sha256"]),"build_binding")
    require(build.digest(build.safe_under(ROOT,b["elf_path"]),512*2**20)==b["elf_sha256"],"elf_pin")
    return b


def verify_historical_reference():
    # Keep the old J oracle immutable without requiring its source files to
    # remain duplicated at the now-updated repository root.
    j=build.historical_j_pins()
    require(cold.PINS.get(".local-slice-j/source-sha256.txt")==build.J_SHA,
            "historical_j_manifest_pin")
    for path,expected in cold.PINS.items():
        if path==".local-slice-j/source-sha256.txt":
            continue  # already checked with the historical J manifest above
        require(build.digest(build.safe_under(ROOT,path),512*2**20)==expected,
                "historical_reference_pin")
    prior_path=build.safe_under(ROOT,cold.PRIOR)
    old=cold.ls.strict_json(prior_path.read_bytes())
    require(isinstance(old,dict) and old.get("completed")==4
            and old.get("complete_cold_smoke") is False and old.get("latency_s") is None
            and isinstance(old.get("trial_hashes"),list) and len(old["trial_hashes"])==4,
            "prior_scope_mismatch")
    for i,h in enumerate(old["trial_hashes"]):
        require(isinstance(h,str) and build.HEX.fullmatch(h),"prior_trial_hash")
        file=prior_path.parent/("trial-%02d.json"%i)
        require(build.digest(file,65536)==h,"prior_trial_changed")
        row=cold.ls.strict_json(file.read_bytes())
        require(row.get("candidate_count")==cold.EXPECTED_COUNT
                and row.get("stdout_sha256")==cold.EXPECTED_STDOUT,"prior_result_mismatch")
    return j


def parse_result(raw,query,db):
    require(0<len(raw)<=MAX_OUTPUT,"output_budget")
    # The historical raw pretty-printed stdout pin also binds all semantic
    # fields, ordering and provenance; SQLite candidate identities rechecked.
    require(cold.checked_lookup(raw,query,db)==cold.EXPECTED_COUNT,"candidate_count")
    return cold.ls.strict_json(raw)


def frame(raw,ident,reference):
    require(len(raw)<=MAX_OUTPUT+1 and raw.endswith(b"\n") and raw.count(b"\n")==1,"resident_frame")
    d=cold.ls.strict_json(raw)
    require(isinstance(d,dict) and set(d)=={"id","result"} and type(d["id"]) is int
            and d["id"]==ident and canonical(d["result"])==canonical(reference),"resident_parity")
    return hash_bytes(canonical(d["result"]))


def rss(pid):
    # Sample kernel high-water RSS, not a guaranteed final peak.
    try:
        for line in Path("/proc",str(pid),"status").read_text().splitlines():
            if line.startswith("VmHWM:"):
                fields=line.split()
                if len(fields)==3 and fields[2]=="kB" and int(fields[1])>0:
                    return int(fields[1])*1024
    except (OSError,ValueError):
        pass
    return None


class Channel:
    """Bound both pipes during the process, not merely after communicate()."""
    def __init__(self,cmd,env,resident=False):
        self.start=time.perf_counter()
        self.p=subprocess.Popen(cmd,stdin=subprocess.PIPE if resident else subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,cwd=OUT,bufsize=0)
        self.sel=selectors.DefaultSelector()
        self.sel.register(self.p.stdout,selectors.EVENT_READ,"out")
        self.sel.register(self.p.stderr,selectors.EVENT_READ,"err")
        self.buf=bytearray();self.err=bytearray();self.total=0
        self.cap=(MAX_OUTPUT+1)*4 if resident else MAX_OUTPUT
        self.peak=None;self.samples=0

    def pump(self,deadline):
        require(time.perf_counter()<deadline,"lookup_timeout")
        sample=rss(self.p.pid)
        if sample is not None:
            self.peak=max(self.peak or 0,sample);self.samples+=1
        for key,_ in self.sel.select(min(.025,max(0,deadline-time.perf_counter()))):
            data=os.read(key.fileobj.fileno(),65536)
            if not data:
                self.sel.unregister(key.fileobj)
                continue
            if key.data=="out":
                self.total+=len(data)
                require(self.total<=self.cap,"stdout_budget")
                self.buf.extend(data)
            else:
                self.err.extend(data)
                require(len(self.err)<=MAX_ERR,"stderr_budget")

    def line(self,deadline):
        while b"\n" not in self.buf:
            require(any(k.data=="out" for k in self.sel.get_map().values()),"unexpected_eof")
            self.pump(deadline)
            require(len(self.buf)<=MAX_OUTPUT+1,"frame_budget")
        i=self.buf.index(b"\n")+1
        raw=bytes(self.buf[:i]);del self.buf[:i]
        return raw

    def finish(self,deadline):
        while self.sel.get_map():
            self.pump(deadline)
        require(self.p.wait(timeout=max(.001,deadline-time.perf_counter()))==0 and not self.err,
                "process_exit_or_stderr")
        return bytes(self.buf)

    def close(self):
        if self.p.poll() is None:
            self.p.kill();self.p.wait(timeout=2)
        self.sel.close()
        for stream in (self.p.stdin,self.p.stdout,self.p.stderr):
            if stream is not None:stream.close()

    def metrics(self):
        return dict(rss_highwater_sampled_bytes=self.peak,rss_samples=self.samples)


def gate():
    r=cold.wsl_resources()
    r["disk_free_bytes"]=shutil.disk_usage(OUT).free
    require(cold.strict_resources(r),"wsl_resource_refused")
    return r


def network_ok(n,p):
    require(isinstance(n,dict) and set(n)=={"parent_namespace","child_namespace","interfaces",
        "ipv4_routes","ipv6_nonloopback_usable_routes"} and
        all(isinstance(n[k],str) and build.NET.fullmatch(n[k]) for k in ("parent_namespace","child_namespace"))
        and n["parent_namespace"]!=n["child_namespace"] and n["interfaces"]==["lo"]
        and all(type(n[k]) is int and n[k]==0 for k in ("ipv4_routes","ipv6_nonloopback_usable_routes"))
        and isinstance(p,dict) and set(p)=={"ipv4","ipv6"}
        and all(type(x) is int and x in (99,101,113) for x in p.values()),"network_receipt")


def metric_ok(r):
    require(type(r["elapsed_s"]) in (float,int) and math.isfinite(r["elapsed_s"])
            and 0<r["elapsed_s"]<=TIMEOUT+1,"elapsed")
    samples=r["rss_samples"];peak=r["rss_highwater_sampled_bytes"]
    require(type(samples) is int and samples>=0 and
            ((samples==0 and peak is None) or (samples>0 and type(peak) is int and peak>0)),
            "rss_receipt")


def raw_path(folder,kind,index):
    return folder/("%s-%02d.raw"%(kind,index))


def write_raw(folder,kind,index,raw):
    require(0<len(raw)<=MAX_OUTPUT+(kind=="resident"),"raw_budget")
    with os.fdopen(os.open(raw_path(folder,kind,index),
            os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0),
            0o600),"wb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())


def read_raw(folder,kind,index):
    h,raw=build.digest(raw_path(folder,kind,index),MAX_OUTPUT+(kind=="resident"),True)
    require(bool(raw) and hash_bytes(raw)==h,"raw_identity")
    return raw


def rss_monotone(previous,current):
    require(current["rss_samples"]>=previous["rss_samples"] and
            (current["rss_highwater_sampled_bytes"] or 0)>=(previous["rss_highwater_sampled_bytes"] or 0),
            "resident_rss_monotone")


def validate(report,a,ap,parent):
    fields=set(FLAGS)|{"admission_sha256","build","runner","namespace","route_probe","initial_resources",
        "backup_sha256","corpus_rows","cold","resident","resident_process_rss","cold_summary",
        "resident_first_s","resident_repeat_summary","lookup_sha256","originals_unchanged","complete",
        "scope","rss_scope","resident_clean_eof"}
    require(set(report)==fields and report["complete"] is True and report["originals_unchanged"] is True
        and all(type(report[k]) is type(v) and report[k]==v for k,v in FLAGS.items()),"report_schema")
    require(report["scope"]==SCOPE and report["rss_scope"]==RSS_SCOPE
            and report["resident_clean_eof"] is True,"scope_binding")
    require(report["admission_sha256"]==ap and report["build"]==a["build"] and report["runner"]==a["runner"]
            and build.HEX.fullmatch(report["backup_sha256"]) and report["corpus_rows"]==15685
            and build.HEX.fullmatch(report["lookup_sha256"]),"report_binding")
    network_ok(report["namespace"],report["route_probe"])
    require(isinstance(parent,str) and build.NET.fullmatch(parent)
            and report["namespace"]["parent_namespace"]==parent,"shell_parent_binding")
    require(cold.strict_resources(report["initial_resources"]),"initial_gate")
    for kind,count,ids in (("cold",N,range(N)),("resident",4,IDS)):
        rows=report[kind]
        require(isinstance(rows,list) and len(rows)==count,"trial_census")
        for r,i in zip(rows,ids):
            require(set(r)=={"id","elapsed_s","rss_highwater_sampled_bytes","rss_samples",
                 "candidate_count","lookup_sha256","stdout_sha256","resources"} and type(r["id"]) is int
                 and r["id"]==i and type(r["candidate_count"]) is int and r["candidate_count"]==20
                 and r["lookup_sha256"]==report["lookup_sha256"] and build.HEX.fullmatch(r["stdout_sha256"])
                 and cold.strict_resources(r["resources"]),"trial_binding")
            if kind=="cold":require(r["stdout_sha256"]==cold.EXPECTED_STDOUT,"old_stdout_pin")
            metric_ok(r)
    require(report["cold_summary"]==summarize([r["elapsed_s"] for r in report["cold"]],N)
        and report["resident_first_s"]==report["resident"][0]["elapsed_s"]
        and report["resident_repeat_summary"]==summarize([r["elapsed_s"] for r in report["resident"][1:]],3),
        "summary_binding")
    m=report["resident_process_rss"]
    require(set(m)=={"rss_highwater_sampled_bytes","rss_samples"},"resident_rss")
    metric_ok(dict(m,elapsed_s=1))
    for previous,current in zip(report["resident"],report["resident"][1:]):
        rss_monotone(previous,current)
    rss_monotone(report["resident"][-1],m)


def replay(folder,report,a,ap,parent,query):
    validate(report,a,ap,parent)
    expected={"admission.json","child.json","fixture.sqlite"}|{
        "%s-%02d.%s"%(kind,i,ext) for kind,n in (("cold",N),("resident",4))
        for i in range(n) for ext in ("json","raw")}
    require({p.name for p in folder.iterdir()}==expected,"output_census")
    db=folder/"fixture.sqlite"
    require(build.digest(db,512*2**20)==report["backup_sha256"],"backup_pin")
    check_backup(db)
    reference=None
    for kind,n in (("cold",N),("resident",4)):
        for i in range(n):
            r=report[kind][i]
            require(canonical(build.read_json(folder/("%s-%02d.json"%(kind,i))))==canonical(r),
                    "individual_receipt")
            raw=read_raw(folder,kind,i)
            require(hash_bytes(raw)==r["stdout_sha256"],"raw_hash")
            if kind=="cold":
                result=parse_result(raw,query,db)
                if reference is None:reference=result
                require(canonical(result)==canonical(reference),"cold_parity")
                require(len(result["candidates"])==r["candidate_count"],"candidate_count")
                h=hash_bytes(canonical(result))
            else:
                h=frame(raw,IDS[i],reference)
                require(len(reference["candidates"])==r["candidate_count"],"candidate_count")
            require(h==r["lookup_sha256"]==report["lookup_sha256"],"semantic_hash")
    require(build.digest(db,512*2**20)==report["backup_sha256"],"backup_changed")


def check_backup(db):
    from contextlib import closing
    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as conn:
        require(conn.execute("SELECT count(*) FROM senses").fetchone()==(15685,),"backup_corpus_count")
        require(conn.execute("PRAGMA quick_check").fetchall()==[("ok",)],"backup_integrity")


def shell_message(raw):
    require(len(raw)<=4096 and raw.endswith(b"\n"),"shell_stdout")
    lines=raw.splitlines()
    require(len(lines)==2,"shell_stdout")
    parent=lines[0].decode("ascii")
    require(build.NET.fullmatch(parent),"shell_parent")
    return parent,cold.ls.strict_json(lines[1])


def child(parent,ap):
    require(sys.platform=="linux","linux_required")
    build.checked(OUT,True)
    require({p.name for p in OUT.iterdir()}=={"admission.json"},"exclusive_output")
    a=build.read_json(OUT/"admission.json",ap)
    require(set(a)=={"gate","disk_free_bytes","build","runner"} and
            cold.admission(a["gate"],a["disk_free_bytes"]) and a["runner"]==runner_pins(),"admission")
    report=dict(FLAGS,complete=False,admission_sha256=ap,build=a["build"],runner=a["runner"],cold=[],resident=[],
                scope=SCOPE,rss_scope=RSS_SCOPE)
    try:
        report["namespace"]=cold.namespace(parent);report["route_probe"]=cold.route_probe()
        network_ok(report["namespace"],report["route_probe"])
        report["initial_resources"]=gate()
        require(verified_build(a["build"]["evidence_sha256"])==a["build"],"build_changed")
        verify_historical_reference()
        db=OUT/"fixture.sqlite"
        report["corpus_rows"]=cold.prior.snapshot(ROOT/cold.DB,db)
        report["backup_sha256"]=build.digest(db,512*2**20)
        q=cold.ls.read_local_json(cold.QUERY)[0]
        require(isinstance(q,str) and 0<len(q.encode())<=1024 and q.strip() and "\0" not in q
                and q in cold.ls.read_local_json(cold.EXPOSURE),"query_scope")
        exe=str(ROOT/a["build"]["elf_path"])
        env=dict(PATH="/usr/bin:/bin",LANG="C.UTF-8",HOME=str(OUT),TMPDIR=str(OUT))
        reference=None
        for i in range(N):
            resources=gate()
            ch=Channel([exe,"lookup",str(db),q],env)
            try:
                raw=ch.finish(ch.start+TIMEOUT)
                elapsed=time.perf_counter()-ch.start
                write_raw(OUT,"cold",i,raw)
                result=parse_result(raw,q,db)
                if reference is None:
                    reference=result
                    report["lookup_sha256"]=hash_bytes(canonical(result))
                require(canonical(result)==canonical(reference),"cold_parity")
                row=dict(id=i,elapsed_s=elapsed,candidate_count=20,lookup_sha256=report["lookup_sha256"],
                    stdout_sha256=hash_bytes(raw),resources=resources,**ch.metrics())
                metric_ok(row)
                cold.write_new(OUT/("cold-%02d.json"%i),row);report["cold"].append(row)
            finally:ch.close()
        resources=gate()
        ch=Channel([exe,"lookup-resident",str(db)],env,True)
        try:
            for i,ident in enumerate(IDS):
                if i:
                    resources=gate()
                start=ch.start if i==0 else time.perf_counter()
                req=canonical(dict(id=ident,query=q))+b"\n"
                require(len(req)<=8193,"request_budget")
                # A <= PIPE_BUF request, no accumulated outstanding writes.
                require(len(req)<=4096,"atomic_request_budget")
                require(os.write(ch.p.stdin.fileno(),req)==len(req),"request_short_write")
                raw=ch.line(start+TIMEOUT)
                elapsed=time.perf_counter()-start
                write_raw(OUT,"resident",i,raw)
                h=frame(raw,ident,reference)
                row=dict(id=ident,elapsed_s=elapsed,candidate_count=20,lookup_sha256=h,
                    stdout_sha256=hash_bytes(raw),resources=resources,**ch.metrics())
                metric_ok(row)
                cold.write_new(OUT/("resident-%02d.json"%i),row);report["resident"].append(row)
            ch.p.stdin.close()
            require(not ch.finish(time.perf_counter()+TIMEOUT),"extra_output_after_eof")
            report["resident_process_rss"]=ch.metrics()
            report["resident_clean_eof"]=True
        finally:ch.close()
        report["cold_summary"]=summarize([r["elapsed_s"] for r in report["cold"]],N)
        report["resident_first_s"]=report["resident"][0]["elapsed_s"]
        report["resident_repeat_summary"]=summarize([r["elapsed_s"] for r in report["resident"][1:]],3)
        verify_historical_reference()
        require(build.digest(db,512*2**20)==report["backup_sha256"] and runner_pins()==a["runner"]
                and verified_build(a["build"]["evidence_sha256"])==a["build"]
                and build.digest(OUT/"admission.json",65536)==ap
                and cold.namespace(parent)==report["namespace"],"post_pins")
        report["originals_unchanged"]=True;report["complete"]=True
        validate(report,a,ap,parent)
    except Exception as exc:
        report.update(complete=False,failure=type(exc).__name__+": "+str(exc)[:100])
    h=cold.write_new(OUT/"child.json",report)
    print(json.dumps(dict(child_sha256=h,complete=report["complete"])))
    return 0 if report["complete"] else 2


def host(pin):
    require(os.name=="nt","windows_required")
    require(not OUT.exists() and not OUT.is_symlink(),"exclusive_output")
    OUT.parent.mkdir(exist_ok=True);build.checked(OUT.parent,True);OUT.mkdir()
    report=dict(FLAGS,complete=False,scope=SCOPE,rss_scope=RSS_SCOPE)
    try:
        from openvino_reference import resource_gate
        g=resource_gate();disk=shutil.disk_usage(ROOT).free
        report.update(host_gate=g,disk_free_bytes=disk)
        require(cold.admission(g,disk),"host_resource_refused")
        b=verified_build(pin);verify_historical_reference()
        a=dict(gate=g,disk_free_bytes=disk,build=b,runner=runner_pins())
        ap=cold.write_new(OUT/"admission.json",a)
        report["admission_sha256"]=ap
        proc=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash",
            "/mnt/d/Codex/lojban-lexigen/tools/native_product_lookup_measure.sh",ap],
            capture_output=True,timeout=480)
        report["child_exit_code"]=proc.returncode
        if (OUT/"child.json").is_file():
            report["child_sha256"]=build.digest(OUT/"child.json",262144)
        require(proc.returncode==0 and not proc.stderr and len(proc.stdout)<=4096,"child_failed")
        parent,msg=shell_message(proc.stdout)
        report["shell_parent_namespace"]=parent
        require(msg==dict(child_sha256=report["child_sha256"],complete=True),"child_stdout")
        raw=(OUT/"child.json").read_bytes()
        require(hash_bytes(raw)==report["child_sha256"],"child_hash")
        r=cold.ls.strict_json(raw)
        q=cold.ls.read_local_json(cold.QUERY)[0]
        require(isinstance(q,str) and 0<len(q.encode())<=1024 and q.strip() and "\0" not in q
                and q in cold.ls.read_local_json(cold.EXPOSURE),"query_scope")
        replay(OUT,r,a,ap,parent,q)
        require(build.digest(OUT/"fixture.sqlite",512*2**20)==r["backup_sha256"] and
                verified_build(pin)==b and runner_pins()==a["runner"] and
                build.read_json(OUT/"admission.json",ap)==a,"host_post_pins")
        verify_historical_reference()
        report.update(complete=True,child=r)
    except Exception as exc:
        report.update(complete=False,failure=type(exc).__name__+": "+str(exc)[:100])
    h=cold.write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(complete=report["complete"],evidence_sha256=h)))
    return 0 if report["complete"] else 2


class Tests(unittest.TestCase):
    def test_frame(self):
        r=dict(candidates=[{"word":"fixture"}],semantic_status="unknown")
        raw=canonical(dict(id=100,result=r))+b"\n"
        self.assertEqual(frame(raw,100,r),hash_bytes(canonical(r)))
        for bad in (raw[:-1],raw+b"\n",canonical(dict(id=True,result=r))+b"\n",
                    canonical(dict(id=100,result=dict(r,semantic_status="known")))+b"\n"):
            with self.assertRaises(ValueError):frame(bad,100,r)
    def test_metrics(self):
        self.assertEqual(summarize(list(range(1,21)),20),dict(n=20,p50=10,p95=19))
        self.assertEqual(summarize([1,2,3],3),dict(n=3,p50=2,p95=3))
        metric_ok(dict(elapsed_s=.1,rss_samples=0,rss_highwater_sampled_bytes=None))
        with self.assertRaises(ValueError):metric_ok(dict(elapsed_s=.1,rss_samples=0,rss_highwater_sampled_bytes=1))
    def test_network(self):
        n=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,
            ipv6_nonloopback_usable_routes=0)
        network_ok(n,dict(ipv4=101,ipv6=99))
        with self.assertRaises(ValueError):network_ok(n,dict(ipv4=0,ipv6=99))

    def test_historical_reference_uses_separate_j_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            other=root/"other.txt"; other.write_bytes(b"pinned public input")
            prior_dir=root/"prior"; prior_dir.mkdir()
            trial_hashes=[]
            for i in range(4):
                path=prior_dir/("trial-%02d.json"%i)
                raw=json.dumps({"candidate_count":20,"stdout_sha256":"b"*64}).encode()
                path.write_bytes(raw); trial_hashes.append(hash_bytes(raw))
            prior_raw=json.dumps({"completed":4,"complete_cold_smoke":False,
                                  "latency_s":None,"trial_hashes":trial_hashes}).encode()
            (prior_dir/"evidence.json").write_bytes(prior_raw)
            pins={".local-slice-j/source-sha256.txt":build.J_SHA,
                  "other.txt":hash_bytes(other.read_bytes()),
                  "prior/evidence.json":hash_bytes(prior_raw)}
            with patch.multiple(sys.modules[__name__],ROOT=root):
                with patch.object(build,"historical_j_pins",return_value={"src/main.rs":"a"*64}):
                    with patch.object(cold,"PINS",pins),patch.object(cold,"PRIOR","prior/evidence.json"),\
                         patch.object(cold,"EXPECTED_COUNT",20),patch.object(cold,"EXPECTED_STDOUT","b"*64):
                        self.assertEqual(verify_historical_reference(),{"src/main.rs":"a"*64})
                        other.write_bytes(b"tampered")
                        with self.assertRaisesRegex(ValueError,"historical_reference_pin"):
                            verify_historical_reference()
                        other.write_bytes(b"pinned public input")
                        bad_pins=dict(pins);bad_pins[".local-slice-j/source-sha256.txt"]="c"*64
                        with patch.object(cold,"PINS",bad_pins):
                            with self.assertRaisesRegex(ValueError,"historical_j_manifest_pin"):
                                verify_historical_reference()


    def test_full_replay(self):
        # Synthetic lookup oracle only. Real raw file binding, JSONL parser,
        # report validator, census and parent replay remain unmocked.
        result=dict(query="fixture",candidates=[dict(word=str(i)) for i in range(20)])
        raw=canonical(result)+b"\n"
        semantic=hash_bytes(canonical(result))
        resources=dict(cpu_percent=10.0,available_ram_bytes=4*1024**3,disk_free_bytes=2*1024**3)
        a=dict(build={"fixture":"build"},runner={"fixture":"runner"})
        ap="a"*64
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            db=folder/"fixture.sqlite"
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE senses (id INTEGER PRIMARY KEY)")
                conn.executemany("INSERT INTO senses VALUES (?)",((i,) for i in range(15685)))
            conn.close()
            (folder/"admission.json").write_bytes(b"{}")
            (folder/"child.json").write_bytes(b"{}")
            r=dict(FLAGS,admission_sha256=ap,build=a["build"],runner=a["runner"],
                namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],
                    ipv4_routes=0,ipv6_nonloopback_usable_routes=0),route_probe=dict(ipv4=101,ipv6=99),
                initial_resources=resources,backup_sha256=build.digest(db,512*2**20),corpus_rows=15685,
                cold=[],resident=[],lookup_sha256=semantic,originals_unchanged=True,complete=True,
                scope=SCOPE,rss_scope=RSS_SCOPE,resident_clean_eof=True)
            for kind,ids in (("cold",range(N)),("resident",IDS)):
                for i,ident in enumerate(ids):
                    b=raw if kind=="cold" else canonical(dict(id=ident,result=result))+b"\n"
                    row=dict(id=ident,elapsed_s=.2,candidate_count=20,lookup_sha256=semantic,
                        stdout_sha256=hash_bytes(b),resources=resources,rss_samples=i+1,
                        rss_highwater_sampled_bytes=4096)
                    r[kind].append(row)
                    write_raw(folder,kind,i,b)
                    cold.write_new(folder/("%s-%02d.json"%(kind,i)),row)
            r.update(cold_summary=summarize([.2]*N,N),resident_first_s=.2,
                resident_repeat_summary=summarize([.2]*3,3),
                resident_process_rss=dict(rss_samples=5,rss_highwater_sampled_bytes=8192))
            with patch.object(cold,"EXPECTED_STDOUT",hash_bytes(raw)),patch.object(
                    cold,"checked_lookup",return_value=20) as oracle:
                replay(folder,r,a,ap,"net:[1]","fixture")
                self.assertEqual(oracle.call_count,20)
                # A self-consistent new hash cannot conceal a short corpus.
                original=db.read_bytes()
                with sqlite3.connect(db) as conn:
                    conn.execute("DELETE FROM senses WHERE id=0")
                conn.close()
                bad=copy.deepcopy(r);bad["backup_sha256"]=build.digest(db,512*2**20)
                with self.assertRaisesRegex(ValueError,"backup_corpus_count"):
                    replay(folder,bad,a,ap,"net:[1]","fixture")
                db.write_bytes(original)
                for key,value,error in (("scope","formal","scope_binding"),
                    ("cold_summary",{},"summary_binding"),("resident_clean_eof",False,"scope_binding"),
                    ("resident_process_rss",dict(rss_samples=1,rss_highwater_sampled_bytes=4096),
                     "resident_rss_monotone")):
                    with self.subTest(key=key),self.assertRaisesRegex(ValueError,error):
                        replay(folder,dict(r,**{key:value}),a,ap,"net:[1]","fixture")
                with self.assertRaisesRegex(ValueError,"shell_parent_binding"):
                    replay(folder,r,a,ap,"net:[9]","fixture")
                extra=folder/"unexpected";extra.touch()
                with self.assertRaisesRegex(ValueError,"output_census"):
                    replay(folder,r,a,ap,"net:[1]","fixture")
                extra.unlink()
                # Rehash a semantic lie consistently in both receipt layers.
                bad=copy.deepcopy(r);bad["lookup_sha256"]="0"*64
                for kind in ("cold","resident"):
                    for i,row in enumerate(bad[kind]):
                        row["lookup_sha256"]="0"*64
                        (folder/("%s-%02d.json"%(kind,i))).write_bytes(canonical(row))
                with self.assertRaisesRegex(ValueError,"semantic_hash"):
                    replay(folder,bad,a,ap,"net:[1]","fixture")
                for kind in ("cold","resident"):
                    for i,row in enumerate(r[kind]):
                        (folder/("%s-%02d.json"%(kind,i))).write_bytes(canonical(row))
                path=raw_path(folder,"resident",0);path.write_bytes(b"{}\n")
                with self.assertRaisesRegex(ValueError,"raw_hash"):
                    replay(folder,r,a,ap,"net:[1]","fixture")
                bad=copy.deepcopy(r);bad["resident"][0]["stdout_sha256"]=hash_bytes(b"{}\n")
                (folder/"resident-00.json").write_bytes(canonical(bad["resident"][0]))
                with self.assertRaisesRegex(ValueError,"resident_parity"):
                    replay(folder,bad,a,ap,"net:[1]","fixture")

    def test_shell_message(self):
        self.assertEqual(shell_message(b'net:[1]\n{"complete":true}\n'),
                         ("net:[1]",{"complete":True}))
        for raw in (b'{"complete":true}\n',b'net:[x]\n{}\n',b'net:[1]\n{}\n{}\n'):
            with self.assertRaises(ValueError):shell_message(raw)


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true")
    g.add_argument("--child",nargs=2)
    p.add_argument("--build-evidence-sha256")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.child:
        require(build.NET.fullmatch(a.child[0]) and build.HEX.fullmatch(a.child[1]),"child_args")
        return child(*a.child)
    require(isinstance(a.build_evidence_sha256,str) and build.HEX.fullmatch(a.build_evidence_sha256),"external_build_pin")
    return host(a.build_evidence_sha256)


if __name__=="__main__":
    raise SystemExit(main())

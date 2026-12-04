"""Local lexical cold-process smoke: no external service or model calls."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import bekko_reference as ref
from openvino_reference import resource_gate

N=20
def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()

def summary(values):
    if len(values)!=N or not all(math.isfinite(x) and x>=0 for x in values):
        return None
    s=sorted(values)
    return dict(n=N,p50=s[math.ceil(N*.5)-1],p95=s[math.ceil(N*.95)-1])

def snapshot(source,destination):
    if destination.exists():raise ValueError("backup exists")
    src=sqlite3.connect(source.as_uri()+"?mode=ro",uri=True)
    try:
        with destination.open("xb"):pass
        dst=sqlite3.connect(destination)
        try:
            src.backup(dst)
            count=dst.execute("select count(*) from senses").fetchone()[0]
            if count!=15685:raise ValueError("unexpected dictionary size")
            if dst.execute("pragma quick_check").fetchone()!=("ok",):raise ValueError("backup corrupt")
        finally:dst.close()
    finally:src.close()
    return count

def checked_response(raw,query):
    d=json.loads(raw)
    if not isinstance(d,dict) or d.get("query")!=query or d.get("retrieval")!="lexical_only" or not isinstance(d.get("candidates"),list) or d.get("semantic_status")!="unknown":
        raise ValueError("unexpected lookup response")
    return len(d["candidates"])

def trial(exe,db,query):
    import psutil
    start=time.perf_counter()
    # Redirect output to temporary files, avoiding pipe backpressure.
    with tempfile.TemporaryFile() as stdout,tempfile.TemporaryFile() as stderr:
        p=subprocess.Popen([str(exe),"lookup",str(db),query],stdout=stdout,stderr=stderr)
        peak=None; samples=0
        try:
            proc=psutil.Process(p.pid)
            while p.poll() is None:
                try:
                    rss=proc.memory_info().rss
                    peak=rss if peak is None else max(peak,rss)
                    samples+=1
                except psutil.NoSuchProcess:pass
                if time.perf_counter()-start>15:raise TimeoutError("lookup timeout")
                time.sleep(.002)
            elapsed=time.perf_counter()-start
            if p.returncode!=0:raise ValueError("lookup failed")
            stdout.seek(0)
            count=checked_response(stdout.read(4*1024**2),query)
            return dict(elapsed_s=elapsed,rss_sampled_peak_bytes=peak,rss_samples=samples,candidate_count=count)
        finally:
            if p.poll() is None:p.kill();p.wait()

def run(output):
    out=ref.local_path(output)
    if out.relative_to(ref.ROOT).parts[0]!=".local-slice-h" or out.exists():raise ValueError("new H output required")
    source=ref.local_path(".local-slice-c-dictionary/store.sqlite")
    inp=ref.local_path(".local-slice-d/query-ja.json")
    exe=ref.ROOT/"target/release/lexigen.exe"
    raw=inp.read_bytes(); queries=json.loads(raw)
    if not isinstance(queries,list) or len(queries)!=1 or not isinstance(queries[0],str) or not queries[0].strip():raise ValueError("unexpected smoke input")
    evidence=dict(status="blocked",scope="one previously exposed development query; not formal evaluation",
                  planned_processes=N,started_processes=0,completed_processes=0,
                  latency_s=None,rss_sampled_peak_bytes=None,query_sha256=hashlib.sha256(raw).hexdigest(),
                  exe_sha256=sha(exe),exe_bytes=exe.stat().st_size,source_db_sha256=sha(source),
                  backup_sha256=None,corpus_rows=None,resources=resource_gate(),
                  system=dict(os=platform.platform(),cpu=platform.processor(),logical_cpus=os.cpu_count()),
                  cold_scope="fresh child process including startup; OS cache not cleared; polling adds timing overhead",
                  rss_scope="child RSS sampled approximately every 2ms; not true peak",
                  backend="lexical-only",external_calls=False,model_inference=False)
    trials=[]
    if not evidence["resources"]["admitted"]:
        evidence["reason"]="resource_gate_refused"
    else:
        try:
            out.parent.mkdir(parents=True,exist_ok=True)
            backup=out.with_name(out.stem+"-backup.sqlite")
            evidence["corpus_rows"]=snapshot(source,backup)
            evidence["backup_sha256"]=sha(backup)
            for i in range(N):
                # Recheck resources before each independent child.
                gate=resource_gate()
                if not gate["admitted"]:
                    evidence["last_gate"]=gate
                    raise RuntimeError("resource_gate_refused_during_run")
                evidence["started_processes"]+=1
                trials.append(trial(exe,backup,queries[0]))
                evidence["completed_processes"]=len(trials)
            evidence["status"]="measured"
            evidence["latency_s"]=summary([r["elapsed_s"] for r in trials])
            peaks=[r["rss_sampled_peak_bytes"] for r in trials]
            evidence["rss_sampled_peak_bytes"]=summary(peaks) if all(x is not None for x in peaks) else None
            evidence["rss_missing"]=sum(x is None for x in peaks)
            evidence["backup_after_sha256"]=sha(backup)
        except (ValueError,OSError,RuntimeError,subprocess.SubprocessError) as exc:
            evidence["reason"]=str(exc) if isinstance(exc,RuntimeError) else type(exc).__name__
    evidence["source_db_after_sha256"]=sha(source)
    evidence["source_db_unchanged"]=evidence["source_db_after_sha256"]==evidence["source_db_sha256"]
    evidence["trials"]=trials
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf8") as f:json.dump(evidence,f,allow_nan=False,sort_keys=True)
    print(json.dumps({k:v for k,v in evidence.items() if k!="trials"},sort_keys=True))
    return 0 if evidence["status"]=="measured" else 2

class Tests(unittest.TestCase):
    def test_summary(self):
        self.assertEqual(summary(list(range(20))),dict(n=20,p50=9,p95=18))
        self.assertIsNone(summary([1]))
    def test_response(self):
        d=dict(query="synthetic",retrieval="lexical_only",candidates=[],semantic_status="unknown")
        self.assertEqual(checked_response(json.dumps(d),"synthetic"),0)
        with self.assertRaises(ValueError):checked_response(json.dumps(d),"other")
    def test_block(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); h=root/".local-slice-h";h.mkdir()
            for name in (".local-slice-c-dictionary/store.sqlite",".local-slice-d/query-ja.json","target/release/lexigen.exe"):
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'["synthetic"]')
            with patch.object(ref,"ROOT",root),patch(__name__+".resource_gate",return_value={"admitted":False}),patch(__name__+".trial") as t:
                self.assertEqual(run(".local-slice-h/x.json"),2);t.assert_not_called()
                self.assertEqual(json.loads((h/"x.json").read_bytes())["started_processes"],0)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true");p.add_argument("--output")
    a=p.parse_args()
    if a.self_test:return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.output:p.error("--output required")
    try:return run(a.output)
    except (ValueError,OSError,sqlite3.Error):
        print("Lexical latency refused",file=sys.stderr);return 1

if __name__=="__main__":sys.exit(main())

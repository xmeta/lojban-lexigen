"""One exposed-development query, 20 independent native lexical CLI startups.

Not a formal test, not a warm resident process benchmark. Resource refusal
ends the attempt; never retry a failed admission or publish private output.
"""
import argparse
import hashlib
import json
import re
import math
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
import unittest

import local_semantic as ls
from offline_slice_k_semantic import ELF, ELF_SHA, DB, QUERY, EXPOSURE, digest
from offline_qwen_native import namespace, route_probe
import lexical_latency as prior
from native_runtime_venv import wsl_resources
from native_runtime_venv_v3 import strict_resources

ROOT=ls.ROOT
OUT=ROOT/".local-slice-o/native-lexical-cold-v4"
LINUX_ROUTE_ERRORS=frozenset({99,101,113})
N=20
EXPECTED_STDOUT="099813ec6cde4433ee9cf498c005420bcdaa4ee335d7647b172b11398540b6b0"
EXPECTED_COUNT=20
PRIOR=".local-slice-n/native-lexical-cold-v1/evidence.json"
PRIOR_SHA="829b7aa356831d2e42ea360ddf1b5fc7a56e3a657076c449587e26d4acff7eeb"
PINS={
    ELF:ELF_SHA,
    DB:"a44da37f42865ba7a112bbcbe52e98603f4a7dee1912b32d6cc6da84aa6ca17a",
    QUERY:"4344d790b59f250e4e6e3c1c9f9e242b6c11cd328187ac4a17ca66cfea75f6ac",
    EXPOSURE:"2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791",
    ".local-slice-j/source-sha256.txt":"797d9ebcdcf1da80c92790831629cad82e76447a9f13d2150c355b92c9b2f6ed",
    ".local-slice-h/lexical-latency.json":"470fe67d8bd7409e78f68b1603ac6c70e6ee7c55419e0f0ffda38add2dd4ad43",
    "tools/local_semantic.py":"3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1",
    PRIOR:PRIOR_SHA,
    ".local-slice-n/native-lexical-cold-v3/evidence.json":"8dc7546871ff2619da5cdefd84d335b566832a56b2116c1d498625de243a1979",
    "tools/native_lexical_cold.py":"7ed63bec7e7f358157e7b9fe168b435330caa203ab7eb40f6565b9a6be3b8023",
    "tools/native_lexical_cold.sh":"b2e00b207a2742fa35622e3def588c30f9c2db71b1d1d0b7a484806269711b8a",
    "tools/native_runtime_venv.py":"5b066acbf463a7de684be70f262e18af43f709a86d8464a9b7b80edbba80e5d3",
    "tools/native_runtime_venv_v3.py":"1598785bfaef1ad55125fd5042818ddb97d539e0a26ebf4a8233ca3bf94a16d0",
}

def require(ok,why):
    if not ok:raise ValueError(why)

def pins():
    require(all(digest(ROOT/p)==h for p,h in PINS.items()),"pin mismatch")
    lines=(ROOT/".local-slice-j/source-sha256.txt").read_text().splitlines()
    require(len(lines)==15,"source count")
    for line in lines:
        h,p=line.split(None,1);require(digest(ROOT/p)==h,"source mismatch")
    old=ls.strict_json((ROOT/PRIOR).read_bytes())
    require(old["completed"]==4 and old["complete_cold_smoke"] is False and old["latency_s"] is None,"prior scope mismatch")
    for i,h in enumerate(old["trial_hashes"]):
        file=(ROOT/PRIOR).parent/("trial-%02d.json"%i)
        require(digest(file)==h,"prior trial changed")
        r=ls.strict_json(file.read_bytes())
        require(r["candidate_count"]==EXPECTED_COUNT and r["stdout_sha256"]==EXPECTED_STDOUT,"prior result mismatch")

def admission(g,disk):
    gpu=g.get("gpu_observation")
    return (g.get("admitted") is True and type(g["cpu_percent"]) in (int,float) and 0<=g["cpu_percent"]<=50
            and type(g["available_ram_bytes"]) is int and g["available_ram_bytes"]>=3*1024**3
            and type(disk) is int and disk>=1024**3 and isinstance(gpu,list) and bool(gpu)
            and all(type(x.get("total_mib")) is int and type(x.get("used_mib")) is int
                    and type(x.get("utilization_percent")) is int and 0<=x["used_mib"]<x["total_mib"]
                    and 0<=x["utilization_percent"]<=100 for x in gpu))

def write_new(path,value):
    raw=(json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode()
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return hashlib.sha256(raw).hexdigest()

def source_pins():
    return {p:digest(ROOT/p) for p in ("tools/native_lexical_cold_v4.py","tools/native_lexical_cold_v4.sh",
                                     "tools/native_lexical_cold.py","tools/native_lexical_cold.sh",
                                     "tools/native_runtime_venv.py","tools/native_runtime_venv_v3.py",
                                     "tools/offline_qwen_native.py","tools/lexical_latency.py","tools/openvino_reference.py",
                                     "tools/local_semantic.py","tools/offline_slice_k_semantic.py","tools/bekko_reference.py")}

def checked_lookup(raw,query,db):
    d=ls.strict_json(raw)
    require(isinstance(d,dict) and set(d)=={"outcome","query","candidates","provenance","sources","retrieval","semantic_status","place_status","reason"}
            and d["query"]==query and d["retrieval"]=="lexical_only" and d["outcome"]=="ambiguous"
            and d["semantic_status"]==d["place_status"]=="unknown"
            and isinstance(d["candidates"],list) and len(d["candidates"])==EXPECTED_COUNT
            and isinstance(d["provenance"],list) and len(d["provenance"])==EXPECTED_COUNT
            and isinstance(d["sources"],list) and isinstance(d["reason"],str),"lookup envelope mismatch")
    fields=("source_id","sense_id","word","language","kind","gloss")
    seen=set()
    from contextlib import closing
    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as conn:
        for row,provenance in zip(d["candidates"],d["provenance"]):
            require(isinstance(row,dict) and set(row)==set(fields) and all(isinstance(row[k],str) for k in fields),"invalid candidate")
            key=(row["source_id"],row["sense_id"])
            require(key not in seen and isinstance(provenance,dict) and (provenance.get("source_id"),provenance.get("sense_id"))==key,"candidate identity mismatch")
            seen.add(key)
            actual=conn.execute("select source_id,sense_id,word,language,kind,gloss from senses where source_id=? and sense_id=?",key).fetchall()
            require(actual==[tuple(row[k] for k in fields)],"candidate absent from pinned dictionary")
    require(hashlib.sha256(raw).hexdigest()==EXPECTED_STDOUT,"fixed lookup result changed")
    return len(seen)

def validate_receipt(row,trial,admission_sha,source):
    require(isinstance(row,dict) and set(row)=={"trial","elapsed_s","peak_child_rss_bytes","candidate_count","stdout_sha256","namespace","route_probe","wsl_available_bytes","wsl_resources","admission_sha256","source_sha256"},"receipt fields")
    require(type(row["trial"]) is int and row["trial"]==trial and row["admission_sha256"]==admission_sha and row["source_sha256"]==source,"receipt identity")
    require(type(row["elapsed_s"]) in (int,float) and 0<row["elapsed_s"]<=16 and math.isfinite(row["elapsed_s"])
            and type(row["peak_child_rss_bytes"]) is int and 0<row["peak_child_rss_bytes"]<=2**64-1
            and type(row["candidate_count"]) is int and row["candidate_count"]==EXPECTED_COUNT and row["stdout_sha256"]==EXPECTED_STDOUT
            and type(row["wsl_available_bytes"]) is int and row["wsl_available_bytes"]>=3*1024**3
            and strict_resources(row["wsl_resources"]) and row["wsl_resources"]["available_ram_bytes"]==row["wsl_available_bytes"],"receipt metrics")
    net=row["namespace"];probe=row["route_probe"]
    require(isinstance(net,dict) and set(net)=={"parent_namespace","child_namespace","interfaces","ipv4_routes","ipv6_nonloopback_usable_routes"}
            and isinstance(net["parent_namespace"],str) and isinstance(net["child_namespace"],str)
            and re.fullmatch(r"net:\[\d+\]",net["parent_namespace"]) and re.fullmatch(r"net:\[\d+\]",net["child_namespace"])
            and net["parent_namespace"]!=net["child_namespace"] and net["interfaces"]==["lo"]
            and type(net["ipv4_routes"]) is int and net["ipv4_routes"]==0
            and type(net["ipv6_nonloopback_usable_routes"]) is int and net["ipv6_nonloopback_usable_routes"]==0
            and isinstance(probe,dict) and set(probe)=={"ipv4","ipv6"}
            and all(type(v) is int and v in LINUX_ROUTE_ERRORS for v in probe.values()),"receipt namespace")
    return row

def native(parent,trial,backup_sha,admission_sha):
    import resource
    require(sys.platform=="linux" and 0<=trial<N,"native trial required")
    net=namespace(parent);blocked=route_probe()
    resources=wsl_resources()
    resources["disk_free_bytes"]=shutil.disk_usage(OUT).free
    require(strict_resources(resources),"native resource refused")
    ram=resources["available_ram_bytes"]
    # One fresh Python process and one ELF child; no earlier subprocesses.
    pins()
    db=OUT/"fixture.sqlite"
    require(digest(db)==backup_sha and digest(ROOT/ELF)==ELF_SHA,"native pin mismatch")
    receipt=OUT/("admission-%02d.json"%trial)
    require(digest(receipt)==admission_sha,"admission pin mismatch")
    a=ls.strict_json(receipt.read_bytes())
    require(a["trial"]==trial and a["backup_sha256"]==backup_sha and a["source_sha256"]==source_pins()
            and admission(a["gate"],a["disk_free_bytes"]),"host admission required")
    q=ls.read_local_json(QUERY)[0]
    require(q in ls.read_local_json(EXPOSURE),"unexposed query")
    start=time.perf_counter()
    proc=subprocess.run([str(ROOT/ELF),"lookup",str(db),q],capture_output=True,timeout=15)
    elapsed=time.perf_counter()-start
    rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss*1024
    require(proc.returncode==0 and rss>0,"lookup failed")
    count=checked_lookup(proc.stdout,q,db)
    require(digest(db)==backup_sha and digest(ROOT/ELF)==ELF_SHA and a["source_sha256"]==source_pins()
            and digest(receipt)==admission_sha,"native output changed original")
    report=dict(trial=trial,elapsed_s=elapsed,peak_child_rss_bytes=rss,candidate_count=count,
                stdout_sha256=hashlib.sha256(proc.stdout).hexdigest(),namespace=net,route_probe=blocked,wsl_available_bytes=ram,wsl_resources=resources,
                admission_sha256=admission_sha,source_sha256=a["source_sha256"])
    validate_receipt(report,trial,admission_sha,a["source_sha256"])
    write_new(OUT/("trial-%02d.json"%trial),report)
    return report

def run():
    from openvino_reference import resource_gate
    require(not OUT.exists(),"new output required")
    OUT.mkdir(parents=True,exist_ok=False)
    report=dict(scope="single exposed dev query native debug lexical-only; OS page cache not cleared",prior_evidence_sha256=PRIOR_SHA,
                planned=N,started=0,completed=0,latency_s=None,peak_rss_bytes=None,
                warm_repetitions=0,warm_reason="resident CLI session not implemented",
                stages=None,stages_reason="current CLI does not expose stage timings",formal_performance_gate=False,
                model_inference=False,formal_quality_gate=False,new_exposures=0,external_llm_calls=0,trial_hashes=[])
    trials=[]
    source=source_pins();report["source_sha256"]=source
    try:
        gate=resource_gate();disk=shutil.disk_usage(ROOT).free
        report["initial_gate"]=gate;report["initial_disk_free_bytes"]=disk
        require(admission(gate,disk),"initial resource refused")
        pins()
        report["corpus_rows"]=prior.snapshot(ROOT/DB,OUT/"fixture.sqlite")
        backup_sha=digest(OUT/"fixture.sqlite");report["backup_sha256"]=backup_sha
        for i in range(N):
            gate=resource_gate();disk=shutil.disk_usage(ROOT).free
            admission_sha=write_new(OUT/("admission-%02d.json"%i),dict(trial=i,gate=gate,disk_free_bytes=disk,backup_sha256=backup_sha,source_sha256=source))
            require(admission(gate,disk),"trial resource refused")
            require(source_pins()==source,"runner changed")
            report["started"]+=1
            p=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash","/mnt/d/Codex/lojban-lexigen/tools/native_lexical_cold_v4.sh",str(i),backup_sha,admission_sha],
                             cwd=ROOT,capture_output=True,timeout=30)
            require(p.returncode==0,"native trial failed")
            row=ls.strict_json(p.stdout)
            file=OUT/("trial-%02d.json"%i)
            require(row==ls.strict_json(file.read_bytes()),"trial evidence mismatch")
            validate_receipt(row,i,admission_sha,source)
            report["trial_hashes"].append(digest(file));trials.append(row);report["completed"]=len(trials)
        report["latency_s"]=prior.summary([r["elapsed_s"] for r in trials])
        report["peak_rss_bytes"]=prior.summary([r["peak_child_rss_bytes"] for r in trials])
        require(len(trials)==N and report["latency_s"] is not None and report["peak_rss_bytes"] is not None,"incomplete summary")
        report["complete_cold_smoke"]=True
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        report["failure"]=str(e) if type(e) is ValueError and str(e).isascii() and len(str(e))<80 else type(e).__name__
        report.update(complete_cold_smoke=False,latency_s=None,peak_rss_bytes=None)
    try:
        pins();require(source_pins()==source,"runner changed");report["originals_unchanged"]=True
        if "backup_sha256" in report:require(digest(OUT/"fixture.sqlite")==report["backup_sha256"],"backup changed")
    except (ValueError,OSError):
        report.update(originals_unchanged=False,complete_cold_smoke=False,latency_s=None,peak_rss_bytes=None,failure="post pin check failed")
    h=write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(report,evidence_sha256=h),sort_keys=True))
    return 0 if report["complete_cold_smoke"] else 2

class Tests(unittest.TestCase):
    def test_admission(self):
        g=dict(admitted=True,cpu_percent=50,available_ram_bytes=3*1024**3,gpu_observation=[dict(total_mib=8192,used_mib=1,utilization_percent=0)])
        self.assertTrue(admission(g,1024**3))
        self.assertFalse(admission(dict(g,cpu_percent=50.01),1024**3))
        self.assertFalse(admission(dict(g,gpu_observation=None),1024**3))
        self.assertIsNone(prior.summary([1]*19))
    def test_receipt(self):
        source={"fixture":"a"*64};h="b"*64
        r=dict(trial=0,elapsed_s=.5,peak_child_rss_bytes=1024,candidate_count=20,stdout_sha256=EXPECTED_STDOUT,
               namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0),
               route_probe=dict(ipv4=101,ipv6=99),wsl_available_bytes=3*1024**3,
               wsl_resources=dict(cpu_percent=50,available_ram_bytes=3*1024**3,disk_free_bytes=1024**3),admission_sha256=h,source_sha256=source)
        self.assertEqual(validate_receipt(r,0,h,source),r)
        for key,val in (("elapsed_s",True),("elapsed_s",float("nan")),("elapsed_s",0),("peak_child_rss_bytes",False),
                        ("candidate_count",3),("trial",True),("stdout_sha256","wrong"),("namespace",{}),("route_probe",{})):
            with self.subTest(key=key),self.assertRaises(ValueError):validate_receipt(dict(r,**{key:val}),0,h,source)
        for bad in (0,False,10051,10049):
            with self.assertRaises(ValueError):validate_receipt(dict(r,route_probe=dict(ipv4=bad,ipv6=99)),0,h,source)
        with self.assertRaises(ValueError):validate_receipt(dict(r,wsl_resources=dict(r["wsl_resources"],cpu_percent=50.1)),0,h,source)
    def test_malformed_lookup(self):
        d=dict(query="synthetic",retrieval="lexical_only",semantic_status="unknown",candidates=[None,42,{}])
        for raw in (json.dumps(d), '{"query":"a","query":"b"}'):
            with self.assertRaises(ValueError):checked_lookup(raw,"synthetic",Path("unused"))

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    a=p.add_mutually_exclusive_group(required=True);a.add_argument("--self-test",action="store_true");a.add_argument("--run",action="store_true");a.add_argument("--native",nargs=4)
    v=p.parse_args()
    if v.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if v.native:
        print(json.dumps(native(v.native[0],int(v.native[1]),v.native[2],v.native[3]),sort_keys=True));sys.exit(0)
    require(os.name=="nt","Windows host required");sys.exit(run())

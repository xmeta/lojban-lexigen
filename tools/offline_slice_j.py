"""Scoped native Linux regression on the latest ELF and exposed development.

The custodian bridge is exercised on synthetic numbers only. No private test
records, model launch, Windows executable, or new dictionary approval.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import curation_workflow as cw
import eval_exposure_audit as ex

I=".local-slice-i/e2e-i-v1/"
PINS={"dev-evaluation-r3.json":"706e978b32f9698395c5b6b6b2cc73ec24b4c0f09ca37441d9ea3ac16364f2c5",
      "exposures-v6.json":"2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791",
      "exposure-audit-v6.json":"9dd558a46d010fc52f0f6b7d93ecbfea5db5ddb62952c3111ef0d47f8a2abb81",
      "evidence.json":"79545e56c54c5546aa0c14e708207135258f962c423dcb07ebb6b444f10b97d2"}

def run(a):
    cw.require(sys.platform=="linux","native Linux required")
    net=os.readlink("/proc/self/ns/net")
    cw.require(net!=a.parent_net and a.parent_net.startswith("net:[") and sorted(n for _,n in socket.if_nameindex())==["lo"],"network isolation required")
    cw.require(not [x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")],"unexpected route")
    exe=ex.local_path(a.exe); raw=exe.read_bytes()
    cw.require(raw[:4]==b"\x7fELF" and ex.sha(raw)==a.exe_sha256,"ELF identity mismatch")
    for f,h in PINS.items():cw.require(ex.sha(cw.read(ex.local_path(I+f)))==h,"prior evidence changed")
    registry=set(json.loads(cw.read(ex.local_path(I+"exposures-v6.json"))))
    cw.require(len(registry)==467,"prior registry changed")
    folder=ex.output_path(a.directory);folder.mkdir(parents=True,exist_ok=False)
    def rel(p):return p.relative_to(ex.ROOT).as_posix()
    checks={}
    def call(name,args,success=True,parse=True,timeout=90):
        t=time.perf_counter();p=subprocess.run([str(x) for x in args],cwd=ex.ROOT,capture_output=True,timeout=timeout)
        cw.require((p.returncode==0)==success,"unexpected exit: "+name)
        checks[name]=dict(exit_code=p.returncode,elapsed_s=time.perf_counter()-t,stdout_sha256=ex.sha(p.stdout),stderr_sha256=ex.sha(p.stderr))
        return json.loads(p.stdout) if parse and success else None
    py=[sys.executable,"-B","-S"]
    baseline_dir=folder/"baseline"
    base=call("baseline_e2e",[*py,"tools/offline_e2e.py","--parent-net",a.parent_net,"--exe",rel(exe),"--directory",rel(baseline_dir)],timeout=240)
    cw.require(base["checks"]==21 and base["formal_offline_gate"] is False,"baseline incomplete")
    copy=baseline_dir/"fixture.sqlite";g=ex.local_path(".local-source-audit/gismu.txt");r=ex.local_path(".local-source-audit/rafsi.txt")
    def rust(name,args,success=True):return call(name,[exe,*args],success)
    def exposed(*values):cw.require(set(values)<=registry,"new exposure prohibited")
    exposed("\ue000","melbi","nanmu")
    shapes=[]
    for n in range(2,7):
        roots=[("melbi","nanmu")[j%2] for j in range(n)]
        d=rust("compose_"+str(n),["compose-multi",copy,g,r,"\ue000",*roots])
        cs=d["candidates"];cw.require(cs and d["approval_status"]=="unapproved" and d["semantic_status"]=="unknown","unsafe composition")
        exposed(*(c["word"] for c in cs))
        c=cs[0];decomp=rust("roundtrip_"+str(n),["decompose-multi",g,r,c["word"]])
        cw.require(decomp["candidates"]==[c] and c["components"]==roots,"roundtrip mismatch")
        shapes.append(dict(components=n,candidates=len(cs)))
    for command in ("compose","compose-multi"):
        d=rust("existing_first_"+command,[command,copy,g,r,"melbi","melbi","nanmu"])
        cw.require(d["outcome"]=="ambiguous" and d["candidates"] and all(d[k]=="unknown" for k in ("semantic_status","place_status","syntax_status")) and d["approval_status"]=="unapproved","existing priority schema mismatch")
    ctxraw=cw.read(ex.local_path(".local-slice-g/context-pilot.json"))
    cw.require(ex.sha(ctxraw)=="472cdc0bbbd6aab498de25ceff394ab15de57e5dae98d4fd81decf86c3a12717","context identity mismatch")
    for i,c in enumerate(json.loads(ctxraw)["records"]):
        exposed(c["query"],c["context"])
        d=rust("context_"+str(i),["context-candidates",copy,c["query"],c["context"]])
        cw.require(d["approval_status"]=="unapproved" and d["semantic_status"]=="unknown" and not d["selected_existing"] and d["query_candidate_count"]==len(d["candidates"]),"unsafe context outcome")
    q=json.loads(cw.read(ex.local_path(".local-slice-d/query-ja.json")))[0];exposed(q)
    for model in ("a8m","a25m"):
        d=rust("hybrid_"+model,["analyze-index",copy,g,r,q,ex.local_path(".local-slice-d/full-"+model+".vectors.sqlite"),ex.local_path(".local-slice-d/"+model+"-query.json"),"--baseline"])
        cw.require(d["index_status"]=="validated_index" and d["result"]["approval_status"]=="unapproved","index regression")
    oversize=folder/"oversize.json"
    with oversize.open("xb") as f:f.write(b" "*(2*1024**2+1))
    original=ex.local_path(".local-slice-c-dictionary/store.sqlite")
    rust("dev_directory_refused",["dev-retrieve",original,folder],False)
    rust("dev_oversize_refused",["dev-retrieve",original,oversize],False)
    dev=call("development_revision_4",[*py,"tools/dev_evaluation.py","--intake",".local-slice-g/dev-curation-intake.json","--draft",".local-slice-e/dev-draft96.json","--pilot",".local-slice-e/dev-pilot.json","--exposures",I+"exposures-v6.json","--db",original,"--exe",rel(exe),"--previous",I+"dev-evaluation-r3.json","--previous-sha256",PINS["dev-evaluation-r3.json"],"--ancestor",".local-slice-h/dev-evaluation-r2.json","--ancestor",".local-slice-h/dev-evaluation-r1.json","--ancestor",".local-slice-g/curation-state-v2.json","--output",rel(folder/"dev-evaluation-r4.json")],timeout=300)
    cw.require(dev["revision"]==4 and dev["summary"]["observations"]==96 and dev["summary"]["formal_gold_groups"]==0 and dev["summary"]["gates_pass"] is False,"development result invalid")
    for name in ("custodian_aggregate_reference","custodian_result_builder","public_evaluation_result","public_evaluation_workflow","dev_evaluation","curation_workflow"):
        call(name,[*py,"tools/"+name+".py","--self-test"],parse=False,timeout=180)
    for f,h in PINS.items():cw.require(ex.sha(cw.read(ex.local_path(I+f)))==h,"prior evidence modified")
    evidence=dict(scope="native latest ELF scoped real-dictionary and synthetic aggregate regression",executable_sha256=a.exe_sha256,parent_namespace=a.parent_net,child_namespace=net,interfaces=["lo"],ipv4_route_rows=0,baseline=base,checks=checks,shapes=shapes,development_sha256=dev["sha256"],development_summary=dev["summary"],previous_exposures=467,formal_offline_gate=False,formal_quality_gate=False,freeze_allowed=False,external_llm_calls=0,new_model_inference=False)
    raw=ex.canonical(evidence)
    with (folder/"evidence.json").open("xb") as f:f.write(raw)
    return dict(sha256=ex.sha(raw),baseline_checks=base["checks"],additional_checks=len(checks)-1,shapes=shapes,development_sha256=dev["sha256"],development_summary=dev["summary"],formal_offline_gate=False,formal_quality_gate=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("parent-net","exe","exe-sha256","directory"):p.add_argument("--"+k,required=True)
    try:print(json.dumps(run(p.parse_args()),sort_keys=True))
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        print("Slice J regression refused: "+type(e).__name__,file=sys.stderr);return 1
    return 0

if __name__=="__main__":sys.exit(main())

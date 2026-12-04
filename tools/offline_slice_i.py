"""Native isolated slice-I integration; all data stays in a disposable local folder.

Uses exposed dev records, fixed dictionary/index assets and synthetic controls.
No private fixed-test access, new model inference, or formal offline claim.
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


def run(a):
    cw.require(sys.platform=="linux","native Linux required")
    child=os.readlink("/proc/self/ns/net")
    cw.require(a.parent_net.startswith("net:[") and child!=a.parent_net,"network namespace not isolated")
    cw.require(sorted(n for _,n in socket.if_nameindex())==["lo"],"unexpected network device")
    cw.require(not [x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")],"unexpected route")
    exe=ex.local_path(a.exe)
    with exe.open("rb") as f:cw.require(f.read(4)==b"\x7fELF","native ELF required")
    exe_sha=ex.sha(exe.read_bytes())
    cw.require(exe_sha==a.exe_sha256,"executable digest mismatch")
    folder=ex.output_path(a.directory);folder.mkdir(parents=True,exist_ok=False)
    def rel(p):return p.relative_to(ex.ROOT).as_posix()
    checks={};exposures=set()
    def save(name,data):
        p=folder/name
        with p.open("xb") as f:f.write(ex.canonical(data))
        return p
    def call(name,cmd,success=True,timeout=90,parse=True):
        start=time.perf_counter()
        p=subprocess.run([str(x) for x in cmd],cwd=ex.ROOT,capture_output=True,timeout=timeout)
        elapsed=time.perf_counter()-start
        # Avoid printing raw queries, words, paths or stderr from private inputs.
        cw.require((p.returncode==0)==success,"unexpected exit: "+name)
        checks[name]=dict(exit_code=p.returncode,elapsed_s=elapsed,stdout_sha256=ex.sha(p.stdout),stderr_sha256=ex.sha(p.stderr))
        return json.loads(p.stdout) if parse and success else None
    def rust(name,args,success=True):return call(name,[exe,*args],success)
    py=[sys.executable,"-B","-S"]
    e2e_dir=folder/"baseline-e2e"
    baseline=call("baseline_e2e",[*py,"tools/offline_e2e.py","--parent-net",a.parent_net,"--exe",rel(exe),"--directory",rel(e2e_dir)],timeout=240)
    cw.require(baseline["checks"]>=21 and baseline["formal_offline_gate"] is False,"baseline E2E incomplete")
    copy=e2e_dir/"fixture.sqlite"
    g=ex.local_path(".local-source-audit/gismu.txt");r=ex.local_path(".local-source-audit/rafsi.txt")
    # The prior E2E has retired its fixture approval, leaving no active overlay.
    # Reuse its exposed synthetic query and root set, expand component length.
    synthetic="\ue000";roots=["melbi","nanmu"]
    exposures.update([synthetic,*roots])
    cases=[];chosen=[]
    for n in range(2,7):
        components=[roots[i%2] for i in range(n)]
        obj=rust("compose_"+str(n),["compose-multi",copy,g,r,synthetic,*components])
        cw.require(obj["outcome"]=="proposed" and obj["approval_status"]=="unapproved" and obj["semantic_status"]=="unknown","unsafe composition outcome")
        candidates=obj["candidates"]
        cw.require(bool(candidates) and all(c["components"]==components and len(c["rafsi"])==n for c in candidates),"invalid component count")
        exposures.update(c["word"] for c in candidates)
        # All output candidates are already checked by generate_multi; a separate
        # CLI reverse call on the first candidate verifies the serialized contract.
        c=candidates[0];dec=rust("decompose_"+str(n),["decompose-multi",g,r,c["word"]])
        cw.require(dec["candidates"]==[c],"nonunique or mismatched decomposition")
        cases.append(dict(components=n,candidates=len(candidates),roundtrip=1))
        chosen.append(c["word"])
    negative_root="zzzzz";negative_word="melyynau";exposures.update([negative_root,negative_word])
    rust("unknown_root",["compose-multi",copy,g,r,synthetic,roots[0],negative_root],False)
    negative=rust("invalid_surface",["decompose-multi",g,r,negative_word])
    cw.require(not negative["candidates"],"invalid surface accepted")
    old=json.loads(cw.read(ex.local_path(".local-slice-e/selection-baseline.json")))
    req=old["request"];query=req["query"];hints=req["hints"]
    oversize=folder/"oversize.json"
    with oversize.open("xb") as f:f.write(b" "*32769)
    for name,path in (("missing_decision",folder/"absent.json"),("oversize_decision",oversize)):
        x=rust(name,["analyze",copy,g,r,query,path,*hints])
        cw.require(x["result"]["model_status"]=="missing_invalid_or_stale_decision" and x["result"]["approval_status"]=="unapproved","invalid decision not safely held")
    q=json.loads(cw.read(ex.local_path(".local-slice-d/query-ja.json")))
    index=ex.local_path(".local-slice-d/full-a8m.vectors.sqlite")
    x=rust("invalid_vector_fallback",["analyze-index",copy,g,r,q[0],index,oversize,"--baseline"])
    cw.require(x["index_status"]=="index_unavailable_invalid_or_stale_lexical_fallback" and x["result"]["approval_status"]=="unapproved","invalid vector fallback failed")
    cw.require(not rust("no_live_overlay",["export-approved",copy,"--local-export"])["entries"],"unexpected approved fixture")
    save("shape-reference-inputs.json",dict(positive=chosen,negative=[negative_word]))
    # Preserve previous exposure sources and add the new generated controls.
    exposures.update(json.loads(cw.read(e2e_dir/"fixture-exposures.json")))
    new_inputs=save("fixture-exposures.json",sorted(exposures))
    old_registry=cw.read(ex.local_path(".local-slice-h/exposures-v4.json"))
    old_audit=cw.read(ex.local_path(".local-slice-h/exposure-audit-v4.json"))
    cw.require(ex.sha(old_registry)=="682411d32be066682f4aa169b3945d51554855072f5db4275dc8eaea65a05cc3" and ex.sha(old_audit)=="7565459a2dd22698d653a56f0d6aabce8f4666fa72f866bba3e11892993ac6cf","previous exposure identity changed")
    audit=json.loads(old_audit);drafts=[];sources=[]
    for source in audit["sources"]:
        raw=cw.read(ex.local_path(source["path"]))
        cw.require(ex.sha(raw)==source["raw_sha256"],"exposure source changed")
        if source["kind"]=="draft":drafts.append(source["path"])
        else:sources.append((source["kind"],source["path"]))
    cw.require(len(drafts)==1,"expected one development draft")
    exposure=ex.write_inventory(drafts[0],[*sources,("list",rel(new_inputs))],rel(folder/"exposures-v5.json"),rel(folder/"exposure-audit-v5.json"))
    cw.require(set(json.loads(old_registry))<=set(json.loads(cw.read(folder/"exposures-v5.json"))),"exposure history lost")
    dev=call("development_revision_3",[*py,"tools/dev_evaluation.py","--intake",".local-slice-g/dev-curation-intake.json",
        "--draft",drafts[0],"--pilot",".local-slice-e/dev-pilot.json","--exposures",rel(folder/"exposures-v5.json"),
        "--db",".local-slice-c-dictionary/store.sqlite","--exe",rel(exe),"--previous",".local-slice-h/dev-evaluation-r2.json",
        "--previous-sha256","08bb8f40b224a5b76f6e6b4dce5734ebf1d09b59a194fa6205a3e87cbace6522",
        "--ancestor",".local-slice-h/dev-evaluation-r1.json","--ancestor",".local-slice-g/curation-state-v2.json",
        "--output",rel(folder/"dev-evaluation-r3.json")],timeout=240)
    cw.require(dev["revision"]==3 and dev["summary"]["observations"]==96 and dev["summary"]["gates_pass"] is False,"development runner failed")
    # Synthetic public aggregate CLI round trips only, not actual private results.
    call("public_validator_regression",[*py,"tools/public_evaluation_result.py","--self-test"],timeout=90,parse=False)
    call("public_revision_regression",[*py,"tools/public_evaluation_workflow.py","--self-test"],timeout=90,parse=False)
    evidence=dict(scope="native Linux latest source executable; real corpus backup and exposed development; synthetic public aggregate",
        executable_sha256=exe_sha,interfaces=["lo"],ipv4_route_rows=0,parent_namespace=a.parent_net,child_namespace=child,
        baseline=baseline,checks=checks,shape_cases=cases,development_summary=dev["summary"],development_sha256=dev["sha256"],
        exposure=exposure,formal_offline_gate=False,formal_quality_gate=False,freeze_allowed=False,external_llm_calls=0,
        independent_shape_verified=False,model_inference_executed=False)
    out=save("evidence.json",evidence)
    return dict(sha256=ex.sha(out.read_bytes()),baseline_checks=baseline["checks"],additional_checks=len(checks)-1,
        shape_cases=cases,development_sha256=dev["sha256"],development_summary=dev["summary"],exposure=exposure,
        formal_offline_gate=False,formal_quality_gate=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("parent-net","exe","exe-sha256","directory"):p.add_argument("--"+n,required=True)
    try:print(json.dumps(run(p.parse_args()),sort_keys=True))
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as e:
        print("Slice I integration refused: "+type(e).__name__,file=sys.stderr)
        # Error reason is intentionally local and contains only a check ID.
        if isinstance(e,ValueError):print(str(e)[:160],file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":sys.exit(main())

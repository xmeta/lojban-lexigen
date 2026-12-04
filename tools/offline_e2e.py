"""Native Linux E2E on a new disposable copy of the development dictionary.

All approvals here are test-fixture operations, not actual user approvals.
No model launch, private fixed-test access, Windows interop or network setup.
Run only in a distinct, isolated Linux network namespace.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import time

import eval_exposure_audit as ex
import curation_workflow as cw
import sqlite_vectors as sv


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parent-net",required=True);p.add_argument("--exe",required=True);p.add_argument("--directory",required=True)
    a=p.parse_args()
    if sys.platform!="linux":raise ValueError("native Linux required")
    net=os.readlink("/proc/self/ns/net")
    interfaces=sorted(name for _,name in socket.if_nameindex())
    routes=[x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")]
    if net==a.parent_net or not a.parent_net.startswith("net:[") or interfaces!=["lo"] or routes:raise ValueError("network isolation not demonstrated")
    exe=ex.local_path(a.exe)
    with exe.open("rb") as f:
        if f.read(4)!=b"\x7fELF":raise ValueError("native ELF required")
    folder=ex.output_path(a.directory)
    folder.mkdir(parents=True,exist_ok=False)
    original=ex.local_path(".local-slice-c-dictionary/store.sqlite")
    g=ex.local_path(".local-source-audit/gismu.txt");r=ex.local_path(".local-source-audit/rafsi.txt")
    copy=folder/"fixture.sqlite"
    def identity(path):
        c=sv.open_read(path)
        try:
            digest,provenance,keys,_,_=cw.corpus(c)
            return [digest,provenance,len(keys)]
        finally:c.close()
    original_identity=identity(original)
    from contextlib import closing
    with closing(sqlite3.connect(original.as_uri()+"?mode=ro",uri=True)) as src,closing(sqlite3.connect(copy)) as dest:
        src.backup(dest)
    if identity(copy)!=original_identity:raise ValueError("backup mismatch")
    results={}
    def call(name,args,success=True):
        t=time.perf_counter()
        proc=subprocess.run([str(exe),*map(str,args)],capture_output=True,timeout=90)
        elapsed=time.perf_counter()-t
        if (proc.returncode==0)!=success:raise ValueError("unexpected exit: "+name)
        raw=proc.stdout if success else proc.stderr
        data=json.loads(raw)
        results[name]=dict(exit_code=proc.returncode,elapsed_s=elapsed,output_sha256=hashlib.sha256(ex.canonical(data)).hexdigest())
        return data
    def check(ok,name):
        if not ok:raise ValueError("failed check: "+name)
    def save(name,data):
        f=folder/name
        with f.open("xb") as h:h.write(ex.canonical(data))
        return f
    # Use previously exposed request; lexical fixture selection is not a
    # replay of the earlier hybrid request or a new human judgment.
    old=json.loads(cw.read(ex.local_path(".local-slice-e/selection-baseline.json")))
    req=old["request"];query=req["query"];hints=req["hints"]
    baseline=call("baseline",["analyze",copy,g,r,query,"--baseline",*hints])
    check(baseline["request"]["corpus_sha256"]==original_identity[0] and baseline["request"]["existing"],"lexical request binding")
    selection=dict(request_sha256=baseline["request_sha256"],selection=dict(decision="existing",existing_ids=[baseline["request"]["existing"][0]["id"]],component_ids=[],relation="",definition="",places=[],examples=[],uncertainty="synthetic fixture; no semantic judgment"))
    d=save("selection.json",selection)
    selected=call("explicit_selection",["analyze",copy,g,r,query,d,*hints])
    check(selected["result"]["outcome"]=="existing_candidate" and selected["result"]["approval_status"]=="unapproved","selection not approval")
    check(not call("before_export",["export-approved",copy,"--local-export"])["entries"],"no approval")
    malformed=folder/"malformed.json";malformed.write_bytes(b"{")
    bad=call("invalid_decision",["analyze",copy,g,r,query,malformed,*hints])
    check(bad["result"]["model_status"]=="missing_invalid_or_stale_decision" and bad["result"]["approval_status"]=="unapproved","safe fallback")
    # Existing fixed query vector with its original exposed query; no new inference.
    q=json.loads(cw.read(ex.local_path(".local-slice-d/query-ja.json")))
    check(isinstance(q,list) and len(q)==1,"saved query shape")
    index=ex.local_path(".local-slice-d/full-a8m.vectors.sqlite")
    vector=ex.local_path(".local-slice-d/a8m-query.json")
    hybrid=call("hybrid_saved_vector",["analyze-index",copy,g,r,q[0],index,vector,"--baseline"])
    check(hybrid["index_status"]=="validated_index" and hybrid["result"]["approval_status"]=="unapproved","hybrid baseline")
    # Real fixed morphology files; deliberately artificial concept, no semantic gold.
    synthetic="\ue000"
    roots=["melbi","nanmu"]
    c=call("compose",["compose-multi",copy,g,r,synthetic,*roots])
    check(c["outcome"]=="proposed" and c["semantic_status"]=="unknown" and c["approval_status"]=="unapproved","proposal")
    chosen=None
    for i,item in enumerate(c["candidates"]):
        word=item["word"]
        dec=call("decompose_"+str(i),["decompose-multi",g,r,word])
        if len(dec["candidates"])==1 and dec["candidates"][0]["components"]==roots:
            chosen=word;break
    check(chosen is not None,"unique morphology roundtrip")
    check(not call("after_proposal_export",["export-approved",copy,"--local-export"])["entries"],"proposal not approval")
    rid="offline-e2e-fixture";definition="synthetic offline fixture"
    args=["approve-multi",copy,g,r,chosen,definition,rid,*roots]
    call("approval_missing_flag",args,False)
    approved=call("fixture_approval",[*args,"--approve"])
    check(approved["approval_status"]=="approved_local_only" and approved["semantic_status"]=="unknown","fixture approval")
    hit=call("approved_exact_lookup",["lookup",copy,chosen])
    check(hit["candidates"][0]["source_id"]=="approved" and hit["candidates"][0]["sense_id"]==rid and hit["candidates"][0]["word"]==chosen,"exact lookup")
    call("stale_edit",["edit-approved",copy,rid,"0","synthetic edit","--approve"],False)
    edit=call("edit",["edit-approved",copy,rid,"1","synthetic edited fixture","--approve"])
    check(edit["revision"]==2,"edit revision")
    lookup=call("edited_lookup",["lookup",copy,chosen])
    check(lookup["candidates"][0]["gloss"]=="synthetic edited fixture","edit persisted")
    call("stale_revoke",["revoke-approved",copy,rid,"1","--revoke"],False)
    rev=call("revoke",["revoke-approved",copy,rid,"2","--revoke"])
    check(rev["revision"]==3,"revoke revision")
    hit=call("revoked_lookup",["lookup",copy,chosen])
    check(not any(x["source_id"]=="approved" for x in hit["candidates"]),"revocation")
    history=call("history",["history",copy,rid])
    check(len(history["history"])==3,"history length")
    call("retired_id_reuse",[*args,"--approve"],False)
    check(not call("final_export",["export-approved",copy,"--local-export"])["entries"],"no live approved entries")
    # Formal loader rejects missing/invalid synthetic evaluation inputs.
    call("invalid_evaluation",["validate-eval-db",copy,malformed,malformed,malformed],False)
    check(identity(original)==original_identity,"original unchanged")
    evidence=dict(scope="native Linux real corpus backup; fixture approvals only; no model",status="measured_scoped_offline",
                  parent_namespace=a.parent_net,child_namespace=net,interfaces=interfaces,ipv4_route_rows=len(routes),
                  corpus_sha256=original_identity[0],provenance_sha256=original_identity[1],rows=original_identity[2],
                  executable_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),checks=results,
                  approved_exact_lookup=1,approved_exact_lookup_denominator=1,original_unchanged=True,
                  formal_offline_gate=False,formal_quality_gate=False,external_llm_calls=0)
    # New fixture inputs are kept local; no actual test data or labels.
    save("fixture-exposures.json",sorted({synthetic,definition,"synthetic edited fixture",*roots,chosen}))
    f=save("evidence.json",evidence)
    print(json.dumps(dict(checks=len(results),rows=original_identity[2],approved_exact_lookup="1/1",sha256=hashlib.sha256(f.read_bytes()).hexdigest(),formal_offline_gate=False)))
    return 0

if __name__=="__main__":sys.exit(main())

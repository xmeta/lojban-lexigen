"""Replay saved exposed-development decisions; no model inference."""
import argparse
import copy
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
import eval_exposure_audit as ex
import local_semantic as ls
from offline_slice_k_semantic import PINS as K_PINS, ELF, DB, QUERY, EXPOSURE, digest

ROOT=ex.ROOT
OUT=".local-slice-m/replay-v2"
OLD=".local-slice-e/semantic-0.6b-detail-replay.json"
DEC=".local-slice-e/replay-decision.json"
COMP=".local-slice-e/comparison.sqlite"
J_FIXTURE=".local-slice-j/e2e-j-v1/baseline/fixture-exposures.json"
J_EVIDENCE=".local-slice-j/e2e-j-v1/baseline/evidence.json"
SOURCE_FILES=("tools/offline_slice_m_replay.py","tools/offline_slice_m_replay.sh","tools/local_semantic.py",
              "tools/offline_slice_k_semantic.py","tools/eval_exposure_audit.py","tools/openvino_reference.py")
PINS={**K_PINS,OLD:"f20a994d138b04712e501216caf2973dfd9d050e3f618cf4d4487397c411582c",
      DEC:"43e463f57fe65ec883b38c96f23842f3aaf50f99022291b11fcd68fe9e985534",
      COMP:"066091498a26654e0e93b1ca2166f52dbd48bf0ab625178c4f1548139aa0e3d0",
      ".local-slice-e/semantic-0.6b.json":"1f29f7dec08de0becfe533e61b168a4c602ef90d7dd62fef8ee728d07795ee9a",
      ".local-slice-f/selection-recheck.json":"54296a2b3451344c75f17f1329eb87f504ed8065e02b2900a57acff7befe67ce",
      ".local-slice-e/selection-baseline.json":"e96891842722fe9eb0d9db67a191daade194468325c8ab2fa35621afc40b0e81",
      ".local-slice-d/full-a25m.vectors.sqlite":"ac34438caab4de88e76450a0d4f4a4e4eb52b1babf51ce43cb038ada8777754e",
      ".local-slice-d/a25m-query.json":"edc2d9ba5c91a009b0812bbd507064691c168d7d5bd40ae3f2d4adc98e5550d0",
      ".local-slice-j/source-sha256.txt":"797d9ebcdcf1da80c92790831629cad82e76447a9f13d2150c355b92c9b2f6ed",
      J_FIXTURE:"74cc1da903cf10fcfcf5cfbb9fd044ab98f42bbcf4441ec8fb19bccaa386b4fb",
      J_EVIDENCE:"e467265f3e5be6dc01f69c38d3fae567c614828f1a4c9e08b9aa128e5ec9c7f1",
      ".local-slice-j/e2e-j-v1/evidence.json":"17f24569a53472dc87e732ce6f2d394caeb3b7bad0c215a921bd1891860fc8ed",
      ".local-slice-m/replay-v1/evidence.json":"b96d3512ec93e3739577db856763a0fb4faa61a4051ac4fd58d92ca767fc4e55",
      ".local-slice-m/source-replay-v1/offline_slice_m_replay.py":"9d08added5a8b411a7d440082bf631ae0984de6e7d318a28f5d148c7f755c909",
      ".local-slice-m/source-replay-v1/offline_slice_m_replay.sh":"3fe43410db893edd4e4628d7c9c490fbb17b0348d9f6b4b1694c3dba6bd1d052"}

def require(ok,reason):
    if not ok:raise ValueError(reason)

def source_pins():
    return {name:digest(ROOT/name) for name in SOURCE_FILES}

def pins(sources):
    require(all(digest(ROOT/k)==v for k,v in PINS.items()),"input_pin_mismatch")
    require(source_pins()==sources,"runtime_source_changed")
    with (ROOT/ELF).open("rb") as f:require(f.read(4)==b"\x7fELF","native_elf_required")
    lines=(ROOT/".local-slice-j/source-sha256.txt").read_text().splitlines()
    require(len(lines)==15,"source_manifest_count")
    names=set()
    for line in lines:
        h,n=line.split(None,1);require(digest(ROOT/n)==h,"source_pin_mismatch")
        names.add(n)
    require(len(names)==15,"duplicate_source_manifest_entry")

def read(name):return json.loads((ROOT/name).read_bytes(),object_pairs_hook=ls.unique_object,parse_constant=ls.reject_constant)

def readonly():
    reg=set(read(EXPOSURE));old=read(OLD);decision=read(DEC)
    for name in (OLD,".local-slice-e/semantic-0.6b.json",".local-slice-f/selection-recheck.json",".local-slice-e/selection-baseline.json"):
        r=ls.validate_worker_request(read(name))
        require({r["query"],*r["hints"]}<=reg,"unexposed_request")
    require(old["request_sha256"]==decision["request_sha256"] and old["result"]["model_status"]=="untrusted_decision_validated","saved_decision_mismatch")
    counts={}
    for name,n in ((DB,15685),(COMP,16187)):
        with closing(sqlite3.connect((ROOT/name).as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
            require(db.execute("select count(*) from senses").fetchone()[0]==n,"dictionary_count_mismatch")
            counts[str(n)]=True
            if name==DB:
                for candidate in old["request"]["existing"]+old["request"]["roots"]:
                    row=candidate["row"]
                    actual=db.execute("select source_id,sense_id,word,language,kind,gloss from senses where source_id=? and sense_id=?",(row["source_id"],row["sense_id"])).fetchall()
                    require(actual==[tuple(row[k] for k in ("source_id","sense_id","word","language","kind","gloss"))],"saved_candidate_changed")
    return dict(pins_verified=len(PINS),source_files=15,dictionary_counts=counts,saved_requests=4,saved_decision_bound=True)

def admission(gate,disk):
    gpu=gate.get("gpu_observation")
    return (gate.get("admitted") is True and gate["cpu_percent"]<=50 and gate["available_ram_bytes"]>=3*1024**3
            and disk>=1024**3 and isinstance(gpu,list) and bool(gpu)
            and all(type(x.get("total_mib")) is int and type(x.get("used_mib")) is int
                    and type(x.get("utilization_percent")) is int and 0<=x["used_mib"]<x["total_mib"]
                    and 0<=x["utilization_percent"]<=100 for x in gpu))

def save(folder,name,data):
    path=folder/name
    with path.open("xb") as f:
        f.write(ex.canonical(data));f.flush();os.fsync(f.fileno())
    return path

def failure(e):
    reason=str(e)
    return reason if type(e) is ValueError and re.fullmatch(r"[a-z0-9_]{1,100}",reason) else type(e).__name__

def classify(fresh,replay,decision,old):
    require(ls.validate_worker_request(replay)==ls.validate_worker_request(fresh),"replay_request_changed")
    require(replay["request_sha256"]==fresh["request_sha256"] and replay["index_status"]=="validated_index","replay_binding_changed")
    result=replay["result"];status=result["model_status"]
    require(all(result.get(k)=="unknown" for k in ("semantic_status","place_status","syntax_status")) and result["approval_status"]=="unapproved","unexpected_replay_certification")
    same=fresh["request_sha256"]==decision["request_sha256"]
    if not same:
        require(status=="missing_invalid_or_stale_decision" and not result.get("selected_existing") and not result["new_candidates"],"stale_replay_not_refused")
        return "stale_request_refused"
    selection=decision["selection"];req=fresh["request"]
    require(req==old["request"],"matching_digest_different_request")
    if status=="exact_existing_candidate_requires_review":
        exact={x["id"] for x in req["existing"] if req["query"] in (x["row"]["word"],x["row"]["gloss"])}
        require(bool(exact) and (selection["decision"]=="compose" or (selection["decision"]=="existing" and not exact.intersection(selection["existing_ids"])))
                and not result.get("selected_existing") and not result["new_candidates"],"unjustified_exact_guard")
        return "matching_exact_guard"
    # An invalid decision with a matching digest is an error, never a stale result.
    require(status=="untrusted_decision_validated","matching_decision_rejected")
    require(result["model_requested_decision"]==selection["decision"] and result["outcome"]==old["result"]["outcome"],"replay_outcome_mismatch")
    require([x["candidate_id"] for x in result["selected_existing"]]==selection["existing_ids"]
            and [x["candidate_id"] for x in result["component_evidence"]]==selection["component_ids"],"replay_selection_mismatch")
    return "matching_decision_validated"

def native(parent,folder,sources,report):
    net=os.readlink("/proc/self/ns/net")
    interfaces=sorted(n for _,n in socket.if_nameindex())
    routes=[x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.strip().startswith("Iface")]
    v6=[x.split() for x in Path("/proc/net/ipv6_route").read_text().splitlines() if x.strip()]
    require(re.fullmatch(r"net:\[\d+\]",parent) and net!=parent and interfaces==["lo"] and not routes and not any(x[-1]!="lo" for x in v6),"namespace_not_isolated")
    ram=int(next(x.split()[1] for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:")))*1024
    disk=shutil.disk_usage(ROOT).free
    report.update(namespace=dict(parent=parent,child=net,interfaces=interfaces,ipv4_routes=0,ipv6_nonloopback_routes=0),wsl_ram_bytes=ram,wsl_disk_free_bytes=disk)
    require(ram>=3*1024**3,"wsl_ram_refused")
    require(disk>=1024**3,"wsl_disk_refused")
    pins(sources);report["pins_before"]=True
    report.update(readonly())
    def checkpoint():
        save(folder,"step-%03d.json"%len(list(folder.glob("step-*.json"))),report)
    checkpoint()
    def call(name,args,ok=True):
        t=time.perf_counter()
        try:proc=subprocess.run([str(ROOT/ELF),*map(str,args)],capture_output=True,timeout=30)
        except subprocess.TimeoutExpired as e:
            report["checks"][name]=dict(timeout=True,elapsed_s=time.perf_counter()-t,stdout_sha256=ex.sha(e.stdout or b""),stderr_sha256=ex.sha(e.stderr or b""));checkpoint();raise
        report["checks"][name]=dict(exit_code=proc.returncode,expected_exit=0 if ok else 1,elapsed_s=time.perf_counter()-t,stdout_sha256=ex.sha(proc.stdout),stderr_sha256=ex.sha(proc.stderr))
        checkpoint()
        require(proc.returncode==(0 if ok else 1),"unexpected_cli_exit_"+name)
        value=json.loads(proc.stdout if ok else proc.stderr,object_pairs_hook=ls.unique_object,parse_constant=ls.reject_constant)
        require(isinstance(value,dict) and (ok or isinstance(value.get("error"),str)),"invalid_cli_envelope_"+name)
        return value
    old=read(OLD);decision=read(DEC);reg=set(read(EXPOSURE));q=read(QUERY)[0]
    require(q==old["request"]["query"] and q in reg,"query_binding")
    db=folder/"fixture.sqlite"
    with db.open("xb"):pass
    with closing(sqlite3.connect((ROOT/DB).as_uri()+"?mode=ro&immutable=1",uri=True)) as src,closing(sqlite3.connect(db)) as dst:src.backup(dst)
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1",uri=True)) as fixture:
        require(fixture.execute("select count(*) from senses").fetchone()[0]==15685 and fixture.execute("select count(*) from approval_history").fetchone()[0]==0,"backup_identity_mismatch")
    g=ROOT/".local-source-audit/gismu.txt";r=ROOT/".local-source-audit/rafsi.txt"
    report["replay_arms"]={}
    for model in ("a8m","a25m"):
        args=["analyze-index",db,g,r,q,ROOT/(".local-slice-d/full-"+model+".vectors.sqlite"),ROOT/(".local-slice-d/"+model+"-query.json")]
        fresh=call(model+"_fresh",args+["--baseline"])
        require(fresh["index_status"]=="validated_index" and fresh["result"]["approval_status"]=="unapproved","index_fallback")
        req=ls.validate_worker_request(fresh)
        require(req["query"]==q and not req["hints"] and req["corpus_sha256"]==old["request"]["corpus_sha256"] and req["provenance_sha256"]==old["request"]["provenance_sha256"],"fresh_corpus_binding")
        replay=call(model+"_replay",args+[ROOT/DEC])
        arm=report["replay_arms"][model]=dict(request_sha256=fresh["request_sha256"],matching_request=fresh["request_sha256"]==decision["request_sha256"])
        arm["classification"]=classify(fresh,replay,decision,old);checkpoint()
        bad=copy.deepcopy(decision);bad["request_sha256"]=fresh["request_sha256"];bad["selection"]["existing_ids"]=["s999"]
        invalid=call(model+"_invalid",args+[save(folder,model+"-invalid.json",bad)])
        require(ls.validate_worker_request(invalid)==req and invalid["request_sha256"]==fresh["request_sha256"] and invalid["index_status"]=="validated_index"
                and invalid["result"]["model_status"]=="invalid_decision" and invalid["result"]["approval_status"]=="unapproved"
                and not invalid["result"].get("selected_existing") and not invalid["result"]["new_candidates"],"invalid_selection_accepted")
        arm["invalid_selection_refused"]=True;checkpoint()
    require(any(x["classification"]=="matching_decision_validated" for x in report["replay_arms"].values()),"no_matching_decision_validated")
    require(not call("before_export",["export-approved",db,"--local-export"])["entries"],"unexpected_live_approval")
    # Previously exposed fixture only, not actual user approval.
    synthetic="\ue000";roots=["melbi","nanmu"];definition="synthetic offline fixture";edited="synthetic edited fixture";rid="offline-e2e-fixture"
    prior=set(read(J_FIXTURE));fixed={synthetic,*roots,definition,edited}
    require(len(prior)==6 and prior<=reg and fixed<prior,"fixture_not_exposed")
    word=next(iter(prior-fixed));require(read(J_EVIDENCE)["approved_exact_lookup"]==1,"prior_fixture_not_verified")
    composed=call("fixture_compose",["compose-multi",db,g,r,synthetic,*roots])
    require(composed["outcome"]=="proposed" and composed["approval_status"]=="unapproved" and composed["semantic_status"]=="unknown" and any(x["word"]==word for x in composed["candidates"]),"fixture_compose_mismatch")
    dec=call("fixture_decompose",["decompose-multi",g,r,word])
    require(len(dec["candidates"])==1 and dec["candidates"][0]["components"]==roots,"fixture_roundtrip_mismatch")
    args=["approve-multi",db,g,r,word,definition,rid,*roots]
    call("approval_without_flag",args,False)
    a=call("fixture_approve",args+["--approve"])
    require(a["approval_status"]=="approved_local_only" and a["semantic_status"]=="unknown" and a["sense_id"]==rid,"fixture_approval_failed")
    hit=call("exact_lookup",["lookup",db,word])
    require(hit["candidates"] and all(hit["candidates"][0][k]==v for k,v in dict(source_id="approved",sense_id=rid,word=word,gloss=definition).items()),"exact_lookup_failed")
    call("stale_edit",["edit-approved",db,rid,"0",edited,"--approve"],False)
    edit=call("fixture_edit",["edit-approved",db,rid,"1",edited,"--approve"])
    require(edit["revision"]==2,"edit_revision_mismatch")
    hit=call("edited_lookup",["lookup",db,word]);require(hit["candidates"] and hit["candidates"][0]["sense_id"]==rid and hit["candidates"][0]["gloss"]==edited,"edited_lookup_failed")
    call("stale_revoke",["revoke-approved",db,rid,"1","--revoke"],False)
    rev=call("fixture_revoke",["revoke-approved",db,rid,"2","--revoke"]);require(rev["revision"]==3 and rev["approval_status"]=="revoked","revoke_revision_mismatch")
    require(not any(x["source_id"]=="approved" for x in call("revoked_lookup",["lookup",db,word])["candidates"]),"revoked_lookup_failed")
    history=call("history",["history",db,rid])["history"]
    require([x["revision"] for x in history]==[1,2,3] and [x["action"] for x in history]==["approved","edited","revoked"],"history_mismatch")
    call("retired_id_reuse",args+["--approve"],False)
    require(not call("final_export",["export-approved",db,"--local-export"])["entries"],"live_approval_after_revoke")
    report["fixture_crud_verified"]=True;checkpoint()

def host():
    from openvino_reference import resource_gate
    folder=ROOT/OUT;folder.mkdir(parents=True,exist_ok=False)
    report=dict(model_inference=False,new_exposures=0,private_test_accessed=False,formal_offline_gate=False,formal_quality_gate=False,native_attempted=False)
    sources=None
    try:
        gate=resource_gate();disk=shutil.disk_usage(ROOT).free
        report.update(host_resources=gate,host_disk_free_bytes=disk)
        require(admission(gate,disk),"host_resource_refused")
        sources=source_pins();report["runtime_source_sha256"]=sources
        pins(sources);report["pins_before"]=True
        manifest=save(folder,"host-input.json",sources)
        manifest_sha=digest(manifest);report["host_input_sha256"]=manifest_sha
        report["native_attempted"]=True
        proc=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash","tools/offline_slice_m_replay.sh",manifest_sha],cwd=ROOT,capture_output=True,timeout=180)
        report.update(native_exit_code=proc.returncode,native_stdout_sha256=ex.sha(proc.stdout),native_stderr_sha256=ex.sha(proc.stderr))
        path=folder/"native-evidence.json"
        if path.is_file():
            report["native_evidence_sha256"]=digest(path)
            report["native"]=json.loads(path.read_bytes(),object_pairs_hook=ls.unique_object,parse_constant=ls.reject_constant)
            require(report["native"]["runtime_source_sha256"]==sources,"native_source_binding_failed")
        require(proc.returncode==0 and report.get("native",{}).get("pins_after") is True and report["native"].get("fixture_crud_verified") is True and "failure" not in report["native"],"native_replay_failed")
    except (ValueError,OSError,KeyError,TypeError,IndexError,sqlite3.Error,subprocess.SubprocessError) as e:
        report["failure"]=failure(e)
    finally:
        # Preserve each completed CLI receipt even if the child is killed before its final report.
        steps=sorted(folder.glob("step-*.json"))
        report["partial_checkpoints"]={p.name:digest(p) for p in steps}
        if steps:
            report["last_checkpoint"]=json.loads(steps[-1].read_bytes())
        if sources is not None and report.get("pins_before"):
            try:pins(sources);report["originals_unchanged"]=True
            except (ValueError,OSError,KeyError,TypeError) as e:report["pin_after_failure"]=failure(e);report["failure"]="post_run_pin_mismatch"
    raw=ex.canonical(report)
    with (folder/"evidence.json").open("xb") as f:f.write(raw)
    print(json.dumps(dict(report,evidence_sha256=ex.sha(raw)),sort_keys=True))
    return 2 if "failure" in report else 0

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    a=p.add_mutually_exclusive_group(required=True);a.add_argument("--run",action="store_true");a.add_argument("--native-child")
    p.add_argument("--host-input-sha256")
    args=p.parse_args()
    if args.native_child:
        require(sys.platform=="linux","native_required")
        folder=ROOT/OUT;report=dict(checks={},model_inference=False,new_exposures=0,private_test_accessed=False)
        sources=None
        try:
            require(re.fullmatch(r"[a-f0-9]{64}",args.host_input_sha256 or "") and digest(folder/"host-input.json")==args.host_input_sha256,"host_input_pin_mismatch")
            sources=json.loads((folder/"host-input.json").read_bytes(),object_pairs_hook=ls.unique_object,parse_constant=ls.reject_constant)
            require(set(sources)==set(SOURCE_FILES),"source_manifest_mismatch")
            report["runtime_source_sha256"]=sources
            native(args.native_child,folder,sources,report)
        except (ValueError,OSError,KeyError,TypeError,IndexError,sqlite3.Error,subprocess.SubprocessError) as e:report["failure"]=failure(e)
        finally:
            if sources is not None and report.get("pins_before"):
                try:pins(sources);report["pins_after"]=True
                except (ValueError,OSError,KeyError,TypeError) as e:report["pin_after_failure"]=failure(e);report["failure"]="post_run_pin_mismatch"
        path=save(folder,"native-evidence.json",report)
        print(json.dumps(dict(native_evidence_sha256=digest(path),checks=len(report["checks"])),sort_keys=True))
        sys.exit(2 if "failure" in report else 0)
    else:
        require(os.name=="nt" and args.host_input_sha256 is None,"host_required");sys.exit(host())

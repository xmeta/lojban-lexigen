"""V: preserve the real fixed baseline -> infer-worker -> Rust replay chain.

Only an already admitted, isolated native wrapper may call run_native. This
module does not issue rights, authenticate external parties, install or retry.
The worker's original response FILE and its own stdout/stderr are retained,
along with the exact request FILE, exact decision FILE, and Rust raw streams.
No reconstructed O/local_semantic run stdout is represented as original data.
The saved decision is not raw generated token IDs or scientific certification.
Read-only verify_raw never runs Rust or the model. Tests use only tiny public
synthetic subprocesses and never invoke the operational entry.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import offline_qwen_native as old
import native_runtime_install as o
import local_semantic as ls

ROOT=old.ROOT
require=old.require
CAP=8*1024**2
STAGES={"dependencies":10,"loader":10,"baseline":30,"worker":180,"replay":30}
# Current-Q installer reuses the same bounded native capture, without
# worker-only file limits or changing the five worker evidence stages.
INSTALL_STAGES={"install-bootstrap":90,"install-pip":300,"install-pip_check":60,"install-abi":90}
ANALYSIS_DEADLINE=235
SCOPE="native-worker-raw-v1"
FILES={"request.json","response.json","decision.json","evidence.json"}|{f"{k}-{s}.bin" for k in STAGES for s in ("stdout","stderr")}
DIRS={"home","tmp"}
FIXED_ROOT="/mnt/d/Codex/lojban-lexigen"
FLAGS=dict(approval=False,formal_quality_gate=False,formal_offline_gate=False,formal_performance_gate=False,
           external_rights_authenticity_verified=False,private_test_accessed=False,external_llm_calls=0)
BASE_FIELDS={"outcome","existing_candidates","new_candidates","model_status","semantic_status","place_status","syntax_status","approval_status","reason"}
REPLAY_FIELDS=BASE_FIELDS|{"selected_existing","component_evidence","model_requested_decision","proposed_relation","proposed_definition",
    "proposed_places","proposed_place_evidence","proposed_examples","uncertainty","grounded_detail_drafts","gismu_sha256","rafsi_sha256","morphology_scope"}
BASE_REASON="retrieval is not semantic equivalence; snapshot absence is not language absence"
MODEL_REASON="model proposal only; independent human meaning/place review required"
COMPOSE_REASON="unverified proposal; existing candidates must be reviewed first; snapshot coverage incomplete"
MORPH_SCOPE="cll-4.11-4.12/gismu-only/2-6/v1"
J_SOURCE_MANIFEST=".local-slice-j/source-sha256.txt"
J_SOURCE_MANIFEST_SHA="797d9ebcdcf1da80c92790831629cad82e76447a9f13d2150c355b92c9b2f6ed"
J_SOURCE_NAMES={
    "Cargo.lock","Cargo.toml","tests/cli.rs",
    "src/context_search.rs","src/dev_retrieval.rs","src/eval.rs","src/lib.rs","src/main.rs",
    "src/model_retrieval.rs","src/morph.rs","src/retrieval.rs","src/semantic.rs",
    "src/semantic_detail.rs","src/sqlite_vectors.rs","src/store.rs"
}


def sha(raw):return hashlib.sha256(raw).hexdigest()
def token(v):return json.dumps(v,sort_keys=True,allow_nan=False,separators=(",",":"))
def equal(a,b):return token(a)==token(b)
def wire(v):return json.dumps(v,ensure_ascii=False,allow_nan=False).encode("utf-8")
def hash_ok(v):return isinstance(v,str) and re.fullmatch(r"[a-f0-9]{64}",v) is not None


def checked(path,directory=False):
    s=path.lstat()
    require(not (getattr(s,"st_file_attributes",0)&0x400) and (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1),"unsafe_path")
    require(path.resolve()==path.absolute(),"path_alias")
    return s


def raw_file(path,maximum=CAP,expected=None):
    s=checked(path);require(0<=s.st_size<=maximum,"file_size_limit")
    def ident(x):return (x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns)+(() if os.name=="nt" else (x.st_ctime_ns,))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_BINARY",0)|getattr(os,"O_NONBLOCK",0)),"rb") as f:
        require(ident(os.fstat(f.fileno()))==ident(s),"file_changed")
        raw=f.read(maximum+1)
        require(len(raw)==s.st_size and ident(os.fstat(f.fileno()))==ident(s),"file_changed")
    require(ident(checked(path))==ident(s),"file_changed")
    require(expected is None or hash_ok(expected) and sha(raw)==expected,"file_digest")
    return raw


def write_new(path,raw):
    require(isinstance(raw,bytes) and len(raw)<=CAP,"write_budget")
    with path.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return sha(raw)


def identity(raw):return dict(bytes=len(raw),sha256=sha(raw))


def _prepare_child(parent,worker):
    # Set parent-death signal before exec, then close the fork/prctl race.
    # Direct fixed child cannot outlive its launcher; this is not a general
    # descendant/cgroup containment guarantee. Parent also kills its process
    # group on timeout/overflow. Only the model worker gets the file limit.
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(1,int(signal.SIGKILL),0,0,0)!=0 or os.getppid()!=parent:
        os._exit(125)
    if worker:
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE,(CAP,CAP))


def _capture(folder,stage,cmd,env,cwd,seconds,limit=CAP,native=False):
    """Drain both pipes concurrently, persist at most limit bytes per pipe.

    On timeout/overflow kill Linux process group, retain actual prefixes and
    refuse success. Windows is used only for small direct synthetic children.
    No unbounded communicate()/capture_output buffer. No shell or caller stdin.
    """
    maximum=STAGES.get(stage,INSTALL_STAGES.get(stage,980 if stage=="outer" and not native else 0))
    require((stage in STAGES or stage in INSTALL_STAGES and native or stage=="outer" and not native)
        and 0<limit<=CAP and 0<seconds<=maximum,"capture_contract")
    paths={k:folder/f"{stage}-{k}.bin" for k in ("stdout","stderr")}
    require(all(not p.exists() and not p.is_symlink() for p in paths.values()),"stream_already_exists")
    overflow=threading.Event(); errors=[]; threads=[]; p=None; timed=False; failed=False
    started=time.monotonic()
    def drain(pipe,path):
        try:
            with path.open("xb") as dst:
                left=limit
                while True:
                    b=os.read(pipe.fileno(),65536)
                    if not b:break
                    if len(b)>left:
                        dst.write(b[:left]);overflow.set();break
                    dst.write(b);left-=len(b)
                dst.flush();os.fsync(dst.fileno())
        except Exception as e:errors.append(type(e).__name__);overflow.set()
        finally:pipe.close()
    def kill():
        if p is None:return
        try:
            if os.name=="posix":os.killpg(p.pid,signal.SIGKILL)
            elif p.poll() is None:p.kill()
        except ProcessLookupError:pass
    try:
        kwargs={}
        if native:
            require(sys.platform=="linux" and threading.active_count()==1,"single_threaded_linux_required")
            parent=os.getpid()
            kwargs["preexec_fn"]=lambda:_prepare_child(parent,stage=="worker")
        p=subprocess.Popen(cmd,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            start_new_session=os.name=="posix",**kwargs)
        for k in paths:
            th=threading.Thread(target=drain,args=(getattr(p,k),paths[k]),daemon=True);threads.append(th);th.start()
        end=started+seconds
        while p.poll() is None or any(th.is_alive() for th in threads):
            if overflow.is_set():kill();break
            if time.monotonic()>=end:timed=True;kill();break
            time.sleep(.01)
        try:p.wait(timeout=2)
        except subprocess.TimeoutExpired:kill();failed=True
        for th in threads:th.join(2)
        if any(th.is_alive() for th in threads):kill();failed=True
    except (OSError,ValueError,subprocess.SubprocessError):failed=True;kill()
    elapsed=time.monotonic()-started
    streams={}
    for k,path in paths.items():
        if path.exists():streams[k]=identity(raw_file(path,limit))
        else:streams[k]=None
    return dict(exit_code=p.returncode if p is not None else None,elapsed_seconds=elapsed,timeout=timed,overflow=overflow.is_set(),
        complete=not (timed or overflow.is_set() or failed or errors) and all(v is not None for v in streams.values()),
        command_sha256=sha(wire(cmd)),streams=streams)


def success_process(p):
    require(p["complete"] is True and p["timeout"] is False and p["overflow"] is False and type(p["exit_code"]) is int and p["exit_code"]==0,"process_failed")


def relative(path):
    # The production root is fixed; Windows validation translates the same
    # ROOT-relative names back to the actual WSL invocation strings.
    v=str(path).replace("\\","/")
    if v.startswith(FIXED_ROOT+"/"):return v[len(FIXED_ROOT)+1:]
    p=Path(path)
    return p.relative_to(ROOT).as_posix() if p.is_absolute() else p.as_posix()


def python_rel(path):
    v=relative(path)
    require(re.fullmatch(r"\.local-slice-o/(?:runtime-install|current-q-install)-v[1-9][0-9]{0,2}/venv/bin/python",v) is not None,"installed_python_path")
    return v


def native_path(rel):
    p=PurePosixPath(rel)
    require(not p.is_absolute() and ".." not in p.parts and len(p.parts)>0 and p.parts[0].startswith(".local-"),"local_relative_path")
    return FIXED_ROOT+"/"+p.as_posix()


def commands(folder,python,q):
    out=relative(folder)
    # J analyze uses Store::open, not the separate readonly entry. SQLite URI
    # read-only + immutable prevents writes/sidecars; a missing URI capability
    # must fail the original analyzer, not fall back to a writable filename.
    base=[native_path(old.ELF),"analyze","file:"+native_path(old.DB)+"?mode=ro&immutable=1",native_path(".local-source-audit/gismu.txt"),native_path(".local-source-audit/rafsi.txt"),q]
    return dict(dependencies=[native_path(python),"-B","-s","-c","import importlib.util,json; print(json.dumps([x for x in ('torch','transformers','psutil','safetensors') if importlib.util.find_spec(x) is None]))"],
        loader=["/usr/bin/ldd",native_path(old.ELF)],baseline=base+["--baseline"],worker=[native_path(python),"-B","-s",FIXED_ROOT+"/tools/local_semantic.py","infer-worker","--model","0.6b",
        "--request",native_path(out+"/request.json"),"--output",native_path(out+"/response.json"),"--format","choice-detail"],
        replay=base+[native_path(out+"/decision.json")])


def pinned_query():
    qdoc=ls.strict_json(raw_file(ROOT/old.QUERY,expected=old.PINS[old.QUERY]))
    exposure=ls.strict_json(raw_file(ROOT/old.EXPOSURE,expected=old.PINS[old.EXPOSURE]))
    require(isinstance(qdoc,list) and bool(qdoc) and isinstance(qdoc[0],str) and bool(qdoc[0].strip()) and qdoc[0] in exposure,"unexposed_query")
    return qdoc[0]


def verify_historical_j_inputs():
    # J remains an immutable historical source snapshot; the current checkout
    # may contain a newer Q source revision and must not be compared to J.
    require(old.PINS.get(J_SOURCE_MANIFEST)==J_SOURCE_MANIFEST_SHA,"J_source_manifest_pin")
    for name,expected in old.PINS.items():
        if name==J_SOURCE_MANIFEST:
            continue
        path=ROOT/name
        checked(path)
        require(old.digest(path)==expected,"input_pin_mismatch")
    manifest=raw_file(ROOT/J_SOURCE_MANIFEST,maximum=65536,expected=J_SOURCE_MANIFEST_SHA)
    seen={}
    for line in manifest.decode("ascii").splitlines():
        fields=line.split(None,1)
        require(len(fields)==2 and hash_ok(fields[0]) and fields[1] in J_SOURCE_NAMES
                and fields[1] not in seen,"J_source_manifest_entry")
        path=ROOT/".local-slice-j"/"build-source"/fields[1]
        checked(path)
        require(old.digest(path)==fields[0],"J_source_pin_mismatch")
        seen[fields[1]]=fields[0]
    require(set(seen)==J_SOURCE_NAMES,"J_source_census")
    source_root=ROOT/".local-slice-j"/"build-source"
    checked(source_root,True)
    require({p.name for p in source_root.iterdir()}=={"Cargo.toml","Cargo.lock","src","tests"},
            "J_source_root_census")
    for folder in ("src","tests"):
        directory=source_root/folder
        checked(directory,True)
        expected={PurePosixPath(name).name for name in J_SOURCE_NAMES if name.startswith(folder+"/")}
        require({p.name for p in directory.iterdir()}==expected,"J_source_dir_census")
    return seen


def fixed_inputs():
    db=ROOT/old.DB
    checked(db)
    require(all(not Path(str(db)+s).exists() and not Path(str(db)+s).is_symlink() for s in ("-wal","-shm","-journal")),"database_sidecar_present")
    elf=ROOT/old.ELF; checked(elf)
    with elf.open("rb") as f:require(f.read(4)==b"\x7fELF","native_elf_magic")
    verify_historical_j_inputs()  # old PINS + historical build-source/manifest; never current-root J equality
    require(all(not Path(str(db)+s).exists() and not Path(str(db)+s).is_symlink() for s in ("-wal","-shm","-journal")),"database_sidecar_present")


def rust_marker_spans(gloss):
    """Frozen J semantic_detail::markers: offsets and boundaries are bytes."""
    b=gloss.encode("utf-8");spans=[];i=0
    def boundary(v):return 48<=v<=57 or 65<=v<=90 or 97<=v<=122 or v==95
    while i<len(b):
        if b[i]!=120 or (i>0 and boundary(b[i-1])):i+=1;continue
        j=i+1
        if j<len(b) and b[j]==95:j+=1
        brace=j<len(b) and b[j]==123
        if brace:j+=1
        if j>=len(b):break
        v=b[j]
        if not 49<=v<=53:i+=1;continue
        j+=1
        if brace:
            if j>=len(b) or b[j]!=125:i+=1;continue
            j+=1
        if j<len(b) and boundary(b[j]):i+=1;continue
        spans.append((i,j,v-48));i=j
    return b,spans


# Rust char::is_whitespace uses Unicode White_Space, not Python str.isspace
# (Python additionally accepts U+001C..U+001F). Frozen punctuation is exact.
RUST_TRIM="\u0009\u000a\u000b\u000c\u000d\u0020\u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000$,;、。"
DRAFT_UNCERTAINTY="Marker excerpts are not validated role descriptions; head inheritance may be wrong. Omitted arguments are unspecified."


def definition_evidence(row):
    b,spans=rust_marker_spans(row["gloss"])
    ordered=bool(spans) and all(n==i+1 for i,(_,_,n) in enumerate(spans))
    items=[]
    for i,(start,end,n) in enumerate(spans[:32]):
        stop=spans[i+1][0] if i+1<len(spans) else len(b)
        span=b[end:stop].decode("utf-8").strip(RUST_TRIM)
        items.append(dict(index=n,marker=b[start:end].decode("ascii"),byte_offset=start,following_excerpt=span[:240],excerpt_truncated=len(span)>240))
    return dict(source_id=row["source_id"],sense_id=row["sense_id"],word=row["word"],definition=row["gloss"],marker_mentions=items,marker_count=len(spans),
        interpretation="ordered_marker_spans_not_roles_verified" if ordered else "no_unambiguous_ordered_marker_spans",semantic_status="unknown",place_status="unknown")


def grounded_draft(row,word,head):
    ev=definition_evidence(row);places=[]
    if ev["interpretation"]=="ordered_marker_spans_not_roles_verified":
        places=[dict(index=m["index"],component_place=m["index"],source_id=row["source_id"],sense_id=row["sense_id"],
            role_excerpt=m["following_excerpt"],status="unverified_hypothesis") for m in ev["marker_mentions"]]
    examples=[]
    if places and re.fullmatch(r"[a-z']{1,128}",word):
        examples=["da "+word]+(["da "+word+" de"] if len(places)>=2 else [])
    return dict(word=word,basis="last_component_head_hypothesis" if head else "selected_sense_definition",source_evidence=ev,place_hypotheses=places,
        example_templates=examples,example_status="unverified_template",semantic_status="unknown",place_status="unknown",syntax_status="unknown",uncertainty=DRAFT_UNCERTAINTY)


def candidate_evidence(items,allowed):
    require(isinstance(items,list) and len(items)==len(allowed),"candidate_evidence_census")
    for item,a in zip(items,allowed):
        require(isinstance(item,dict) and set(item)=={"candidate_id","row","definition_evidence","manifests","approval"}
            and item["candidate_id"]==a["id"] and equal(item["row"],a["row"]) and isinstance(item["definition_evidence"],dict),"candidate_evidence_binding")
        manifests=item["manifests"];source=a["row"]["source_id"]
        require(equal(item["definition_evidence"],definition_evidence(a["row"])),"candidate_definition_binding")
        require(isinstance(manifests,list),"candidate_manifest_type")
        if source=="approved":require(isinstance(item["approval"],dict),"candidate_approval_missing")
        else:require(item["approval"] is None and bool(manifests),"candidate_provenance_missing")
        for m in manifests:
            require(isinstance(m,dict) and set(m)=={"schema_version","sha256","row_count","source_id","language","canonical_url","revision","license_status"}
                and type(m["schema_version"]) is int and m["schema_version"]==1 and hash_ok(m["sha256"]) and type(m["row_count"]) is int and m["row_count"]>0
                and m["source_id"]==source and m["language"]==a["row"]["language"] and isinstance(m["canonical_url"],str) and m["canonical_url"].startswith("https://")
                and (m["revision"] is None or isinstance(m["revision"],str)) and m["license_status"]=="local_use_permitted","candidate_manifest_binding")
        require([m["sha256"] for m in manifests]==sorted(set(m["sha256"] for m in manifests)),"candidate_manifest_census")


def baseline_value(raw,q):
    b=ls.strict_json(raw)
    require(isinstance(b,dict) and set(b)=={"request","request_sha256","result"},"baseline_schema")
    r=ls.validate_worker_request(b)
    require(r["query"]==q and r["hints"]==[] and r["retrieval"]=="lexical","fixed_request_scope")
    result=b["result"]
    require(isinstance(result,dict) and set(result)==BASE_FIELDS and result["reason"]==BASE_REASON,"baseline_result_schema")
    require(result["model_status"]=="not_requested" and result["approval_status"]=="unapproved" and all(result[k]=="unknown" for k in ("semantic_status","place_status","syntax_status")),"baseline_not_neutral")
    require(result["outcome"]==("ambiguous" if r["existing"] else "abstain") and result["new_candidates"]==[],"baseline_outcome")
    candidate_evidence(result["existing_candidates"],r["existing"])
    return b


def response_value(raw,b,manifest,versions=None):
    v=ls.strict_json(raw)
    require(isinstance(v,dict) and set(v)=={"decision","metrics"},"worker_response_schema")
    d=v["decision"];require(isinstance(d,dict) and set(d)=={"request_sha256","selection"} and d["request_sha256"]==b["request_sha256"],"worker_request_binding")
    sel=d["selection"]; require(isinstance(sel,dict) and set(sel)==set(ls.SCHEMA),"worker_selection_schema")
    mode=sel["decision"]; existing=sel["existing_ids"]; roots=sel["component_ids"]
    require(isinstance(existing,list) and isinstance(roots,list) and all(isinstance(x,str) for x in existing+roots),"selection_id_types")
    require(set(existing)<={x["id"] for x in b["request"]["existing"]} and set(roots)<={x["id"] for x in b["request"]["roots"]},"selection_id_binding")
    require((mode=="existing" and len(existing)==1 and not roots) or (mode=="ambiguous" and 1<=len(existing)<=6 and len(set(existing))==len(existing) and not roots)
        or (mode=="compose" and not existing and 2<=len(roots)<=6) or (mode=="abstain" and not existing and not roots),"selection_cardinality")
    require(sel["relation"] in (set(ls.RELATIONS.values()) if mode=="compose" else {""}) and sel["definition"]==(b["request"]["query"] if mode=="compose" else "")
        and sel["places"]==[] and sel["examples"]==[] and sel["uncertainty"]=="Model selected IDs only; meaning, relation, places and syntax are not verified.","choice_detail_contract")
    m=ls.validate_worker_metrics(v["metrics"],"0.6b","choice-detail")
    require(equal(m["artifact_manifest"],manifest) and (versions is None or equal(m["runtime"],{k:versions[k] for k in ("torch","transformers")})),"worker_runtime_binding")
    return v


def replay_value(raw,b,v):
    r=ls.strict_json(raw)
    require(isinstance(r,dict) and set(r)=={"request","request_sha256","result"},"replay_schema")
    ls.validate_worker_request(r)
    require(r["request_sha256"]==b["request_sha256"] and equal(r["request"],b["request"]),"fresh_request_changed")
    value=dict(r,runner=v["metrics"])
    require(old.validated(value,v["metrics"]["artifact_manifest"]),"rust_replay_rejected")
    result=r["result"]; sel=v["decision"]["selection"]
    require(isinstance(result,dict) and set(result)==REPLAY_FIELDS and result["morphology_scope"]==MORPH_SCOPE
        and result["proposed_place_evidence"]==[],"replay_result_schema")
    require(all(equal(result[k],sel[k2]) for k,k2 in (("model_requested_decision","decision"),("proposed_relation","relation"),
        ("proposed_definition","definition"),("proposed_places","places"),("proposed_examples","examples"),("uncertainty","uncertainty"))),"replay_selection_binding")
    require(equal(result["existing_candidates"],b["result"]["existing_candidates"]),"existing_evidence_changed")
    for name,ids,items in (("selected_existing",sel["existing_ids"],b["request"]["existing"]),("component_evidence",sel["component_ids"],b["request"]["roots"])):
        expected={x["id"]:x["row"] for x in items}; got=result[name]
        require(isinstance(got,list) and [x["candidate_id"] for x in got]==ids and all(equal(x["row"],expected[x["candidate_id"]]) for x in got),"replay_candidate_binding")
        candidate_evidence(got,[dict(id=i,row=expected[i]) for i in ids])
    baseline_by_id={x["candidate_id"]:x for x in b["result"]["existing_candidates"]}
    require(all(equal(x,baseline_by_id[x["candidate_id"]]) for x in result["selected_existing"]),"selected_provenance_changed")
    require(result["gismu_sha256"]==old.PINS[".local-source-audit/gismu.txt"] and result["rafsi_sha256"]==old.PINS[".local-source-audit/rafsi.txt"],"replay_morphology_pins")
    mode=sel["decision"]; existing=result["existing_candidates"]; new=result["new_candidates"]
    # Frozen J resolve rejects compose on any exact hit, and existing when
    # the selected sense is not an exact hit but one is present in the request.
    exact={a["id"] for a in b["request"]["existing"] if a["row"]["word"]==b["request"]["query"] or a["row"]["gloss"]==b["request"]["query"]}
    require(not exact or mode!="compose" and (mode!="existing" or bool(exact.intersection(sel["existing_ids"]))),"exact_existing_requires_review")
    require(result["reason"]==(COMPOSE_REASON if mode=="compose" else MODEL_REASON),"replay_reason")
    require(isinstance(existing,list) and isinstance(new,list) and len(new)<=12 and (mode=="compose" or not new),"replay_outcome_census")
    words=[x["row"]["word"] for x in result["component_evidence"]]
    for item in new:
        require(isinstance(item,dict) and set(item)=={"word","components","rafsi","score"} and isinstance(item["word"],str)
            and bool(re.fullmatch(r"[a-z']{1,30}",item["word"])) and equal(item["components"],words)
            and isinstance(item["rafsi"],list) and len(item["rafsi"])==len(words) and all(isinstance(x,str) and re.fullmatch(r"[a-z']{3,5}",x) for x in item["rafsi"])
            and type(item["score"]) is int,"new_candidate_binding")
    expected_drafts=([grounded_draft(x["row"],x["row"]["word"],False) for x in result["selected_existing"]]
        if mode in ("existing","ambiguous") else [grounded_draft(result["component_evidence"][-1]["row"],x["word"],True) for x in new] if mode=="compose" else [])
    require(equal(result["grounded_detail_drafts"],expected_drafts),"draft_binding")
    outcome=("existing_candidate" if mode=="existing" else "ambiguous" if mode=="ambiguous" or existing else "proposed" if mode=="compose" and new else "abstain")
    require(result["outcome"]==outcome,"replay_outcome_binding")
    return r


def _summary(net,probe,stages,processes,python,manifest,b,v,r,files,analysis_elapsed):
    return dict(FLAGS,scope=SCOPE,new_model_inference=True,launch_attempted=True,pins_unchanged=True,namespace=net,route_probe=probe,
        wsl_stages=stages,processes=processes,python_path=python,artifact_manifest=manifest,request_sha256=b["request_sha256"],
        model_status=r["result"]["model_status"],runner_status=v["metrics"]["status"],stages_resources=v["metrics"],files=files,
        analysis_elapsed_seconds=analysis_elapsed)


def run_native(folder,python,parent_namespace):
    """Execute the fixed admitted native stage once; wrapper owns authorization.

    Returns {'native_result': ..., 'raw_evidence_sha256': ...}. On refusal,
    retained worker-raw/evidence.json has no success credit and raises.
    """
    require(sys.platform=="linux" and str(ROOT)==FIXED_ROOT,"fixed_native_root")
    checked(folder,True); py=python_rel(python); require(str(Path(python))==native_path(py),"native_python_identity")
    out=folder/"worker-raw";out.mkdir(mode=0o700)
    report=dict(FLAGS,scope=SCOPE,new_model_inference=False,launch_attempted=False,processes={},wsl_stages={})
    processes=report["processes"];stages=report["wsl_stages"]
    b=None; q=None; refused=False; phase="admission"
    def sample(stage):
        nonlocal refused,phase
        phase=stage;refused=True
        o.sample(out,report,stage,ram=old.MIN_RAM)
        refused=False
    try:
        net=old.namespace(parent_namespace);probe=old.route_probe();o.validate_network(dict(namespace=net,route_probe=probe))
        report.update(namespace=net,route_probe=probe)
        sample("dependencies")
        fixed_inputs();o.target()
        require(o.sha(Path(python))==o.receipt.PY_SHA,"installed_python_pin")
        manifest=ls.verified_files("0.6b");q=pinned_query()
        require(not ls.model_path("4b").exists(),"prior_missing_model_changed")
        env=o.env_for(out);cmd=commands(out,py,q)
        analysis_started=None
        def execute(stage):
            seconds=STAGES[stage]
            if analysis_started is not None:
                seconds=min(seconds,ANALYSIS_DEADLINE-(time.monotonic()-analysis_started))
            processes[stage]=_capture(out,stage,cmd[stage],env,ROOT,seconds,native=True)
            success_process(processes[stage]);return raw_file(out/(stage+"-stdout.bin"))
        require(ls.strict_json(execute("dependencies"))==[],"native_dependencies_missing")
        sample("loader")
        loader=execute("loader");require(0<len(loader)<=65536 and b"not found" not in loader,"native_elf_dependencies_missing")
        analysis_started=time.monotonic()
        sample("baseline")
        b=baseline_value(execute("baseline"),q)
        request=dict(b,runner={"status":"not_requested"});write_new(out/"request.json",wire(request))
        sample("worker");report["launch_attempted"]=True
        execute("worker")
        require(raw_file(out/"request.json")==wire(request),"worker_request_changed")
        v=response_value(raw_file(out/"response.json"),b,manifest)
        write_new(out/"decision.json",wire(v["decision"]))
        sample("replay")
        r=replay_value(execute("replay"),b,v)
        analysis_elapsed=time.monotonic()-analysis_started
        require(0<analysis_elapsed<=ANALYSIS_DEADLINE,"analysis_deadline")
        sample("post_pins")
        fixed_inputs();require(equal(ls.verified_files("0.6b"),manifest) and o.sha(Path(python))==o.receipt.PY_SHA,"post_model_or_python_changed")
        require(equal(old.namespace(parent_namespace),net) and equal(old.route_probe(),probe),"namespace_changed")
        require(raw_file(out/"request.json")==wire(request) and raw_file(out/"decision.json")==wire(v["decision"]),"request_decision_changed")
        files={name:identity(raw_file(out/name)) for name in FILES-{"evidence.json"}}
        summary=_summary(net,probe,stages,processes,py,manifest,b,v,r,files,analysis_elapsed)
        report=dict(scope=SCOPE,success=True,native_result=summary)
    except Exception as exc:
        p=processes.get(phase,{})
        status=("resource_refused" if refused else "timeout" if p.get("timeout") is True else "output_limit" if p.get("overflow") is True
                else "missing_worker_response" if phase=="worker" and not (out/"response.json").is_file() else "invalid_or_failed")
        report.update(success=False,new_model_inference=False,failure=type(exc).__name__,failure_stage=phase,failure_status=status,
            neutral_fallback=dict(available=False,adopted=False,current=False))
        # Only a previously verified neutral baseline may be offered, and only
        # after fresh admitted input pins. On a resource refusal, do not even
        # sample again. No model/replay retry and no claim of semantic approval.
        if b is not None and not refused and phase in ("worker","replay"):
            try:
                sample("fallback_pins");fixed_inputs()
                require(pinned_query()==q and equal(baseline_value(raw_file(out/"baseline-stdout.bin"),q),b),"fallback_baseline_changed")
                report["neutral_fallback"]=dict(available=True,adopted=False,current=True,request_sha256=b["request_sha256"],
                    stdout_sha256=sha(raw_file(out/"baseline-stdout.bin")),model_credit=False)
            except Exception as fallback_error:
                report["fallback_failure"]=type(fallback_error).__name__
        # Retain originals even on parse/timeout/overflow; do not synthesize a
        # baseline as an accepted answer. No retries or new exposures.
        report["partial_files"]={}
        for name in FILES-{"evidence.json"}:
            try:
                if (out/name).exists():report["partial_files"][name]=identity(raw_file(out/name))
            except (OSError,ValueError):report["partial_files"][name]={"unverified":True}
        write_new(out/"evidence.json",wire(report));raise
    h=write_new(out/"evidence.json",wire(report))
    return dict(native_result=summary,raw_evidence_sha256=h)


def _verify(folder,expected_sha256,native_result,q,expected_manifest=None,expected_versions=None,expected_python=None):
    require(hash_ok(expected_sha256),"external_raw_evidence_sha_required")
    out=folder/"worker-raw";checked(out,True)
    require({x.name for x in out.iterdir()}==FILES|DIRS,"raw_output_census")
    for name in DIRS:checked(out/name,True)
    doc=ls.strict_json(raw_file(out/"evidence.json",expected=expected_sha256))
    require(equal(doc,dict(scope=SCOPE,success=True,native_result=native_result)),"raw_success_binding")
    n=doc["native_result"];manifest=n["artifact_manifest"];py=python_rel(n["python_path"])
    require(expected_python is not None and isinstance(expected_manifest,dict) and isinstance(expected_versions,dict)
        and {"torch","transformers"}<=set(expected_versions) and py==python_rel(expected_python) and equal(manifest,expected_manifest),"expected_native_identity")
    o.validate_network(n);stages=n["wsl_stages"];processes=n["processes"]
    require(set(stages)==set(STAGES)|{"post_pins"} and set(processes)==set(STAGES) and all(o.receipt.strict_resources(x) and x["available_ram_bytes"]>=old.MIN_RAM for x in stages.values()),"stage_resources")
    cmd=commands(out,py,q);data={name:raw_file(out/name) for name in FILES-{"evidence.json"}}
    files={name:identity(raw) for name,raw in data.items()}
    for k,p in processes.items():
        success_process(p)
        require(type(p["elapsed_seconds"]) in (int,float) and 0<p["elapsed_seconds"]<=STAGES[k]+5,"process_elapsed")
        require(equal(p,dict(exit_code=0,elapsed_seconds=p["elapsed_seconds"],timeout=False,overflow=False,complete=True,command_sha256=sha(wire(cmd[k])),
            streams={s:files[f"{k}-{s}.bin"] for s in ("stdout","stderr")})),"process_raw_binding")
    require(ls.strict_json(data["dependencies-stdout.bin"])==[],"native_dependencies_missing")
    loader=data["loader-stdout.bin"];require(0<len(loader)<=65536 and b"not found" not in loader,"native_elf_dependencies_missing")
    b=baseline_value(data["baseline-stdout.bin"],q)
    require(data["request.json"]==wire(dict(b,runner={"status":"not_requested"})),"exact_worker_request")
    v=response_value(data["response.json"],b,manifest,expected_versions)
    require(data["decision.json"]==wire(v["decision"]),"exact_replay_decision")
    r=replay_value(data["replay-stdout.bin"],b,v)
    elapsed=n["analysis_elapsed_seconds"]
    require(type(elapsed) in (int,float) and sum(processes[k]["elapsed_seconds"] for k in ("baseline","worker","replay"))<=elapsed<=ANALYSIS_DEADLINE,"analysis_elapsed")
    require(equal(n,_summary(n["namespace"],n["route_probe"],stages,processes,py,manifest,b,v,r,files,elapsed)),"native_summary_mismatch")
    require(raw_file(out/"evidence.json",expected=expected_sha256) and {x.name for x in out.iterdir()}==FILES|DIRS,"post_census")
    for name,info in files.items():require(identity(raw_file(out/name,expected=info["sha256"]))==info,"post_raw_changed")
    return dict(raw_evidence_sha256=expected_sha256,request_sha256=b["request_sha256"],worker_response_sha256=files["response.json"]["sha256"],
        replay_stdout_sha256=files["replay-stdout.bin"]["sha256"],raw_worker_result_verified=True,external_rights_authenticity_verified=False,
        raw_generated_tokens_available=False,formal_quality_gate=False)


def verify_raw(folder,expected_sha256,native_result,*,expected_manifest,expected_versions,expected_python):
    """Validate retained originals; does not execute model/Rust or resource probes.

    Caller must authenticate/install-bind expected manifest, versions and
    interpreter independently. All three are mandatory. Fixed previously
    exposed query is re-read by pinned SHA.
    """
    require(hash_ok(expected_sha256) and isinstance(expected_manifest,dict) and bool(expected_manifest)
        and isinstance(expected_versions,dict) and {"torch","transformers"}<=set(expected_versions)
        and expected_python is not None,"external_raw_evidence_and_identities_required")
    return _verify(folder,expected_sha256,native_result,pinned_query(),expected_manifest,expected_versions,expected_python)


class Tests(unittest.TestCase):
    def test_actual_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp).resolve();cmd=[sys.executable,"-B","-c","import sys;sys.stdout.buffer.write(b'actual');sys.stderr.buffer.write(b'diagnostic')"]
            p=_capture(d,"baseline",cmd,None,d,5,limit=32);success_process(p)
            self.assertEqual(p["streams"],dict(stdout=identity(b"actual"),stderr=identity(b"diagnostic")))
            self.assertEqual(raw_file(d/"baseline-stdout.bin",expected=p["streams"]["stdout"]["sha256"]),b"actual")
            with self.assertRaises(ValueError):_capture(d,"baseline",cmd,None,d,5)
            p=_capture(d,"worker",[sys.executable,"-B","-c","import sys,time;print('partial',flush=True);time.sleep(3)"],None,d,.5,limit=32)
            self.assertTrue(p["timeout"]);self.assertFalse(p["complete"])
            self.assertIn(b"partial",raw_file(d/"worker-stdout.bin"))
            p=_capture(d,"replay",[sys.executable,"-B","-c","import sys;sys.stdout.buffer.write(b'x'*4096)"],None,d,5,limit=16)
            self.assertTrue(p["overflow"]);self.assertEqual(len(raw_file(d/"replay-stdout.bin")),16)
            with self.assertRaises(ValueError):success_process(p)

    def test_request_and_decision(self):
        q="synthetic";r=dict(schema_version=1,query=q,hints=[],corpus_sha256="a"*64,provenance_sha256="b"*64,retrieval="lexical",existing=[],roots=[])
        b=dict(request=r,request_sha256=sha(json.dumps(r,ensure_ascii=False,separators=(",",":")).encode()),result=dict(model_status="not_requested",approval_status="unapproved",semantic_status="unknown",place_status="unknown",syntax_status="unknown",existing_candidates=[],outcome="abstain",new_candidates=[],reason=BASE_REASON))
        self.assertEqual(baseline_value(wire(b),q),b)
        with self.assertRaises(ValueError):baseline_value(wire(b),"changed")
        with self.assertRaises(ValueError):baseline_value(wire(dict(b,request_sha256="0"*64)),q)
        with self.assertRaises(ValueError):response_value(wire(dict(decision=dict(request_sha256="0"*64,selection={}),metrics={})),b,{})

    def test_historical_j_snapshot_is_separate_from_current_root(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();source=root/".local-slice-j"/"build-source"
            (source/"src").mkdir(parents=True);(source/"tests").mkdir()
            pins={}
            for name in J_SOURCE_NAMES:
                path=source/name;path.parent.mkdir(parents=True,exist_ok=True)
                data=("historical:"+name).encode();path.write_bytes(data);pins[name]=sha(data)
            manifest="".join("%s  %s\n"%(pins[name],name) for name in sorted(pins)).encode("ascii")
            manifest_path=root/J_SOURCE_MANIFEST;manifest_path.parent.mkdir(parents=True,exist_ok=True)
            manifest_path.write_bytes(manifest);manifest_sha=sha(manifest)
            other=root/"other.txt";other.write_bytes(b"other pinned input")
            old_pins={J_SOURCE_MANIFEST:manifest_sha,"other.txt":sha(other.read_bytes())}
            with patch.multiple(sys.modules[__name__],ROOT=root,J_SOURCE_MANIFEST_SHA=manifest_sha):
                with patch.object(old,"PINS",old_pins),patch.object(old,"digest",side_effect=lambda p:sha(p.read_bytes())):
                    self.assertEqual(verify_historical_j_inputs(),pins)
                    self.assertFalse((root/"src/main.rs").exists())
                    main_source=source/"src/main.rs";main_source.write_bytes(b"tampered")
                    with self.assertRaisesRegex(ValueError,"J_source_pin_mismatch"):
                        verify_historical_j_inputs()
                    main_source.write_bytes(("historical:src/main.rs").encode())
                    bad_pins=dict(old_pins);bad_pins[J_SOURCE_MANIFEST]="c"*64
                    with patch.object(old,"PINS",bad_pins):
                        with self.assertRaisesRegex(ValueError,"J_source_manifest_pin"):
                            verify_historical_j_inputs()


    @staticmethod
    def public_fixture(folder,python_path=".local-slice-o/runtime-install-v1/venv/bin/python"):
        """Create only a public synthetic saved chain; no operational inputs."""
        from unittest.mock import patch
        q="synthetic";req=dict(schema_version=1,query=q,hints=[],corpus_sha256="a"*64,provenance_sha256="b"*64,retrieval="lexical",existing=[],roots=[])
        h=sha(json.dumps(req,ensure_ascii=False,separators=(",",":")).encode())
        neutral=dict(model_status="not_requested",approval_status="unapproved",semantic_status="unknown",place_status="unknown",syntax_status="unknown",existing_candidates=[],outcome="abstain",new_candidates=[],reason=BASE_REASON)
        b=dict(request=req,request_sha256=h,result=neutral)
        selection=dict(decision="abstain",existing_ids=[],component_ids=[],relation="",definition="",places=[],examples=[],uncertainty="Model selected IDs only; meaning, relation, places and syntax are not verified.")
        versions=dict(torch="2.11.0+cpu",transformers="5.8.0")
        manifest={name:dict(bytes=size,sha256=pin[4:] if pin.startswith("sha:") else "c"*64) for name,(size,pin) in ls.files("0.6b").items()}
        repo,rev,_=ls.MODELS["0.6b"]
        metrics=dict(model=repo,revision=rev,artifact_manifest=manifest,runtime=versions,device="cpu",dtype="float32",threads=4,seed=20261204,max_new_tokens=9,
            format="choice-detail",format_enforcer_version=None,input_tokens=32,output_tokens=2,load_s=1.,tokenize_s=.1,generation_s=.2,total_s=1.5,
            rss_sampled_peak_bytes=1024,rss_sample_count=1,vram_used_by_this_backend_bytes=0,status="unvalidated_model_output")
        v=dict(decision=dict(request_sha256=h,selection=selection),metrics=metrics)
        r=dict(request=req,request_sha256=h,result=dict(neutral,model_status="untrusted_decision_validated",outcome="abstain",new_candidates=[],selected_existing=[],component_evidence=[],
            model_requested_decision="abstain",proposed_relation="",proposed_definition="",proposed_places=[],proposed_examples=[],uncertainty=selection["uncertainty"],
            gismu_sha256=old.PINS[".local-source-audit/gismu.txt"],rafsi_sha256=old.PINS[".local-source-audit/rafsi.txt"],reason=MODEL_REASON,
            morphology_scope=MORPH_SCOPE,proposed_place_evidence=[],grounded_detail_drafts=[]))
        root=folder.parent.parent;out=folder/"worker-raw";out.mkdir(parents=True)
        for name in DIRS:(out/name).mkdir()
        py=python_rel(python_path)
        data={"baseline-stdout.bin":wire(b),"worker-stdout.bin":b"", "replay-stdout.bin":wire(r),"dependencies-stdout.bin":b"[]\n","loader-stdout.bin":b"synthetic loader\n",
            "request.json":wire(dict(b,runner={"status":"not_requested"})),"response.json":wire(v),"decision.json":wire(v["decision"])}
        data.update({k+"-stderr.bin":b"" for k in STAGES});data["worker-stderr.bin"]=b"synthetic diagnostic"
        for name,raw in data.items():write_new(out/name,raw)
        with patch(__name__+".ROOT",root):
            cmd=commands(out,py,q);files={k:identity(raw) for k,raw in data.items()}
        net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
        stages={k:dict(cpu_percent=20,available_ram_bytes=old.MIN_RAM,disk_free_bytes=10*1024**3) for k in set(STAGES)|{"post_pins"}}
        processes={k:dict(exit_code=0,elapsed_seconds=.1,timeout=False,overflow=False,complete=True,command_sha256=sha(wire(cmd[k])),streams={s:files[k+"-"+s+".bin"] for s in ("stdout","stderr")}) for k in STAGES}
        summary=_summary(net,dict(ipv4=101,ipv6=99),stages,processes,py,manifest,b,v,r,files,1.)
        pin=write_new(out/"evidence.json",wire(dict(scope=SCOPE,success=True,native_result=summary)))
        return dict(q=q,b=b,v=v,r=r,selection=selection,manifest=manifest,versions=versions,py=py,data=data,files=files,summary=summary,pin=pin)

    def test_frozen_j_selection_modes(self):
        # Synthetic candidates only, with the frozen J source/evidence shape.
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve()/".local-slice-v/fixture"
            f=self.public_fixture(folder);q=f["q"];metrics=f["v"]["metrics"]
            def allowed(id,word,gloss="synthetic definition"):
                return dict(id=id,row=dict(source_id="fixture",sense_id=id,word=word,language="ja",kind="gismu",gloss=gloss))
            def evidence(a):
                row=a["row"]
                ev=dict(source_id=row["source_id"],sense_id=row["sense_id"],word=row["word"],definition=row["gloss"],marker_mentions=[],marker_count=0,
                    interpretation="no_unambiguous_ordered_marker_spans",semantic_status="unknown",place_status="unknown")
                return dict(candidate_id=a["id"],row=row,definition_evidence=ev,approval=None,manifests=[dict(schema_version=1,sha256="a"*64,row_count=4,
                    source_id="fixture",language="ja",canonical_url="https://example.invalid/fixture",revision=None,license_status="local_use_permitted")])
            def draft(word,basis,item):
                return dict(word=word,basis=basis,source_evidence=item["definition_evidence"],place_hypotheses=[],example_templates=[],example_status="unverified_template",
                    semantic_status="unknown",place_status="unknown",syntax_status="unknown",uncertainty="Marker excerpts are not validated role descriptions; head inheritance may be wrong. Omitted arguments are unspecified.")
            def fixture(mode,existing,roots,new):
                req=dict(f["b"]["request"],existing=existing,roots=roots)
                h=sha(json.dumps(req,ensure_ascii=False,separators=(",",":")).encode())
                candidates=list(map(evidence,existing))
                b=dict(request=req,request_sha256=h,result=dict(f["b"]["result"],existing_candidates=candidates,outcome="ambiguous" if existing else "abstain"))
                selected=existing[:1] if mode=="existing" else existing if mode=="ambiguous" else []
                components=roots if mode=="compose" else []
                sel=dict(f["selection"],decision=mode,existing_ids=[a["id"] for a in selected],component_ids=[a["id"] for a in components],
                    relation="modifier_of_head" if mode=="compose" else "",definition=q if mode=="compose" else "")
                v=dict(decision=dict(request_sha256=h,selection=sel),metrics=metrics)
                se=list(map(evidence,selected));ce=list(map(evidence,components))
                outcome="existing_candidate" if mode=="existing" else "ambiguous" if existing or mode=="ambiguous" else "proposed" if new else "abstain"
                drafts=[draft(x["row"]["word"],"selected_sense_definition",x) for x in se] if se else [draft(x["word"],"last_component_head_hypothesis",ce[-1]) for x in new]
                r=dict(request=req,request_sha256=h,result=dict(f["r"]["result"],existing_candidates=candidates,selected_existing=se,component_evidence=ce,
                    new_candidates=new,outcome=outcome,model_requested_decision=mode,proposed_relation=sel["relation"],proposed_definition=sel["definition"],
                    grounded_detail_drafts=drafts,reason=COMPOSE_REASON if mode=="compose" else MODEL_REASON))
                return b,v,r
            existing=[allowed("s0","blanu"),allowed("s1","xunre")];roots=[allowed("g0","melbi"),allowed("g1","bangu")]
            new=[dict(word="melbau",components=["melbi","bangu"],rafsi=["mel","bau"],score=100)]
            for mode,ex,rt,n in (("existing",existing,roots,[]),("ambiguous",existing,roots,[]),("compose",[],roots,new),
                ("compose",existing,roots,new),("compose",[],roots,[]),("abstain",existing,roots,[])):
                with self.subTest(mode=mode,existing=len(ex),new=len(n)):
                    b,v,r=fixture(mode,ex,rt,n)
                    self.assertEqual(baseline_value(wire(b),q),b)
                    self.assertEqual(response_value(wire(v),b,f["manifest"],f["versions"]),v)
                    self.assertEqual(replay_value(wire(r),b,v),r)
                    with self.assertRaises(ValueError):replay_value(wire(dict(r,result=dict(r["result"],extra=True))),b,v)
            b,v,r=fixture("existing",[existing[0],allowed("s1","xunre",q)],roots,[])
            with self.assertRaisesRegex(ValueError,"exact_existing_requires_review"):replay_value(wire(r),b,v)
            b,v,r=fixture("compose",[allowed("s0","blanu",q)],roots,new)
            with self.assertRaisesRegex(ValueError,"exact_existing_requires_review"):replay_value(wire(r),b,v)
            b,v,r=fixture("compose",[],roots,new)
            with self.assertRaisesRegex(ValueError,"new_candidate_binding"):replay_value(wire(dict(r,result=dict(r["result"],new_candidates=[dict(new[0],components=["bangu","melbi"])]))),b,v)
            b,v,r=fixture("existing",existing,roots,[])
            altered=dict(r["result"]["selected_existing"][0],manifests=[dict(evidence(existing[0])["manifests"][0],sha256="b"*64)])
            with self.assertRaisesRegex(ValueError,"selected_provenance_changed"):replay_value(wire(dict(r,result=dict(r["result"],selected_existing=[altered]))),b,v)

    def test_marker_byte_semantics(self):
        row=dict(source_id="fixture",sense_id="s0",word="blanu",language="ja",kind="gismu",gloss="日本x_{1}　、青い。; $x2 色\u001c")
        ev=definition_evidence(row)
        self.assertEqual(ev["marker_mentions"],[dict(index=1,marker="x_{1}",byte_offset=6,following_excerpt="青い",excerpt_truncated=False),
            dict(index=2,marker="x2",byte_offset=len("日本x_{1}　、青い。; $".encode("utf-8")),following_excerpt="色\u001c",excerpt_truncated=False)])
        self.assertEqual(ev["marker_count"],2)
        draft=grounded_draft(row,"blanu",False)
        self.assertEqual(draft["example_templates"],["da blanu","da blanu de"])
        self.assertEqual(draft["place_hypotheses"],[dict(index=1,component_place=1,source_id="fixture",sense_id="s0",role_excerpt="青い",status="unverified_hypothesis"),
            dict(index=2,component_place=2,source_id="fixture",sense_id="s0",role_excerpt="色\u001c",status="unverified_hypothesis")])
        self.assertEqual(grounded_draft(row,"BAD",True)["example_templates"],[])
        self.assertEqual(grounded_draft(row,"a"*129,True)["example_templates"],[])
        for gloss,markers in (("ax1 _x2 x3a x4_ x{5}z x0 x6 x{2 x_ x{ x1",["x1"]),
            ("x2 x{1} x_2",["x2","x{1}","x_2"]),("漢x1字 x1",["x1","x1"]),("x1 x_{",["x1"])):
            actual=definition_evidence(dict(row,gloss=gloss))
            self.assertEqual([m["marker"] for m in actual["marker_mentions"]],markers)
            if len(markers)>1:self.assertEqual(grounded_draft(dict(row,gloss=gloss),"blanu",False)["place_hypotheses"],[])
        many=definition_evidence(dict(row,gloss="x1 "+"😀"*241+"; "+"x2 短 "*32+"x3 終"))
        self.assertEqual(many["marker_count"],34);self.assertEqual(len(many["marker_mentions"]),32)
        self.assertEqual(many["marker_mentions"][0]["following_excerpt"],"😀"*240)
        self.assertTrue(many["marker_mentions"][0]["excerpt_truncated"])
        self.assertEqual(many["marker_mentions"][-1]["following_excerpt"],"短")
        self.assertFalse(definition_evidence(dict(row,gloss="x1 "+"字"*240))["marker_mentions"][0]["excerpt_truncated"])

    def test_rehashed_detail_chain(self):
        from unittest.mock import patch
        from copy import deepcopy
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();folder=root/".local-slice-v/fixture";out=folder/"worker-raw";f=self.public_fixture(folder)
            row=dict(source_id="fixture",sense_id="s0",word="blanu",language="ja",kind="gismu",gloss="日本x1 青い x_{2} 色")
            a=dict(id="s0",row=row);req=dict(f["b"]["request"],existing=[a]);h=sha(json.dumps(req,ensure_ascii=False,separators=(",",":")).encode())
            # Independently authored fixed expected byte offsets and excerpts.
            ev=dict(source_id="fixture",sense_id="s0",word="blanu",definition=row["gloss"],marker_mentions=[
                dict(index=1,marker="x1",byte_offset=6,following_excerpt="青い",excerpt_truncated=False),
                dict(index=2,marker="x_{2}",byte_offset=16,following_excerpt="色",excerpt_truncated=False)],marker_count=2,
                interpretation="ordered_marker_spans_not_roles_verified",semantic_status="unknown",place_status="unknown")
            candidate=dict(candidate_id="s0",row=row,definition_evidence=ev,approval=None,manifests=[dict(schema_version=1,sha256="a"*64,row_count=1,
                source_id="fixture",language="ja",canonical_url="https://example.invalid/fixture",revision=None,license_status="local_use_permitted")])
            b=dict(request=req,request_sha256=h,result=dict(f["b"]["result"],outcome="ambiguous",existing_candidates=[candidate]))
            v=dict(decision=dict(request_sha256=h,selection=dict(f["selection"],decision="existing",existing_ids=["s0"])),metrics=f["v"]["metrics"])
            draft=dict(word="blanu",basis="selected_sense_definition",source_evidence=ev,place_hypotheses=[
                dict(index=i,component_place=i,source_id="fixture",sense_id="s0",role_excerpt=t,status="unverified_hypothesis") for i,t in ((1,"青い"),(2,"色"))],
                example_templates=["da blanu","da blanu de"],example_status="unverified_template",semantic_status="unknown",place_status="unknown",syntax_status="unknown",
                uncertainty="Marker excerpts are not validated role descriptions; head inheritance may be wrong. Omitted arguments are unspecified.")
            r=dict(request=req,request_sha256=h,result=dict(f["r"]["result"],outcome="existing_candidate",existing_candidates=[candidate],selected_existing=[candidate],
                model_requested_decision="existing",grounded_detail_drafts=[draft]))
            def check(b,r):
                data=dict(f["data"],**{"baseline-stdout.bin":wire(b),"request.json":wire(dict(b,runner={"status":"not_requested"})),
                    "response.json":wire(v),"decision.json":wire(v["decision"]),"replay-stdout.bin":wire(r)})
                files={k:identity(raw) for k,raw in data.items()}
                for name,raw in data.items():(out/name).write_bytes(raw)
                summary=deepcopy(f["summary"]);summary.update(request_sha256=h,files=files)
                for k,p in summary["processes"].items():p["streams"]={s:files[k+"-"+s+".bin"] for s in ("stdout","stderr")}
                raw=wire(dict(scope=SCOPE,success=True,native_result=summary));(out/"evidence.json").write_bytes(raw)
                return _verify(folder,sha(raw),summary,f["q"],f["manifest"],f["versions"],f["py"])
            with patch(__name__+".ROOT",root):
                self.assertTrue(check(b,r)["raw_worker_result_verified"])
                # Consistent alteration across baseline, request file, replay,
                # selected evidence and draft source, with all hashes refreshed.
                for key,value in (("byte_offset",7),("index",True),("following_excerpt","偽"),("excerpt_truncated",1)):
                    badb=deepcopy(b);badr=deepcopy(r)
                    for e in (badb["result"]["existing_candidates"][0]["definition_evidence"],badr["result"]["existing_candidates"][0]["definition_evidence"],
                        badr["result"]["selected_existing"][0]["definition_evidence"],badr["result"]["grounded_detail_drafts"][0]["source_evidence"]):e["marker_mentions"][0][key]=value
                    with self.assertRaisesRegex(ValueError,"candidate_definition_binding"):check(badb,badr)
                for key,value in (("place_hypotheses",[]),("place_hypotheses",None),("example_templates",["invented"]),("example_templates",{"approved":True}),("uncertainty","verified"),("uncertainty",None)):
                    badr=deepcopy(r);badr["result"]["grounded_detail_drafts"][0][key]=value
                    with self.assertRaisesRegex(ValueError,"draft_binding"):check(b,badr)
                self.assertTrue(check(b,r)["raw_worker_result_verified"])

    def test_complete_saved_chain(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();folder=root/".local-slice-v/fixture";out=folder/"worker-raw"
            f=self.public_fixture(folder)
            q,b,v,r,selection,manifest,versions,py,data,files,summary,pin=(f[k] for k in ("q","b","v","r","selection","manifest","versions","py","data","files","summary","pin"))
            with patch(__name__+".ROOT",root):
                self.assertTrue(_verify(folder,pin,summary,q,manifest,versions,py)["raw_worker_result_verified"])
                for name in ("request.json","response.json","decision.json","replay-stdout.bin","worker-stderr.bin"):
                    path=out/name;original=path.read_bytes();path.write_bytes(original+b"x")
                    with self.assertRaises(ValueError):_verify(folder,pin,summary,q,manifest,versions,py)
                    path.write_bytes(original)
                with self.assertRaises(ValueError):_verify(folder,pin,summary,q,manifest,dict(versions,torch="wrong"),py)
                with self.assertRaises(ValueError):_verify(folder,pin,summary,q,None,versions,py)
                with self.assertRaises(ValueError):_verify(folder,pin,summary,q,manifest,versions,None)
                with self.assertRaises(ValueError):_verify(folder,pin,summary,q,manifest,None,py)
                with self.assertRaises(ValueError):replay_value(wire(dict(r,result=dict(r["result"],model_requested_decision="existing"))),b,v)
                # Rehash a changed decision/response and its containing receipt;
                # merely updating hashes must not bypass semantic binding.
                bad=dict(v,decision=dict(v["decision"],selection=dict(selection,decision="existing",existing_ids=["s0"])))
                (out/"response.json").write_bytes(wire(bad));(out/"decision.json").write_bytes(wire(bad["decision"]))
                changed_files=dict(files,**{"response.json":identity(wire(bad)),"decision.json":identity(wire(bad["decision"]))})
                changed=dict(summary,files=changed_files)
                badraw=wire(dict(scope=SCOPE,success=True,native_result=changed));(out/"evidence.json").write_bytes(badraw)
                with self.assertRaisesRegex(ValueError,"selection_id_binding"):_verify(folder,sha(badraw),changed,q,manifest,versions,py)
                for name in ("response.json","decision.json"):(out/name).write_bytes(data[name])
                (out/"evidence.json").write_bytes(wire(dict(scope=SCOPE,success=True,native_result=summary)))
                (out/"extra").touch()
                with self.assertRaises(ValueError):_verify(folder,pin,summary,q,manifest,versions,py)


class LinuxCaptureTests(unittest.TestCase):
    def test_native_preexec_and_worker_only_limit(self):
        import resource
        code="import ctypes,signal,resource,json; s=ctypes.c_int(-1); rc=ctypes.CDLL(None,use_errno=True).prctl(2,ctypes.byref(s),0,0,0); print(json.dumps([rc,s.value,list(resource.getrlimit(resource.RLIMIT_FSIZE))]))"
        original=list(resource.getrlimit(resource.RLIMIT_FSIZE))
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp).resolve();cmd=[sys.executable,"-B","-c",code]
            for stage,limit in (("baseline",original),("worker",[CAP,CAP]),("replay",original)):
                success_process(_capture(d,stage,cmd,None,d,5,native=True))
                self.assertEqual(ls.strict_json(raw_file(d/(stage+"-stdout.bin"))),[0,int(signal.SIGKILL),limit])
            self.assertEqual(list(resource.getrlimit(resource.RLIMIT_FSIZE)),original)

    def test_native_timeout_and_overflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp).resolve()
            p=_capture(d,"worker",[sys.executable,"-B","-c","import time;print('ready',flush=True);time.sleep(5)"],None,d,1,limit=32,native=True)
            self.assertTrue(p["timeout"]);self.assertFalse(p["complete"]);self.assertEqual(p["exit_code"],-signal.SIGKILL)
            self.assertEqual(raw_file(d/"worker-stdout.bin"),b"ready\n")
            p=_capture(d,"baseline",[sys.executable,"-B","-c","import sys;sys.stdout.buffer.write(b'x'*4096);sys.stdout.flush()"],None,d,5,limit=16,native=True)
            self.assertTrue(p["overflow"]);self.assertFalse(p["complete"]);self.assertEqual(raw_file(d/"baseline-stdout.bin"),b"x"*16)

    def test_direct_parent_death(self):
        # Test only our own finite-lived synthetic launcher/child. Subreaper
        # permits deterministic reaping after launcher death, no PID discovery.
        import ctypes
        import select
        libc=ctypes.CDLL(None,use_errno=True);previous=ctypes.c_int()
        self.assertEqual(libc.prctl(37,ctypes.byref(previous),0,0,0),0)
        self.assertEqual(libc.prctl(36,1,0,0,0),0)
        rd,wr=os.pipe();launcher=None;child=None;launcher_reaped=False;child_reaped=False
        try:
            launcher=os.fork()
            if launcher==0:
                os.close(rd)
                try:
                    parent=os.getpid()
                    code="import os,time;print(os.getpid(),flush=True);time.sleep(8)"
                    p=subprocess.Popen([sys.executable,"-B","-c",code],stdout=wr,stderr=subprocess.DEVNULL,
                        stdin=subprocess.DEVNULL,start_new_session=True,preexec_fn=lambda:_prepare_child(parent,True))
                    os.close(wr);p.wait(timeout=9)
                except BaseException:os._exit(1)
                os._exit(0)
            os.close(wr);wr=None
            self.assertTrue(select.select([rd],[],[],3)[0],"child did not signal readiness")
            raw=os.read(rd,64);self.assertRegex(raw,rb"^[1-9][0-9]*\n$");child=int(raw)
            os.kill(launcher,signal.SIGKILL);_,status=os.waitpid(launcher,0);launcher_reaped=True
            self.assertEqual(os.waitstatus_to_exitcode(status),-signal.SIGKILL)
            deadline=time.monotonic()+3
            while time.monotonic()<deadline:
                pid,status=os.waitpid(child,os.WNOHANG)
                if pid:
                    child_reaped=True;self.assertEqual(os.waitstatus_to_exitcode(status),-signal.SIGKILL);break
                time.sleep(.02)
            self.assertTrue(child_reaped,"direct child survived parent death")
        finally:
            if wr is not None:os.close(wr)
            os.close(rd)
            if launcher and not launcher_reaped:
                try:os.kill(launcher,signal.SIGKILL)
                except ProcessLookupError:pass
                os.waitpid(launcher,0)
            if child and not child_reaped:
                try:
                    pid,_=os.waitpid(child,os.WNOHANG)
                    if not pid:os.kill(child,signal.SIGKILL);os.waitpid(child,0)
                except (ChildProcessError,ProcessLookupError):pass
            self.assertEqual(libc.prctl(36,previous.value,0,0,0),0)


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False);g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--linux-capture-test",action="store_true");a=p.parse_args()
    if a.linux_capture_test and sys.platform!="linux":p.error("--linux-capture-test requires Linux; no skip")
    suite=LinuxCaptureTests if a.linux_capture_test else Tests
    raise SystemExit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(suite)).wasSuccessful() else 1)

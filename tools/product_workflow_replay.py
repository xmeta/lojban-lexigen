"""S: replay the already exposed M workflow on the accepted Q product.
Only explicit future execution; no model, new exposure or formal gate credit.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path, PurePath, PureWindowsPath, PurePosixPath
import selectors
import shutil
import time
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing

import native_product_lookup_measure as r
import offline_slice_m_replay as m

ROOT=r.ROOT
OUT=ROOT/".local-slice-s/product-workflow-replay-v1"
b=r.build
cold=r.cold
require=r.require
FLAGS=dict(r.FLAGS,private_test_accessed=False)
OLD_PINS={".local-slice-m/replay-v2/evidence.json":"027b03595ef0ba1ac986e458feaf27b31eccdda3b390c4f36fa4fabdf3137e51",
".local-slice-m/replay-v2/native-evidence.json":"edbf094437495e99b8eacac311da6aebddfd788a8e5b93b4a521f828a4f5eba3"}
CAP=8*1024**2
SCOPE="Q product regression of previously exposed M decisions and synthetic approval lifecycle"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def command_sha(args,root=ROOT):
    # Only typed path arguments are normalized; literal query/definition
    # strings (even path-like strings) retain their original identity.
    normalized=[]
    for arg in args:
        if isinstance(arg,PurePath):
            rel=arg.relative_to(root)
            require(bool(rel.parts) and all(p not in (".","..") for p in rel.parts),"command_path")
            normalized.append({"root_path":rel.as_posix()})
        else:
            require(isinstance(arg,str),"command_argument")
            normalized.append({"literal":arg})
    return sha(r.canonical(normalized))


def resources():
    result=cold.wsl_resources()
    result["disk_free_bytes"]=shutil.disk_usage(OUT).free
    require(cold.strict_resources(result),"wsl_gate")
    return result


def capture(cmd,stdout,stderr):
    """Bound only pipe bytes; retain capped partial streams on failure."""
    p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,cwd=OUT,env=dict(PATH="/usr/bin:/bin",LANG="C.UTF-8",HOME=str(OUT)))
    deadline=time.monotonic()+30
    try:
        with selectors.DefaultSelector() as sel:
            for stream,dest in ((p.stdout,stdout),(p.stderr,stderr)):
                sel.register(stream,selectors.EVENT_READ,dest)
            while sel.get_map():
                require(time.monotonic()<deadline,"cli_timeout")
                for key,_ in sel.select(min(.1,max(0,deadline-time.monotonic()))):
                    raw=os.read(key.fileobj.fileno(),65536)
                    if not raw:
                        sel.unregister(key.fileobj);continue
                    dest=key.data
                    remaining=CAP-dest.tell()
                    dest.write(raw[:remaining])
                    require(len(raw)<=remaining,"cli_output_cap")
            return p.wait(timeout=max(.001,deadline-time.monotonic()))
    finally:
        if p.poll() is None:
            p.kill();p.wait(timeout=2)
        p.stdout.close();p.stderr.close()
        for f in (stdout,stderr):
            f.flush();os.fsync(f.fileno())


def verify_historical_replay(sources):
    """Use the exact historical J snapshot, not the current Q source root.

    R's verifier already checks the historical J manifest, exact source tree,
    ELF and all cold reference pins/trials. Cross-bind M to the very same J,
    then retain every other M input pin and the current public tool pins.
    Callers must have passed their existing resource/namespace admission.
    """
    manifest_name=".local-slice-j/source-sha256.txt"
    require(m.ELF==".local-slice-j/linux-target/debug/lexigen" and
            m.PINS.get(manifest_name)==b.J_SHA and m.PINS.get(m.ELF)==b.J_ELF,
            "m_historical_j_pin")
    r.verify_historical_reference()
    for name,expected in m.PINS.items():
        if name not in (manifest_name,m.ELF):
            require(b.digest(b.safe_under(ROOT,name),512*2**20)==expected,
                    "m_input_pin_mismatch")
    with b.safe_under(ROOT,m.ELF).open("rb") as f:
        require(f.read(4)==b"\x7fELF","native_elf_required")
    require(m.source_pins()==sources,"runtime_source_changed")


def pins():
    sources=m.source_pins()
    verify_historical_replay(sources)
    for path,h in OLD_PINS.items():
        require(b.digest(ROOT/path,CAP)==h,"old_replay_pin")
    return dict(r.runner_pins(),**sources,**{
        "tools/"+n:b.digest(ROOT/"tools"/n,2**20)
        for n in ("product_workflow_replay.py","product_workflow_replay.sh")})


def accept_r(pin):
    require(isinstance(pin,str) and b.HEX.fullmatch(pin),"external_r_pin")
    folder=r.OUT
    report=b.read_json(folder/"evidence.json",pin)
    fields=set(r.FLAGS)|{"complete","scope","rss_scope","host_gate","disk_free_bytes",
        "admission_sha256","child_exit_code","child_sha256","shell_parent_namespace","child"}
    require(set(report)==fields and report["complete"] is True and
        report["scope"]==r.SCOPE and report["rss_scope"]==r.RSS_SCOPE and
        all(type(report[k]) is type(v) and report[k]==v for k,v in r.FLAGS.items()) and
        type(report["child_exit_code"]) is int and report["child_exit_code"]==0,"r_status")
    ap=report["admission_sha256"];cp=report["child_sha256"]
    require(all(isinstance(x,str) and b.HEX.fullmatch(x) for x in (ap,cp)),"r_hash")
    a=b.read_json(folder/"admission.json",ap)
    require(set(a)=={"gate","disk_free_bytes","build","runner"} and
        a["gate"]==report["host_gate"] and a["disk_free_bytes"]==report["disk_free_bytes"] and
        cold.admission(a["gate"],a["disk_free_bytes"]) and a["runner"]==r.runner_pins(),"r_admission")
    child=b.read_json(folder/"child.json",cp)
    require(r.canonical(child)==r.canonical(report["child"]),"r_child")
    # R replay expects the pre-host census. Validate the exact final census,
    # then replay its checks using the same raw files, without altering R.
    require({p.name for p in folder.iterdir()}=={"admission.json","child.json","fixture.sqlite","evidence.json"}|{
        "%s-%02d.%s"%(k,i,e) for k,n in (("cold",20),("resident",4))
        for i in range(n) for e in ("json","raw")},"r_census")
    r.validate(child,a,ap,report["shell_parent_namespace"])
    q=m.read(m.QUERY)[0]
    require(q in m.read(m.EXPOSURE),"r_query")
    db=folder/"fixture.sqlite"
    require(b.digest(db,512*2**20)==child["backup_sha256"],"r_backup")
    r.check_backup(db)
    ref=None
    for kind,n in (("cold",20),("resident",4)):
        for i in range(n):
            row=child[kind][i]
            require(r.canonical(b.read_json(folder/("%s-%02d.json"%(kind,i))))==r.canonical(row),"r_individual")
            raw=r.read_raw(folder,kind,i)
            require(sha(raw)==row["stdout_sha256"],"r_raw")
            if kind=="cold":
                value=r.parse_result(raw,q,db)
                if ref is None:ref=value
                require(r.canonical(value)==r.canonical(ref),"r_parity")
                h=sha(r.canonical(value))
            else:h=r.frame(raw,r.IDS[i],ref)
            require(h==row["lookup_sha256"]==child["lookup_sha256"],"r_semantic")
    require(b.digest(db,512*2**20)==child["backup_sha256"],"r_backup_changed")
    product=r.verified_build(a["build"]["evidence_sha256"])
    require(product==a["build"] and b.digest(folder/"evidence.json",CAP)==pin,"r_product")
    return dict(r_evidence_sha256=pin,build=product)


def write_raw(path,raw):
    require(len(raw)<=CAP,"raw_cap")
    with path.open("xb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    return sha(raw)


def db_hash(db):
    return b.digest(db,512*2**20)


def fixture_context():
    old=m.read(m.OLD);decision=m.read(m.DEC);q=m.read(m.QUERY)[0]
    reg=set(m.read(m.EXPOSURE))
    require(q==old["request"]["query"] and q in reg,"query_scope")
    roots=["melbi","nanmu"];definition="synthetic offline fixture";edited="synthetic edited fixture"
    synthetic="\ue000";rid="offline-e2e-fixture"
    prior=set(m.read(m.J_FIXTURE));fixed={synthetic,*roots,definition,edited}
    require(len(prior)==6 and fixed<prior and prior<=reg and m.read(m.J_EVIDENCE)["approved_exact_lookup"]==1,
        "fixture_scope")
    return dict(old=old,decision=decision,q=q,roots=roots,definition=definition,edited=edited,
        synthetic=synthetic,rid=rid,word=next(iter(prior-fixed)))


def invalid_ok(value,fresh):
    require(m.ls.validate_worker_request(value)==m.ls.validate_worker_request(fresh) and
        value["request_sha256"]==fresh["request_sha256"] and value["index_status"]=="validated_index" and
        value["result"]["model_status"]=="invalid_decision" and
        value["result"]["approval_status"]=="unapproved" and
        not value["result"].get("selected_existing") and not value["result"]["new_candidates"],
        "invalid_selection")


def exact_hit(value,c,definition):
    hits=value["candidates"]
    expected=dict(source_id="approved",sense_id=c["rid"],word=c["word"],gloss=definition)
    require(bool(hits) and all(hits[0].get(k)==v for k,v in expected.items()),"exact_lookup")


def check_final_db(db,c,history):
    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as conn:
        require(conn.execute("SELECT count(*) FROM senses WHERE source_id='approved' OR approved<>0").fetchone()==(0,),
                "final_live_entries")
        require(conn.execute("SELECT count(*) FROM approval_evidence").fetchone()==(0,),"final_live_evidence")
        rows=conn.execute("SELECT sense_id,revision,action,word,definition,evidence FROM approval_history ORDER BY sense_id,revision").fetchall()
        require([x[:5] for x in rows]==[(c["rid"],1,"approved",c["word"],c["definition"]),
            (c["rid"],2,"edited",c["word"],c["edited"]),
            (c["rid"],3,"revoked",c["word"],c["edited"])],"final_db_history")
        actual=[dict(zip(("sense_id","revision","action","word","definition","evidence"),
            (*row[:5],m.ls.strict_json(row[5])))) for row in rows]
        require(r.canonical(actual)==r.canonical(history),"history_raw_binding")


def workflow(call,folder,c,make_invalid):
    """Same finite sequence for execution and parent raw replay."""
    db=folder/"fixture.sqlite";g=ROOT/".local-source-audit/gismu.txt";rf=ROOT/".local-source-audit/rafsi.txt"
    classifications={}
    for model in ("a8m","a25m"):
        args=["analyze-index",db,g,rf,c["q"],ROOT/(".local-slice-d/full-"+model+".vectors.sqlite"),
              ROOT/(".local-slice-d/"+model+"-query.json")]
        fresh=call(model+"_fresh",args+["--baseline"])
        req=m.ls.validate_worker_request(fresh)
        require(fresh["index_status"]=="validated_index" and req["query"]==c["q"] and not req["hints"] and
            req["corpus_sha256"]==c["old"]["request"]["corpus_sha256"] and
            req["provenance_sha256"]==c["old"]["request"]["provenance_sha256"],"fresh_binding")
        value=call(model+"_replay",args+[ROOT/m.DEC])
        classifications[model]=m.classify(fresh,value,c["decision"],c["old"])
        bad=copy.deepcopy(c["decision"]);bad["request_sha256"]=fresh["request_sha256"]
        bad["selection"]["existing_ids"]=["s999"]
        path=make_invalid(model,bad)
        invalid_ok(call(model+"_invalid",args+[path]),fresh)
    require(classifications=={"a8m":"matching_decision_validated","a25m":"stale_request_refused"},"replay_classification")
    require(call("before_export",["export-approved",db,"--local-export"])["entries"]==[],"initial_export")
    word=c["word"];rid=c["rid"];roots=c["roots"]
    composed=call("compose",["compose-multi",db,g,rf,c["synthetic"],*roots])
    require(composed["outcome"]=="proposed" and composed["approval_status"]=="unapproved" and
        composed["semantic_status"]=="unknown" and any(x["word"]==word for x in composed["candidates"]),"compose")
    dec=call("decompose",["decompose-multi",g,rf,word])
    require(len(dec["candidates"])==1 and dec["candidates"][0]["components"]==roots,"decompose")
    args=["approve-multi",db,g,rf,word,c["definition"],rid,*roots]
    call("no_flag",args,False)
    approval=call("approve",args+["--approve"],mutates=True)
    require(approval["approval_status"]=="approved_local_only" and approval["semantic_status"]=="unknown"
        and approval["sense_id"]==rid,"approval")
    exact_hit(call("lookup_approved",["lookup",db,word]),c,c["definition"])
    call("stale_edit",["edit-approved",db,rid,"0",c["edited"],"--approve"],False)
    edit=call("edit",["edit-approved",db,rid,"1",c["edited"],"--approve"],mutates=True)
    require(edit["revision"]==2,"edit")
    exact_hit(call("lookup_edited",["lookup",db,word]),c,c["edited"])
    call("stale_revoke",["revoke-approved",db,rid,"1","--revoke"],False)
    rev=call("revoke",["revoke-approved",db,rid,"2","--revoke"],mutates=True)
    require(rev["revision"]==3 and rev["approval_status"]=="revoked","revoke")
    require(not any(x["source_id"]=="approved" for x in call("lookup_revoked",["lookup",db,word])["candidates"]),
        "revoked_lookup")
    history=call("history",["history",db,rid])["history"]
    require([x["revision"] for x in history]==[1,2,3] and
        [x["action"] for x in history]==["approved","edited","revoked"],"history")
    call("retired_reuse",args+["--approve"],False)
    require(call("final_export",["export-approved",db,"--local-export"])["entries"]==[],"final_export")
    check_final_db(db,c,history)
    return classifications


def response(out,err,exit_code,ok):
    require(type(exit_code) is int and exit_code==(0 if ok else 1),"cli_exit")
    require(not (err if ok else out),"unexpected_stream")
    value=m.ls.strict_json(out if ok else err)
    require(isinstance(value,dict) and (ok or isinstance(value.get("error"),str)),"cli_envelope")
    return value


def validate_step(row,name,args,ok,mutates,before,out,err):
    require(set(row)=={"name","command_sha256","expected_exit","exit_code","stdout_sha256","stderr_sha256",
        "db_before","db_after","resources"} and row["name"]==name and
        row["command_sha256"]==command_sha(args) and
        type(row["expected_exit"]) is int and row["expected_exit"]==(0 if ok else 1) and
        row["db_before"]==before and all(isinstance(row[k],str) and b.HEX.fullmatch(row[k])
            for k in ("db_before","db_after")) and
        row["stdout_sha256"]==sha(out) and row["stderr_sha256"]==sha(err) and
        cold.strict_resources(row["resources"]),"step_binding")
    require((row["db_after"]!=before)==mutates,"db_mutation")
    return response(out,err,row["exit_code"],ok)


def child(parent,ap):
    require(sys.platform=="linux","linux_required")
    require({p.name for p in OUT.iterdir()}=={"admission.json"},"exclusive_output")
    a=b.read_json(OUT/"admission.json",ap)
    report=dict(FLAGS,complete=False,scope=SCOPE,admission_sha256=ap,steps=[])
    try:
        require(set(a)=={"host","disk","r","sources"} and cold.admission(a["host"],a["disk"]),"admission")
        report["namespace"]=cold.namespace(parent);report["route_probe"]=cold.route_probe()
        r.network_ok(report["namespace"],report["route_probe"])
        report["resources"]=resources()
        require(pins()==a["sources"] and accept_r(a["r"]["r_evidence_sha256"])==a["r"],"input_binding")
        m.readonly();c=fixture_context()
        db=OUT/"fixture.sqlite";cold.prior.snapshot(ROOT/m.DB,db)
        report["initial_db_sha256"]=db_hash(db)
        exe=ROOT/a["r"]["build"]["elf_path"]
        def call(name,args,ok=True,mutates=False):
            sample=resources()
            before=db_hash(db)
            code=None;failure=None
            try:
                with (OUT/(name+".out")).open("xb") as out,(OUT/(name+".err")).open("xb") as err:
                    code=capture([str(exe),*map(str,args)],out,err)
            except Exception as exc:
                failure=type(exc).__name__
            _,out=b.digest(OUT/(name+".out"),CAP,True);_,err=b.digest(OUT/(name+".err"),CAP,True)
            row=dict(name=name,command_sha256=command_sha(args),expected_exit=0 if ok else 1,
                exit_code=code,stdout_sha256=sha(out),stderr_sha256=sha(err),db_before=before,
                db_after=db_hash(db),resources=sample)
            if failure is not None:row["failure"]=failure
            cold.write_new(OUT/(name+".json"),row);report["steps"].append(name)
            require(failure is None,"capture_failed")
            return validate_step(row,name,args,ok,mutates,before,out,err)
        def make_invalid(model,bad):
            p=OUT/(model+"-invalid.json");write_raw(p,r.canonical(bad));return p
        report["classifications"]=workflow(call,OUT,c,make_invalid)
        report["final_db_sha256"]=db_hash(db)
        r.check_backup(db)
        require(pins()==a["sources"] and cold.namespace(parent)==report["namespace"],"post_pins")
        report["complete"]=True
    except Exception as exc:
        report.update(complete=False,failure=type(exc).__name__)
    finally:
        try:
            require(pins()==a["sources"] and b.digest(OUT/"admission.json",65536)==ap,"post_pins")
        except Exception:
            report.update(complete=False,failure="post_pins_failed")
    h=cold.write_new(OUT/"child.json",report)
    print(json.dumps(dict(child_sha256=h,complete=report["complete"])))
    return 0 if report["complete"] else 2


def replay(folder,report,a,ap,parent,c):
    require(set(report)==set(FLAGS)|{"complete","scope","admission_sha256","steps","namespace","route_probe",
        "resources","initial_db_sha256","final_db_sha256","classifications"} and
        report["complete"] is True and report["scope"]==SCOPE and report["admission_sha256"]==ap and
        all(type(report[k]) is type(v) and report[k]==v for k,v in FLAGS.items()),"child_schema")
    r.network_ok(report["namespace"],report["route_probe"])
    require(report["namespace"]["parent_namespace"]==parent and cold.strict_resources(report["resources"]),"child_gate")
    before=report["initial_db_sha256"];steps=[]
    def call(name,args,ok=True,mutates=False):
        nonlocal before
        row=b.read_json(folder/(name+".json"))
        _,out=b.digest(folder/(name+".out"),CAP,True);_,err=b.digest(folder/(name+".err"),CAP,True)
        value=validate_step(row,name,args,ok,mutates,before,out,err)
        before=row["db_after"];steps.append(name)
        return value
    def invalid(model,bad):
        p=folder/(model+"-invalid.json")
        require(r.canonical(b.read_json(p))==r.canonical(bad),"invalid_input_binding")
        return p
    require(workflow(call,folder,c,invalid)==report["classifications"] and steps==report["steps"],"workflow_binding")
    require(before==report["final_db_sha256"]==db_hash(folder/"fixture.sqlite"),"final_db_binding")
    r.check_backup(folder/"fixture.sqlite")
    require({p.name for p in folder.iterdir()}=={"admission.json","child.json","fixture.sqlite","a8m-invalid.json","a25m-invalid.json"}|{
        name+"."+ext for name in steps for ext in ("json","out","err")},"output_census")


def host(pin):
    require(os.name=="nt","windows_required")
    OUT.mkdir(parents=True,exist_ok=False)
    report=dict(FLAGS,complete=False,scope=SCOPE)
    a=None
    try:
        from openvino_reference import resource_gate
        gate=resource_gate();disk=__import__("shutil").disk_usage(ROOT).free
        report.update(host=gate,disk=disk)
        require(cold.admission(gate,disk),"host_gate")
        a=dict(host=gate,disk=disk,r=accept_r(pin),sources=pins())
        ap=cold.write_new(OUT/"admission.json",a)
        p=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash","tools/product_workflow_replay.sh",ap],
            cwd=ROOT,capture_output=True,timeout=800)
        require(p.returncode==0 and not p.stderr,"child_failed")
        parent,msg=r.shell_message(p.stdout)
        cp=msg["child_sha256"];require(msg["complete"] is True and b.HEX.fullmatch(cp),"child_stdout")
        child_report=b.read_json(OUT/"child.json",cp)
        replay(OUT,child_report,a,ap,parent,fixture_context())
        require(pins()==a["sources"] and accept_r(pin)==a["r"] and b.read_json(OUT/"admission.json",ap)==a,"post_pins")
        report.update(complete=True,admission_sha256=ap,child_sha256=cp,child=child_report)
    except Exception as exc:
        report.update(complete=False,failure=type(exc).__name__)
    finally:
        if a is not None:
            try:
                require(pins()==a["sources"] and accept_r(pin)==a["r"] and
                        b.read_json(OUT/"admission.json",ap)==a,"post_pins")
            except Exception:
                report.update(complete=False,failure="post_pins_failed")
    h=cold.write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(complete=report["complete"],evidence_sha256=h)))
    return 0 if report["complete"] else 2


class Tests(unittest.TestCase):
    def test_historical_replay_with_distinct_current_q_root(self):
        # Real R/J/M pin verification on a small, public synthetic tree.
        # Only the unrelated current runner source map is mocked.
        from contextlib import ExitStack
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();j=root/".local-slice-j"
            def put(name,data):
                p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(data)
                return sha(data)
            source={}
            for name in sorted(b.J_NAMES):
                data=("historical:"+name).encode()
                source[name]=put(".local-slice-j/build-source/"+name,data)
                put(name,("current:"+name).encode())
            manifest_name=".local-slice-j/source-sha256.txt"
            manifest_sha=put(manifest_name,("".join(h+"  "+n+"\n" for n,h in source.items())).encode())
            elf_name=".local-slice-j/linux-target/debug/lexigen"
            elf_sha=put(elf_name,b"\x7fELFsynthetic")
            prior_name=".fixture/prior/evidence.json"
            trial_hashes=[put(".fixture/prior/trial-%02d.json"%i,
                r.canonical(dict(candidate_count=cold.EXPECTED_COUNT,stdout_sha256=cold.EXPECTED_STDOUT))) for i in range(4)]
            prior_sha=put(prior_name,r.canonical(dict(completed=4,complete_cold_smoke=False,
                latency_s=None,trial_hashes=trial_hashes)))
            m_name=".fixture/m.json";m_sha=put(m_name,b"synthetic M")
            old_name=".fixture/old.json";old_sha=put(old_name,b"synthetic old receipt")
            tool_name="tools/fixture.py";tool_sha=put(tool_name,b"public tool")
            for name in ("product_workflow_replay.py","product_workflow_replay.sh"):
                put("tools/"+name,b"public runner")
            with ExitStack() as st:
                st.enter_context(patch.multiple(b,ROOT=root,J=j,J_SHA=manifest_sha,J_ELF=elf_sha))
                st.enter_context(patch.multiple(r,ROOT=root,runner_pins=lambda:{}))
                st.enter_context(patch.multiple(cold,ROOT=root,PRIOR=prior_name,
                    PINS={manifest_name:manifest_sha,elf_name:elf_sha,prior_name:prior_sha}))
                st.enter_context(patch.multiple(m,ROOT=root,ELF=elf_name,
                    SOURCE_FILES=(tool_name,),PINS={manifest_name:manifest_sha,elf_name:elf_sha,m_name:m_sha}))
                st.enter_context(patch.multiple(sys.modules[__name__],ROOT=root,OLD_PINS={old_name:old_sha}))
                # The old equality check must fail on current source bytes.
                with self.assertRaisesRegex(ValueError,"source_pin_mismatch"):
                    m.pins(m.source_pins())
                with self.assertRaisesRegex(ValueError,"source mismatch"):
                    cold.pins()
                # The operational S entry now succeeds without mutating J.
                self.assertEqual(pins()[tool_name],tool_sha)
                with patch.dict(m.PINS,{manifest_name:"0"*64}):
                    with self.assertRaisesRegex(ValueError,"m_historical_j_pin"):pins()
                with patch.dict(m.PINS,{elf_name:"0"*64}):
                    with self.assertRaisesRegex(ValueError,"m_historical_j_pin"):pins()
                with patch.dict(cold.PINS,{manifest_name:"0"*64}):
                    with self.assertRaisesRegex(ValueError,"historical_j_manifest_pin"):pins()
                historical=j/"build-source/src/main.rs";saved=historical.read_bytes()
                historical.write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError,"source_pin_mismatch"):pins()
                historical.write_bytes(saved)
                extra=j/"build-source/src/extra.rs";extra.write_bytes(b"extra")
                with self.assertRaisesRegex(ValueError,"source_file_census"):pins()
                extra.unlink()
                (root/m_name).write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError,"m_input_pin_mismatch"):pins()
                (root/m_name).write_bytes(b"synthetic M")
                trial=root/".fixture/prior/trial-00.json";saved=trial.read_bytes()
                trial.write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError,"prior_trial_changed"):pins()
                trial.write_bytes(saved)
                (root/old_name).write_bytes(b"tampered")
                with self.assertRaisesRegex(ValueError,"old_replay_pin"):pins()
                (root/old_name).write_bytes(b"synthetic old receipt")
                self.assertEqual(pins()[tool_name],tool_sha)
                self.assertEqual(sha(historical.read_bytes()),source["src/main.rs"])

    def test_step(self):
        args=["lookup","synthetic"];out=b'{"candidates":[]}';err=b""
        row=dict(name="lookup",command_sha256=command_sha(args),expected_exit=0,exit_code=0,
            stdout_sha256=sha(out),stderr_sha256=sha(err),db_before="a"*64,db_after="a"*64,
            resources=dict(cpu_percent=10,available_ram_bytes=4*1024**3,disk_free_bytes=2*1024**3))
        self.assertEqual(validate_step(row,"lookup",args,True,False,"a"*64,out,err),{"candidates":[]})
        for change in (dict(db_after="b"*64),dict(stdout_sha256="0"*64),dict(exit_code=1)):
            with self.assertRaises(ValueError):validate_step(dict(row,**change),"lookup",args,True,False,"a"*64,out,err)
    def test_exact(self):
        c=dict(rid="fixture",word="test")
        value=dict(candidates=[dict(source_id="approved",sense_id="fixture",word="test",gloss="edited")])
        exact_hit(value,c,"edited")
        with self.assertRaises(ValueError):exact_hit(value,c,"old")
    def test_response(self):
        self.assertEqual(response(b"",b'{"error":"fixture"}',1,False),{"error":"fixture"})
        with self.assertRaises(ValueError):response(b'{}',b'{"error":"fixture"}',1,False)

    def test_cross_os(self):
        w=PureWindowsPath("D:/Codex/lojban-lexigen");l=PurePosixPath("/mnt/d/Codex/lojban-lexigen")
        self.assertEqual(command_sha(["lookup",w/"fixture.sqlite","D:/literal"],w),
                         command_sha(["lookup",l/"fixture.sqlite","D:/literal"],l))
        self.assertNotEqual(command_sha(["lookup",w/"fixture.sqlite","D:/literal"],w),
                            command_sha(["lookup",l/"fixture.sqlite","/mnt/d/literal"],l))
        with self.assertRaises(ValueError):command_sha(["lookup",w/"../outside"],w)

    def test_final_db(self):
        c=dict(rid="fixture",word="test",definition="old",edited="new")
        history=[dict(sense_id="fixture",revision=i,action=action,word="test",
            definition=definition,evidence={"synthetic":True}) for i,action,definition in
            ((1,"approved","old"),(2,"edited","new"),(3,"revoked","new"))]
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"fixture.sqlite"
            with closing(sqlite3.connect(db)) as conn:
                conn.executescript("CREATE TABLE senses(source_id TEXT,approved INTEGER);"
                    "CREATE TABLE approval_evidence(sense_row INTEGER,evidence TEXT);"
                    "CREATE TABLE approval_history(sense_id TEXT,revision INTEGER,action TEXT,word TEXT,definition TEXT,evidence TEXT);")
                conn.executemany("INSERT INTO approval_history VALUES(?,?,?,?,?,?)",
                    [(x["sense_id"],x["revision"],x["action"],x["word"],x["definition"],json.dumps(x["evidence"])) for x in history])
                conn.commit()
                check_final_db(db,c,history)
                conn.execute("INSERT INTO senses VALUES('approved',1)");conn.commit()
                with self.assertRaisesRegex(ValueError,"final_live_entries"):check_final_db(db,c,history)
                conn.execute("DELETE FROM senses");conn.execute("UPDATE approval_history SET definition='tampered' WHERE revision=2");conn.commit()
                with self.assertRaisesRegex(ValueError,"final_db_history"):check_final_db(db,c,history)


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true")
    g.add_argument("--child",nargs=2)
    p.add_argument("--r-evidence-sha256")
    a=p.parse_args()
    if a.self_test:return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.child:return child(*a.child)
    require(isinstance(a.r_evidence_sha256,str) and b.HEX.fullmatch(a.r_evidence_sha256),"external_r_pin")
    return host(a.r_evidence_sha256)


if __name__=="__main__":
    raise SystemExit(main())

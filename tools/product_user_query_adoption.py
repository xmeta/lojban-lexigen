"""Explicit local adoption from an accepted user query, not the fixed W trial.

Only separately supplied user approval permits mutation of an exclusive copy.
Reuses X's independent SQL/FTS and CLI validators without changing old X.
No model invocation, automatic approval, evaluation or publication.
"""
import argparse
from contextlib import ExitStack, closing, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import product_user_query as uq
import product_native_user_adoption as x

ROOT=uq.ROOT;raw=uq.raw;b=uq.b;o=uq.o;u=x.u;w=x.w
require=uq.require;equal=raw.equal
BASE=ROOT/".local-user-query-adoption"
SCOPE="current-Q explicit user query adoption v1; unpublished candidate snapshot"
QUERY_PINS={"request_sha256","r_build_sha256","baseline_evidence_sha256","selection_sha256"}
PINS=QUERY_PINS|{"resolve_evidence_sha256"}
UQ_FIXED={"product_user_query.py":"8d65d8b8d985f033740450f0870f2dfc981b337aa94694ea480822c214f5cad3",
    "product_user_query.sh":"1eeda5fff63e35857189329d346139c78dea2ef6c5d48d1f6e428a9cffc20c44"}
X_FIXED={"product_native_user_adoption.py":"4fadc953ae4a435d27e7bb1bd4f6f6f6e43299943856bdb7889f2efa3c4880c9",
    "product_native_user_adoption.sh":"34625812d4116eba77dac09b02e0924807cd6ec79910ed370da74c2f66a34549"}
FLAGS={k:v for k,v in uq.FLAGS.items() if k!="approval"}
FLAGS.update(user_identity_authenticated=False,auto_published=False,semantic_certified=False,place_certified=False,syntax_certified=False)
STAGES=x.STAGES
G=uq.G;R=uq.R
db_hash=x.db_hash;revision=x.revision;collision=x.collision;state=x.state;check_cli=x.check_cli
read=x.read;write=x.write


def pins_ok(attempt,p):
    uq.attempt_ok(attempt)
    require(isinstance(p,dict) and set(p)==PINS and all(raw.hash_ok(h) for h in p.values()),"user_adoption_external_pins")
    uq.pins_ok("resolve",{k:p[k] for k in QUERY_PINS})


def sources():
    current=uq.sources()
    require(all(current.get(k)==h for k,h in UQ_FIXED.items()),"fixed_user_query_source")
    for n,h in X_FIXED.items():
        require(b.digest(b.safe_under(ROOT,"tools/"+n),2**20)==h,"fixed_X_validator")
        current[n]=h
    for n in ("product_user_query_adoption.py","product_user_query_adoption.sh","product_workflow_checkpoints.py"):
        current[n]=b.digest(b.safe_under(ROOT,"tools/"+n),2**20)
    return current


def review_dir(attempt):uq.attempt_ok(attempt);return BASE/("review-v"+str(attempt))
def output(attempt):uq.attempt_ok(attempt);return BASE/("adoption-v"+str(attempt))
def approval_path(attempt):uq.attempt_ok(attempt);return BASE/("approval-v"+str(attempt)+".json")


def make_packet(attempt,p,src,accepted,baseline,replay,decision):
    """Recheck the proposal shape independently; caller verified the raw run."""
    pins_ok(attempt,p)
    require(accepted["scope"]==uq.SCOPE and accepted["explicit_selection"] is True
        and accepted["fallback"] is False and accepted["approval"] is False,"user_resolve_required")
    f=accepted["inputs"];q=f["request"]
    base=uq.baseline_value(raw.ls.strict_json(baseline),q)
    require(raw.sha(baseline)==accepted["baseline_sha256"],"user_baseline_pin")
    sel=raw.ls.strict_json(decision)
    require(decision==uq.u.canonical(sel),"user_decision_canonical")
    result=uq.resolved_value(raw.ls.strict_json(replay),q,base,sel,(f["gismu_sha256"],f["rafsi_sha256"]))
    rr=result["result"]
    require(equal(result,accepted["result"]) and rr["outcome"]=="proposed" and rr["model_requested_decision"]=="compose"
        and rr["existing_candidates"]==[] and base["result"]["existing_candidates"]==[]
        and rr["approval_status"]=="unapproved" and bool(rr["new_candidates"]),"no_eligible_user_compose")
    require(len({c["word"] for c in rr["new_candidates"]})==len(rr["new_candidates"]),"ambiguous_candidate_word")
    return dict(scope=SCOPE,attempt=attempt,pins=p,sources=src,query_inputs=f,query_request=q,
        base_db_sha256=f["db_sha256"],product_elf_sha256=f["build"]["elf_sha256"],
        request_sha256=base["request_sha256"],corpus_sha256=base["request"]["corpus_sha256"],
        provenance_sha256=base["request"]["provenance_sha256"],baseline_sha256=raw.sha(baseline),
        replay_sha256=raw.sha(replay),decision_sha256=raw.sha(decision),query=q["query"],
        candidates=rr["new_candidates"],component_evidence=rr["component_evidence"],
        grounded_detail_drafts=rr["grounded_detail_drafts"],proposed_definition=rr["proposed_definition"],
        semantic_status="unknown",place_status="unknown",syntax_status="unknown",approval_status="unapproved")


def packet(attempt,p):
    pins_ok(attempt,p);src=sources();qp={k:p[k] for k in QUERY_PINS}
    accepted=uq.verify_completed(attempt,"resolve",qp,p["resolve_evidence_sha256"])
    d=uq.folder(attempt,"resolve");h=read(d/"evidence.json",p["resolve_evidence_sha256"])
    a=read(d/"admission.json",h["admission_sha256"]);c=read(d/"child.json",h["child_sha256"])
    require(equal(a["inputs"],accepted["inputs"]) and equal(a["pins"],qp),"user_resolve_admission")
    baseline=raw.raw_file(uq.stage_paths(d,"baseline")[0],expected=c["processes"]["baseline"]["streams"]["stdout"]["sha256"])
    replay=raw.raw_file(uq.stage_paths(d,"replay")[0],expected=c["processes"]["replay"]["streams"]["stdout"]["sha256"])
    decision=raw.raw_file(d/"decision.json",expected=raw.sha(uq.u.canonical(a["selection"])))
    result=make_packet(attempt,p,src,accepted,baseline,replay,decision)
    require(result["base_db_sha256"]==raw.old.PINS[uq.DB] and sources()==src
        and equal(uq.fixed(attempt,qp["request_sha256"],qp["r_build_sha256"]),accepted["inputs"]),"user_adoption_inputs_changed")
    read(d/"evidence.json",p["resolve_evidence_sha256"])
    return result


def validate_approval(doc,pkt,pin):
    require(isinstance(doc,dict) and doc.get("scope")==SCOPE,"user_adoption_approval_scope")
    # Shared structural checks only; an old X-scope approval is never admitted.
    x.validate_approval(dict(doc,scope=x.SCOPE),pkt,pin)
    return doc


def inputs(attempt,p,packet_pin,approval_pin):
    pins_ok(attempt,p)
    require(raw.hash_ok(packet_pin) and raw.hash_ok(approval_pin),"external_user_approval_pins")
    pkt=read(review_dir(attempt)/"packet.json",packet_pin)
    require(pkt.get("scope")==SCOPE and type(pkt.get("attempt")) is int and pkt["attempt"]==attempt
        and equal(pkt.get("pins"),p),"user_adoption_packet_binding")
    ap=validate_approval(read(approval_path(attempt),approval_pin),pkt,packet_pin)
    require(equal(packet(attempt,p),pkt),"stale_review_packet")
    return pkt,ap


def commands(folder,pkt,ap):
    n=pkt["attempt"];q=pkt["query_request"];exe=raw.native_path(w.Q_PATH);g=raw.native_path(G);r=raw.native_path(R)
    db=raw.native_path(raw.relative(folder)+"/candidate.sqlite");uri="file:"+db+"?mode=ro&immutable=1"
    base=uq.command(n,q);replay=uq.command(n,q,raw.native_path(raw.relative(folder)+"/decision.json"))
    base[2]=replay[2]=uri
    word=ap["candidate"]["word"];sid=ap["sense_id"]
    return dict(baseline=base,replay=replay,decompose=[exe,"decompose-multi",g,r,word],
        approve=[exe,"approve-multi",db,g,r,word,ap["definition"],sid,*ap["candidate"]["components"],"--approve"],
        lookup=[exe,"lookup",uri,word],history=[exe,"history",uri,sid],export=[exe,"export-approved",uri,"--local-export"])


def execution_inputs(folder,pkt,expected_db):
    p=pkt["pins"];n=pkt["attempt"]
    require(sources()==pkt["sources"] and equal(uq.fixed(n,p["request_sha256"],p["r_build_sha256"]),pkt["query_inputs"])
        and b.elf_identity(b.safe_under(ROOT,w.Q_PATH))==pkt["product_elf_sha256"],"user_Q_source_or_elf_changed")
    require(db_hash(ROOT/uq.DB)==db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"]
        and db_hash(folder/"candidate.sqlite")==expected_db
        and raw.sha(raw.raw_file(folder/"decision.json"))==pkt["decision_sha256"],"user_snapshot_or_decision_changed")


def child(attempt,parent,admission_pin):
    require(sys.platform=="linux" and str(ROOT)==raw.FIXED_ROOT,"X_linux_required")
    folder=output(attempt);raw.checked(folder,True);a=read(folder/"admission.json",admission_pin)
    c=dict(FLAGS,scope=SCOPE,attempt=attempt,admission_sha256=admission_pin,complete=False,processes={},db_chain={})
    try:
        require({x.name for x in folder.iterdir()}<={"admission.json","outer-stdout.bin","outer-stderr.bin"},"exclusive_child")
        validate_admission(a,attempt);c.update(namespace=raw.old.namespace(parent),route_probe=raw.old.route_probe());o.validate_network(c)
        o.sample(folder,c,"prerequisites",ram=3*o.GIB,disk=4*o.GIB);pkt,ap=inputs(attempt,a["pins"],a["packet_sha256"],a["approval_sha256"])
        require(equal(pkt,a["packet"]) and equal(ap,a["approval"]),"admission_input_changed")
        base=ROOT/raw.old.DB;collision(base,ap)
        o.sample(folder,c,"copy",ram=3*o.GIB,disk=2*base.stat().st_size+1024**3)
        u.ck.copy_checkpoint(base,folder/"initial.sqlite",pkt["base_db_sha256"])
        u.ck.copy_checkpoint(folder/"initial.sqlite",folder/"candidate.sqlite",pkt["base_db_sha256"])
        raw.write_new(folder/"decision.json",raw.raw_file(uq.folder(attempt,"resolve")/"decision.json",expected=pkt["decision_sha256"]))
        env=o.env_for(folder);cmd=commands(folder,pkt,ap);before=pkt["base_db_sha256"]
        for stage in STAGES:
            o.sample(folder,c,stage,ram=3*o.GIB);execution_inputs(folder,pkt,before)
            if stage=="approve":
                # Refuse changed/withdrawn approval before the only mutation.
                require(equal(read(review_dir(attempt)/"packet.json",a["packet_sha256"]),pkt)
                    and equal(read(approval_path(attempt),a["approval_sha256"]),ap),"approval_changed_before_mutation")
            d=folder/stage;d.mkdir();c["processes"][stage]=raw._capture(d,"baseline",cmd[stage],env,ROOT,30,native=True)
            out=raw.raw_file(d/"baseline-stdout.bin");err=raw.raw_file(d/"baseline-stderr.bin")
            w.process_receipt(c["processes"][stage],cmd[stage],out,err,30)
            after=db_hash(folder/"candidate.sqlite")
            require((after!=before)==(stage=="approve"),"unexpected_db_mutation")
            c["db_chain"][stage]=dict(before=before,after=after);before=after
            check_cli(stage,out,pkt,ap,state(folder/"initial.sqlite",folder/"candidate.sqlite",ap) if stage in ("lookup","export") else None)
        o.sample(folder,c,"post",ram=3*o.GIB);execution_inputs(folder,pkt,before)
        p2,ap2=inputs(attempt,a["pins"],a["packet_sha256"],a["approval_sha256"])
        require(equal(p2,pkt) and equal(ap2,ap) and equal(raw.old.namespace(parent),c["namespace"]) and equal(raw.old.route_probe(),c["route_probe"]),"post_inputs_changed")
        c["db_sha256"]=before;validate_core(folder,c,pkt,ap);read(folder/"admission.json",admission_pin);c["complete"]=True
    except Exception as exc:c.update(complete=False,failure=type(exc).__name__)
    ch=write(folder/"child.json",c);print(json.dumps(dict(child_sha256=ch,complete=c["complete"]),sort_keys=True));return 0 if c["complete"] else 2


def validate_admission(a,attempt):
    require(set(a)=={"scope","attempt","pins","packet_sha256","approval_sha256","packet","approval","host","disk_free_bytes"}
        and a["scope"]==SCOPE and type(a["attempt"]) is int and a["attempt"]==attempt and uq.host_gate(a["host"],a["disk_free_bytes"],True),"X_admission")
    pins_ok(attempt,a["pins"]);require(raw.hash_ok(a["packet_sha256"]) and raw.hash_ok(a["approval_sha256"]),"X_pins")
    validate_approval(a["approval"],a["packet"],a["packet_sha256"])


def validate_core(folder,c,pkt,ap):
    require(set(c["processes"])==set(c["db_chain"])==set(STAGES),"stage_census")
    require(db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"] and db_hash(folder/"candidate.sqlite")==c["db_sha256"],"snapshot_precheck")
    expected=state(folder/"initial.sqlite",folder/"candidate.sqlite",ap);cmd=commands(folder,pkt,ap);before=pkt["base_db_sha256"]
    for stage in STAGES:
        d=folder/stage;raw.checked(d,True);require({x.name for x in d.iterdir()}=={"baseline-stdout.bin","baseline-stderr.bin"},"stage_files")
        out=raw.raw_file(d/"baseline-stdout.bin");err=raw.raw_file(d/"baseline-stderr.bin")
        w.process_receipt(c["processes"][stage],cmd[stage],out,err,30);check_cli(stage,out,pkt,ap,expected)
        chain=c["db_chain"][stage];require(set(chain)=={"before","after"} and chain["before"]==before and raw.hash_ok(chain["after"])
            and ((chain["after"]!=before)==(stage=="approve")),"db_chain")
        before=chain["after"]
    require(before==c["db_sha256"] and db_hash(folder/"candidate.sqlite")==before and db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"],"sealed_snapshot")
    require(raw.sha(raw.raw_file(folder/"decision.json"))==pkt["decision_sha256"],"decision_pin")
    return before


def outer_command(attempt,admission_pin):return ["wsl.exe","-d","Ubuntu","--","bash",raw.FIXED_ROOT+"/tools/product_user_query_adoption.sh",str(attempt),admission_pin]


def validate(folder,h,attempt,p,packet_pin,approval_pin):
    pins_ok(attempt,p);require(folder==output(attempt),"user_adoption_output_path");raw.checked(folder,True)
    require(set(h)==set(FLAGS)|{"scope","attempt","pins","packet_sha256","approval_sha256","admission_sha256","child_sha256","outer_process","post_host","post_disk_free_bytes","complete","candidate_db_sha256","quarantined"}
        and h["scope"]==SCOPE and h["complete"] is True and type(h["attempt"]) is int and h["attempt"]==attempt and equal(h["pins"],p)
        and h["quarantined"] is False and h["packet_sha256"]==packet_pin and h["approval_sha256"]==approval_pin and uq.host_gate(h["post_host"],h["post_disk_free_bytes"]),"X_host_receipt")
    w.v.s.strict_flags(h,FLAGS);a=read(folder/"admission.json",h["admission_sha256"]);validate_admission(a,attempt)
    require(equal(a["pins"],p) and a["packet_sha256"]==packet_pin and a["approval_sha256"]==approval_pin,"X_host_binding")
    c=read(folder/"child.json",h["child_sha256"])
    require(set(c)==set(FLAGS)|{"scope","attempt","admission_sha256","complete","processes","db_chain","namespace","route_probe","wsl_stages","db_sha256"}
        and c["scope"]==SCOPE and c["complete"] is True and type(c["attempt"]) is int and c["attempt"]==attempt and c["admission_sha256"]==h["admission_sha256"],"X_child_receipt")
    w.v.s.strict_flags(c,FLAGS);o.validate_network(c);o.validate_stages(c,("prerequisites","copy",*STAGES,"post"),3*o.GIB)
    out=raw.raw_file(folder/"outer-stdout.bin");err=raw.raw_file(folder/"outer-stderr.bin")
    w.process_receipt(h["outer_process"],outer_command(attempt,h["admission_sha256"]),out,err,980)
    require(out==c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+w.v.u.canonical(dict(child_sha256=h["child_sha256"],complete=True)),"outer_child_binding")
    pkt,ap=inputs(attempt,p,packet_pin,approval_pin);require(equal(pkt,a["packet"]) and equal(ap,a["approval"]),"X_admitted_inputs")
    require(c["wsl_stages"]["prerequisites"]["disk_free_bytes"]>=4*o.GIB,"user_adoption_initial_disk")
    require(c["wsl_stages"]["copy"]["disk_free_bytes"]>=2*(ROOT/raw.old.DB).stat().st_size+1024**3,"X_copy_disk")
    names={"admission.json","child.json","outer-stdout.bin","outer-stderr.bin","initial.sqlite","candidate.sqlite","decision.json","home","tmp",*STAGES}
    require({x.name for x in folder.iterdir()} in (names,names|{"evidence.json"}),"X_census")
    for n in ("home","tmp"):raw.checked(folder/n,True)
    pin=validate_core(folder,c,pkt,ap);execution_inputs(folder,pkt,pin)
    require(pin==h["candidate_db_sha256"],"candidate_db_pin")
    read(folder/"admission.json",h["admission_sha256"]);read(folder/"child.json",h["child_sha256"])
    read(review_dir(attempt)/"packet.json",packet_pin);read(approval_path(attempt),approval_pin);read(uq.folder(attempt,"resolve")/"evidence.json",p["resolve_evidence_sha256"])
    raw.raw_file(folder/"outer-stdout.bin",expected=raw.sha(out));raw.raw_file(folder/"outer-stderr.bin",expected=raw.sha(err))
    require({x.name for x in folder.iterdir()} in (names,names|{"evidence.json"}),"X_post_census")
    return dict(FLAGS,local_adoption_verified=True,candidate_db_sha256=pin,approval_status="approved_local_only",semantic_status="unknown",place_status="unknown",syntax_status="unknown")


def gate(folder):
    from openvino_reference import resource_gate
    g=resource_gate();disk=shutil.disk_usage(folder).free;require(uq.host_gate(g,disk,True),"X_host_gate");return g,disk


def inspect(attempt,p):
    require(os.name=="nt","X_windows_host");pins_ok(attempt,p);gate(ROOT)
    pkt=packet(attempt,p);BASE.mkdir(exist_ok=True);raw.checked(BASE,True);folder=review_dir(attempt);folder.mkdir()
    pin=write(folder/"packet.json",pkt);print(json.dumps(dict(packet_sha256=pin,approval_required=True,candidates=len(pkt["candidates"]))));return 0


def host(attempt,p,packet_pin,approval_pin):
    require(os.name=="nt","X_windows_host");pins_ok(attempt,p);require(raw.hash_ok(packet_pin) and raw.hash_ok(approval_pin),"external_approval_required")
    folder=output(attempt);raw.checked(BASE,True);folder.mkdir();h=dict(FLAGS,scope=SCOPE,attempt=attempt,pins=p,packet_sha256=packet_pin,approval_sha256=approval_pin,complete=False,quarantined=True)
    try:
        g,disk=gate(folder);pkt,ap=inputs(attempt,p,packet_pin,approval_pin)
        a=dict(scope=SCOPE,attempt=attempt,pins=p,packet_sha256=packet_pin,approval_sha256=approval_pin,packet=pkt,approval=ap,host=g,disk_free_bytes=disk)
        ah=write(folder/"admission.json",a);h["admission_sha256"]=ah
        h["outer_process"]=raw._capture(folder,"outer",outer_command(attempt,ah),None,ROOT,980);raw.success_process(h["outer_process"])
        g,disk=gate(folder);h.update(post_host=g,post_disk_free_bytes=disk)
        ch=raw.raw_file(folder/"child.json");h.update(child_sha256=raw.sha(ch),candidate_db_sha256=raw.ls.strict_json(ch)["db_sha256"],complete=True,quarantined=False)
        validate(folder,h,attempt,p,packet_pin,approval_pin)
    except Exception as exc:h.update(complete=False,quarantined=True,failure=type(exc).__name__)
    pin=write(folder/"evidence.json",h);print(json.dumps(dict(complete=h["complete"],evidence_sha256=pin,auto_published=False)));return 0 if h["complete"] else 2


def verify_completed(attempt,p,packet_pin,approval_pin,evidence_pin):
    require(os.name=="nt" and raw.hash_ok(evidence_pin),"external_X_pin");pins_ok(attempt,p);gate(ROOT)
    folder=output(attempt);h=read(folder/"evidence.json",evidence_pin);result=validate(folder,h,attempt,p,packet_pin,approval_pin);read(folder/"evidence.json",evidence_pin)
    return dict(result,evidence_sha256=evidence_pin)


class Tests(unittest.TestCase):
    def fixture(self):
        candidate=dict(word="melbau",components=["melbi","bangu"],rafsi=["mel","bau"],score=100)
        pkt=dict(scope=SCOPE,attempt=1,pins={k:"a"*64 for k in PINS},base_db_sha256="a"*64,candidates=[candidate],
            query="synthetic",query_request=dict(query="synthetic",hints=[],retrieval="lexical",index_sha256=None,embedding_sha256=None),
            query_inputs={"fixture":True},baseline_sha256="b"*64,replay_sha256="c"*64,decision_sha256="d"*64)
        ap=dict(scope=SCOPE,packet_sha256="e"*64,base_db_sha256="a"*64,candidate=candidate,definition="青い言語",sense_id="local-1",confirm_local_adoption=True)
        return pkt,ap

    def test_approval(self):
        pkt,ap=self.fixture();self.assertEqual(validate_approval(ap,pkt,"e"*64),ap)
        for bad in (dict(ap,scope=x.SCOPE),dict(ap,confirm_local_adoption=1),dict(ap,packet_sha256="0"*64),dict(ap,base_db_sha256="0"*64),dict(ap,candidate=dict(ap["candidate"],score=101)),dict(ap,definition="\0"),dict(ap,sense_id="../x")):
            with self.assertRaises(ValueError):validate_approval(bad,pkt,"e"*64)
        self.assertFalse(FLAGS["auto_published"]);self.assertFalse(FLAGS["user_identity_authenticated"])

    def test_actual_sqlite_state(self):
        pkt,ap=self.fixture();rev=revision(ap)
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)/"base.sqlite";after=Path(tmp)/"after.sqlite"
            with closing(sqlite3.connect(base)) as c:
                c.executescript("PRAGMA user_version=1;CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id,sense_id,word,language,kind,gloss,approved);CREATE TABLE snapshots(sha256,row_count,manifest);CREATE TABLE snapshot_senses(sha256,sense_row);CREATE TABLE approval_evidence(sense_row,evidence);CREATE TABLE approval_history(sense_id,revision,action,word,definition,evidence);CREATE VIRTUAL TABLE search_fts USING fts5(tokens);INSERT INTO senses VALUES(1,'fixture','base','blanu','ja','gismu','青い',0);INSERT INTO snapshots VALUES('x',1,'{}');INSERT INTO snapshot_senses VALUES('x',1);INSERT INTO search_fts(rowid,tokens) VALUES(1,'blanu 青 い');");c.commit()
            shutil.copyfile(base,after);ev=json.dumps(rev["evidence"])
            with closing(sqlite3.connect(after)) as c:
                c.execute("INSERT INTO senses VALUES(2,'approved',? ,? ,'und','lujvo',?,1)",(rev["sense_id"],rev["word"],rev["definition"]))
                c.execute("INSERT INTO approval_evidence VALUES(2,?)",(ev,));c.execute("INSERT INTO approval_history VALUES(?,1,'approved',?,?,?)",(rev["sense_id"],rev["word"],rev["definition"],ev))
                c.execute("INSERT INTO search_fts(rowid,tokens) VALUES(2,'melbau 青 い 言 語')");c.commit()
            result=state(base,after,ap);self.assertEqual(result["revision"],rev)
            check_cli("lookup",raw.wire(result["lookup"]),pkt,ap,result)
            with self.assertRaisesRegex(ValueError,"lookup_result"):check_cli("lookup",raw.wire(dict(result["lookup"],sources=[])),pkt,ap,result)
            check_cli("export",raw.wire(dict(scope="local_approved_only",entries=[rev])),pkt,ap,result)
            with self.assertRaises(ValueError):collision(after,ap)
            with closing(sqlite3.connect(after)) as c:c.execute("UPDATE senses SET gloss='changed' WHERE id=1");c.commit()
            with self.assertRaisesRegex(ValueError,"prior_state_changed_senses"):state(base,after,ap)

    def test_cli(self):
        pkt,ap=self.fixture();rev=revision(ap)
        check_cli("decompose",raw.wire(dict(candidates=[ap["candidate"]],scope=raw.MORPH_SCOPE,status="unique_in_supported_scope")),pkt,ap)
        check_cli("history",raw.wire(dict(history=[rev])),pkt,ap)
        with self.assertRaises(ValueError):check_cli("history",raw.wire(dict(history=[dict(rev,revision=True)])),pkt,ap)
        with self.assertRaises(ValueError):check_cli("baseline",b"changed",pkt,ap)
        p={k:"a"*64 for k in PINS};pins_ok(1,p)
        with self.assertRaises(ValueError):pins_ok(1,{k:v for k,v in p.items() if k!="resolve_evidence_sha256"})

    def test_external_packet_approval_boundary(self):
        pkt,ap=self.fixture();p={k:"a"*64 for k in PINS}
        with tempfile.TemporaryDirectory() as tmp,patch(__name__+".BASE",Path(tmp).resolve()):
            folder=review_dir(1);folder.mkdir();pin=write(folder/"packet.json",pkt)
            ap=dict(ap,packet_sha256=pin);approval_pin=write(approval_path(1),ap)
            with patch(__name__+".packet",return_value=pkt) as boundary:
                self.assertEqual(inputs(1,p,pin,approval_pin),(pkt,ap))
                with self.assertRaises(ValueError):inputs(1,p,pin,"0"*64)
                self.assertEqual(boundary.call_count,1)
            with patch(__name__+".packet",return_value=dict(pkt,base_db_sha256="0"*64)):
                with self.assertRaisesRegex(ValueError,"stale_review_packet"):inputs(1,p,pin,approval_pin)

    def test_host_child_adoption_and_withdrawal(self):
        # Real SQLite copy/state/receipt validators. Only upstream accepted
        # assets, host/Linux resource observations and subprocesses are mocked.
        from types import SimpleNamespace
        for withdraw in (False,True):
            with tempfile.TemporaryDirectory() as tmp,ExitStack() as st:
                root=Path(tmp).resolve();home=root/".local-user-query-adoption";home.mkdir()
                base=root/raw.old.DB;base.parent.mkdir(parents=True)
                with closing(sqlite3.connect(base)) as c:
                    c.executescript("PRAGMA user_version=1;CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id,sense_id,word,language,kind,gloss,approved);CREATE TABLE snapshots(sha256,row_count,manifest);CREATE TABLE snapshot_senses(sha256,sense_row);CREATE TABLE approval_evidence(sense_row,evidence);CREATE TABLE approval_history(sense_id,revision,action,word,definition,evidence);CREATE VIRTUAL TABLE search_fts USING fts5(tokens);INSERT INTO senses VALUES(1,'fixture','base','blanu','ja','gismu','青い',0);INSERT INTO snapshots VALUES('x',1,'{}');INSERT INTO snapshot_senses VALUES('x',1);INSERT INTO search_fts(rowid,tokens) VALUES(1,'blanu 青 い');");c.commit()
                bp=db_hash(base);source={"fixture":"a"*64};p={k:raw.sha(k.encode()) for k in PINS}
                pkt,ap=self.fixture();decision=b"public synthetic decision";baseline=b"public baseline";replay=b"public replay"
                pkt.update(base_db_sha256=bp,sources=source,product_elf_sha256="a"*64,decision_sha256=raw.sha(decision),
                    baseline_sha256=raw.sha(baseline),replay_sha256=raw.sha(replay))
                ap.update(base_db_sha256=bp)
                prior=root/".local-user-query"/"resolve-v1";prior.mkdir(parents=True);raw.write_new(prior/"decision.json",decision)
                st.enter_context(patch(__name__+".ROOT",root));st.enter_context(patch(__name__+".BASE",home))
                st.enter_context(patch.object(raw,"ROOT",root));st.enter_context(patch.object(raw,"FIXED_ROOT",str(root)))
                st.enter_context(patch.object(uq,"BASE",prior.parent));st.enter_context(patch(__name__+".sources",return_value=source))
                st.enter_context(patch(__name__+".packet",return_value=pkt));st.enter_context(patch.object(uq,"fixed",return_value=pkt["query_inputs"]))
                st.enter_context(patch.object(b,"safe_under",return_value=root/"synthetic-elf"));st.enter_context(patch.object(b,"elf_identity",return_value="a"*64))
                st.enter_context(patch.object(shutil,"disk_usage",return_value=SimpleNamespace(free=10*o.GIB)))
                st.enter_context(patch(__name__+".os",SimpleNamespace(name="nt")))
                g=dict(admitted=True,cpu_percent=20,available_ram_bytes=3*o.GIB,gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
                st.enter_context(patch(__name__+".gate",return_value=(g,10*o.GIB)))
                net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
                st.enter_context(patch.object(raw.old,"namespace",return_value=net));st.enter_context(patch.object(raw.old,"route_probe",return_value=dict(ipv4=101,ipv6=99)))
                stages=dict(cpu_percent=20,available_ram_bytes=3*o.GIB,disk_free_bytes=10*o.GIB)
                # Public synthetic pinned upstream receipt; real upstream validation
                # is mocked here and tested separately by the query runner.
                wp=write(prior/"evidence.json",{"fixture":True});p["resolve_evidence_sha256"]=wp
                pkt["pins"]=p
                review_dir(1).mkdir();pp=write(review_dir(1)/"packet.json",pkt);ap["packet_sha256"]=pp;apn=write(approval_path(1),ap)
                def sample(folder,report,stage,**kwargs):
                    report.setdefault("wsl_stages",{})[stage]=stages
                    if withdraw and stage=="approve":
                        approval_path(1).write_bytes(b"withdrawn")
                st.enter_context(patch.object(o,"sample",side_effect=sample))
                executed=[];rev=revision(ap)
                def receipt(folder,stage,cmd,out,code=0):
                    raw.write_new(folder/(stage+"-stdout.bin"),out);raw.write_new(folder/(stage+"-stderr.bin"),b"")
                    return dict(exit_code=code,elapsed_seconds=.1,timeout=False,overflow=False,complete=True,
                        command_sha256=raw.sha(raw.wire(cmd)),streams={"stdout":raw.identity(out),"stderr":raw.identity(b"")})
                def capture(folder,stage,cmd,env,cwd,seconds,**kwargs):
                    if stage=="outer":
                        with patch(__name__+".sys",SimpleNamespace(platform="linux")),redirect_stdout(io.StringIO()) as emitted:
                            code=child(1,"net:[1]",cmd[-1])
                        return receipt(folder,stage,cmd,b"net:[1]\n"+emitted.getvalue().encode("ascii"),code)
                    kind=folder.name;executed.append(kind);db=folder.parent/"candidate.sqlite"
                    if kind=="baseline":out=baseline
                    elif kind=="replay":out=replay
                    elif kind=="decompose":out=raw.wire(dict(candidates=[ap["candidate"]],scope=raw.MORPH_SCOPE,status="unique_in_supported_scope"))
                    elif kind=="approve":
                        ev=json.dumps(rev["evidence"])
                        with closing(sqlite3.connect(db)) as c:
                            c.execute("INSERT INTO senses VALUES(2,'approved',?,?,'und','lujvo',?,1)",(rev["sense_id"],rev["word"],rev["definition"]))
                            c.execute("INSERT INTO approval_evidence VALUES(2,?)",(ev,))
                            c.execute("INSERT INTO approval_history VALUES(?,1,'approved',?,?,?)",(rev["sense_id"],rev["word"],rev["definition"],ev))
                            c.execute("INSERT INTO search_fts(rowid,tokens) VALUES(2,'melbau 青 い 言 語')");c.commit()
                        out=raw.wire(dict(approval_status="approved_local_only",semantic_status="unknown",place_status="unknown",word=rev["word"],sense_id=rev["sense_id"],evidence=rev["evidence"]))
                    elif kind=="lookup":out=raw.wire(state(base,db,ap)["lookup"])
                    elif kind=="history":out=raw.wire(dict(history=[rev]))
                    elif kind=="export":out=raw.wire(dict(scope="local_approved_only",entries=state(base,db,ap)["exports"]))
                    else:raise AssertionError(kind)
                    return receipt(folder,stage,cmd,out)
                st.enter_context(patch.object(raw,"_capture",side_effect=capture))
                with redirect_stdout(io.StringIO()):code=host(1,p,pp,apn)
                evidence=output(1)/"evidence.json";h=raw.ls.strict_json(raw.raw_file(evidence))
                self.assertEqual(db_hash(base),bp)
                if withdraw:
                    self.assertEqual(code,2);self.assertTrue(h["quarantined"]);self.assertFalse(h["complete"])
                    self.assertEqual(executed,["baseline","replay","decompose"])
                    self.assertEqual(db_hash(output(1)/"candidate.sqlite"),bp)
                else:
                    self.assertEqual(code,0,h);self.assertEqual(executed,list(STAGES))
                    pin=raw.sha(raw.raw_file(evidence));result=verify_completed(1,p,pp,apn,pin)
                    self.assertTrue(result["local_adoption_verified"]);self.assertFalse(result["auto_published"])
                    path=output(1)/"history"/"baseline-stdout.bin";path.write_bytes(path.read_bytes()+b"x")
                    with self.assertRaises(ValueError):verify_completed(1,p,pp,apn,pin)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__);g=parser.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--inspect",action="store_true");g.add_argument("--apply",action="store_true");g.add_argument("--child",nargs=3)
    parser.add_argument("--attempt",type=int);parser.add_argument("--packet-sha256");parser.add_argument("--approval-sha256")
    for k in sorted(PINS):parser.add_argument("--"+k.replace("_","-"))
    a=parser.parse_args()
    if a.self_test:raise SystemExit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.child:raise SystemExit(child(int(a.child[0]),a.child[1],a.child[2]))
    p={k:getattr(a,k) for k in PINS}
    raise SystemExit(inspect(a.attempt,p) if a.inspect else host(a.attempt,p,a.packet_sha256,a.approval_sha256))

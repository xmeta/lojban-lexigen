"""X: explicit local adoption of one previously accepted W proposal.

Inspect writes only a review packet. Apply requires separate externally pinned
approval bytes; this tool never creates consent or publishes a dictionary.
The output is a sealed-by-digest candidate snapshot, not an OS immutable file.
Actual user identity/authority and source rights must be established externally.
No model execution, new exposure, formal semantic or release credit.
"""
import argparse
from contextlib import ExitStack, closing, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import product_native_decision_replay as w

ROOT=w.ROOT; raw=w.raw; b=w.b; o=w.o; u=w.u; require=w.require; equal=raw.equal
BASE=ROOT/".local-slice-x"
PINS=w.PINS|{"w_sha256"}
W_FIXED={"product_native_decision_replay.py":"ab232bceb82834c1b794cf515ad5d89b4f9a0bcff351ac86c033544c8fdf5160",
    "product_native_decision_replay.sh":"a164a0175cd12f57fe0feab9b638d78a2fa95c70e0c0cb2c6498f70b284341fb"}
SCOPE="X local user-directed proposal adoption; unpublished candidate snapshot"
FLAGS={k:v for k,v in w.FLAGS.items() if k!="approval"}
FLAGS.update(user_identity_authenticated=False,auto_published=False,semantic_certified=False,place_certified=False,syntax_certified=False)
STAGES=("baseline","replay","decompose","approve","lookup","history","export")
CAP=512*2**20
G=".local-source-audit/gismu.txt"; R=".local-source-audit/rafsi.txt"


def pins_ok(attempt,p):
    require(isinstance(p,dict) and set(p)==PINS and all(raw.hash_ok(h) for h in p.values()),"nine_external_pins_required")
    w.pins_ok({k:p[k] for k in w.PINS},attempt)


def sources():
    current=w.sources()
    require(all(current.get("tools/"+n)==h for n,h in W_FIXED.items()),"fixed_W_source")
    return dict(current,**{"tools/"+n:b.digest(b.safe_under(ROOT,"tools/"+n),2**20) for n in
        ("product_native_user_adoption.py","product_native_user_adoption.sh")})


def review_dir(attempt):return BASE/("review-v"+str(attempt))
def output(attempt):return BASE/("adoption-v"+str(attempt))
def approval_path(attempt):return BASE/("approval-v"+str(attempt)+".json")
def read(path,pin):return w.v.u.json_file(path.parent,path.name,pin)[0]
def write(path,doc):return o.bootstrap.write_new(path,doc)


def packet(attempt,p):
    """Only after current resource admission. Actual W/R/U/V validators."""
    pins_ok(attempt,p);src=sources();wp={k:p[k] for k in w.PINS}
    h=read(w.OUT/"evidence.json",p["w_sha256"]);require(h["attempt"]==attempt,"W_attempt")
    accepted=w.validate(w.OUT,h,wp)
    require(accepted["q_j_parity_verified"] is True and accepted["approval"] is False,"W_not_accepted")
    a=read(w.OUT/"admission.json",h["admission_sha256"]);summary=a["prerequisites"]
    core=w.OUT/"core";baseline=raw.raw_file(core/"baseline-stdout.bin",expected=accepted["baseline_sha256"])
    replay=raw.raw_file(core/"replay-stdout.bin",expected=accepted["replay_sha256"])
    decision=raw.raw_file(core/"decision.json",expected=accepted["decision_sha256"])
    base=raw.baseline_value(baseline,raw.pinned_query());result=raw.ls.strict_json(replay)
    rr=result["result"]
    require(rr["outcome"]=="proposed" and rr["model_requested_decision"]=="compose" and rr["existing_candidates"]==[]
        and base["result"]["existing_candidates"]==[] and rr["approval_status"]=="unapproved"
        and bool(rr["new_candidates"]) and equal(result["request"],base["request"]) and result["request_sha256"]==base["request_sha256"],"no_eligible_compose")
    require(len({x["word"] for x in rr["new_candidates"]})==len(rr["new_candidates"]),"ambiguous_candidate_word")
    raw.fixed_inputs();require(summary["db_sha256"]==raw.old.PINS[raw.old.DB] and sources()==src,"base_or_sources_changed")
    read(w.OUT/"evidence.json",p["w_sha256"])
    return dict(scope=SCOPE,attempt=attempt,pins=p,sources=src,base_db_sha256=summary["db_sha256"],
        product_elf_sha256=accepted["product_elf_sha256"],request_sha256=base["request_sha256"],
        corpus_sha256=base["request"]["corpus_sha256"],provenance_sha256=base["request"]["provenance_sha256"],
        baseline_sha256=raw.sha(baseline),replay_sha256=raw.sha(replay),decision_sha256=raw.sha(decision),
        query=base["request"]["query"],candidates=rr["new_candidates"],component_evidence=rr["component_evidence"],
        grounded_detail_drafts=rr["grounded_detail_drafts"],proposed_definition=rr["proposed_definition"],
        semantic_status="unknown",place_status="unknown",syntax_status="unknown",approval_status="unapproved")


def validate_approval(doc,pkt,pin):
    require(isinstance(doc,dict) and set(doc)=={"scope","packet_sha256","base_db_sha256","candidate","definition","sense_id","confirm_local_adoption"}
        and doc["scope"]==SCOPE and doc["confirm_local_adoption"] is True and doc["packet_sha256"]==pin
        and doc["base_db_sha256"]==pkt["base_db_sha256"],"explicit_approval_binding")
    require(any(equal(doc["candidate"],x) for x in pkt["candidates"]),"candidate_not_reviewed")
    d=doc["definition"];sid=doc["sense_id"]
    require(isinstance(d,str) and 0<len(d.encode("utf-8"))<=4096 and bool(d.strip()) and "\0" not in d
        and isinstance(sid,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",sid),"approval_text")
    return doc


def inputs(attempt,p,packet_pin,approval_pin):
    require(raw.hash_ok(packet_pin) and raw.hash_ok(approval_pin),"external_review_and_approval_pins")
    pkt=read(review_dir(attempt)/"packet.json",packet_pin)
    ap=validate_approval(read(approval_path(attempt),approval_pin),pkt,packet_pin)
    require(equal(packet(attempt,p),pkt),"stale_review_packet")
    return pkt,ap


def db_hash(path):
    u.ck.no_sidecars(path);return b.digest(path,CAP)


def proof(candidate):
    return dict(candidate=candidate,gismu_sha256=raw.old.PINS[G],rafsi_sha256=raw.old.PINS[R],morphology_scope=raw.MORPH_SCOPE,
        semantic_status="unknown",place_status="unknown")


def revision(ap):
    return dict(sense_id=ap["sense_id"],revision=1,action="approved",word=ap["candidate"]["word"],definition=ap["definition"],evidence=proof(ap["candidate"]))


def collision(db,ap):
    b.checked(db);u.ck.no_sidecars(db)
    with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
        require(c.execute("PRAGMA user_version").fetchone()==(1,),"schema_version")
        require(not c.execute("SELECT 1 FROM senses WHERE word=? OR (source_id='approved' AND sense_id=?)",(ap["candidate"]["word"],ap["sense_id"])).fetchone()
            and not c.execute("SELECT 1 FROM approval_history WHERE sense_id=?",(ap["sense_id"],)).fetchone(),"word_or_retired_id_collision")


def tokens(text):
    # Frozen Rust tokenizer for ordinary Japanese/ASCII; Unicode differences
    # in Python's Unicode database fail closed on exact stored-token comparison.
    out=[];current=[]
    def flush():
        if current:out.append("".join(current));current.clear()
    for ch in text.lower():
        n=ord(ch)
        if 0x3040<=n<=0x30ff or 0x3400<=n<=0x9fff or 0xf900<=n<=0xfaff:flush();out.append(ch)
        elif ch.isalnum():current.append(ch)
        else:flush()
    flush();return out


def state(base,after,ap):
    """Actual independent readonly SQL difference, including prior approvals."""
    collision(base,ap);u.ck.no_sidecars(after);b.checked(after)
    rev=revision(ap);word=rev["word"];sid=rev["sense_id"];definition=rev["definition"]
    with closing(sqlite3.connect(after.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
        c.execute("ATTACH DATABASE ? AS prior",(base.resolve().as_uri()+"?mode=ro&immutable=1",));c.execute("PRAGMA query_only=ON")
        require(c.execute("PRAGMA user_version").fetchone()==(1,) and c.execute("PRAGMA quick_check").fetchall()==[("ok",)]
            and c.execute("PRAGMA foreign_key_check").fetchone() is None,"db_integrity")
        actual=c.execute("SELECT id,source_id,sense_id,word,language,kind,gloss,approved FROM senses WHERE source_id='approved' AND sense_id=?",(sid,)).fetchall()
        require(len(actual)==1 and actual[0][1:]==("approved",sid,word,"und","lujvo",definition,1),"new_live_row")
        ident=actual[0][0]
        # Parameters only; table/column/where fragments are fixed literals.
        for table,cols,where,args in (("senses","id,source_id,sense_id,word,language,kind,gloss,approved"," WHERE id<>?",(ident,)),
            ("snapshots","sha256,row_count,manifest","",()),("snapshot_senses","sha256,sense_row","",()),
            ("approval_evidence","sense_row,evidence"," WHERE sense_row<>?",(ident,)),
            ("approval_history","sense_id,revision,action,word,definition,evidence"," WHERE sense_id<>?",(sid,)),
            ("search_fts","rowid,tokens"," WHERE rowid<>?",(ident,)),
            ("sqlite_master","type,name,tbl_name,sql","",())):
            a="SELECT "+cols+" FROM main."+table+where;z="SELECT "+cols+" FROM prior."+table
            require(c.execute("SELECT count(*) FROM ("+a+")",args).fetchone()==c.execute("SELECT count(*) FROM ("+z+")").fetchone()
                and c.execute(a+" EXCEPT "+z+" LIMIT 1",args).fetchone() is None and c.execute(z+" EXCEPT "+a+" LIMIT 1",args).fetchone() is None,"prior_state_changed_"+table)
        ev=c.execute("SELECT evidence FROM approval_evidence WHERE sense_row=?",(ident,)).fetchall()
        require(len(ev)==1 and equal(raw.ls.strict_json(ev[0][0]),rev["evidence"]),"db_approval_evidence")
        hist=c.execute("SELECT revision,action,word,definition,evidence FROM approval_history WHERE sense_id=?",(sid,)).fetchall()
        require(len(hist)==1 and hist[0][:4]==(1,"approved",word,definition) and equal(raw.ls.strict_json(hist[0][4]),rev["evidence"]),"db_history")
        ts=tokens(word+" "+definition);require(bool(ts) and c.execute("SELECT tokens FROM search_fts WHERE rowid=?",(ident,)).fetchall()==[(" ".join(ts),)],"fts_tokens")
        # unicode61 may discard punctuation-only tokens that J's Japanese
        # range emits. Their exact stored payload is still checked above.
        for token in {t for t in ts if any(ch.isalnum() for ch in t)}:
            require(c.execute("SELECT rowid FROM search_fts WHERE search_fts MATCH ? AND rowid=?",('"'+token.replace('"','""')+'"',ident)).fetchall()==[(ident,)],"fts_match")
        require(c.execute("SELECT COUNT(*) FROM snapshot_senses WHERE sense_row=?",(ident,)).fetchone()==(0,),"new_import_link")
        exports=[]
        for row in c.execute("SELECT h.sense_id,h.revision,h.action,h.word,h.definition,h.evidence FROM approval_history h JOIN senses s ON s.source_id='approved' AND s.sense_id=h.sense_id WHERE h.revision=(SELECT MAX(revision) FROM approval_history WHERE sense_id=h.sense_id) ORDER BY h.sense_id"):
            exports.append(dict(zip(("sense_id","revision","action","word","definition","evidence"),(*row[:5],raw.ls.strict_json(row[5])))))
        # Independently repeat the fixed Q lookup SQL for the approved ASCII
        # word; compare every returned row, provenance entry and source.
        fields=("source_id","sense_id","word","language","kind","gloss")
        expression=" OR ".join('"'+t+'"' for t in tokens(word))
        rows=[dict(zip(fields,row)) for row in c.execute("SELECT source_id,sense_id,word,language,kind,gloss FROM senses LEFT JOIN (SELECT rowid,bm25(search_fts) AS score FROM search_fts WHERE search_fts MATCH ?1 LIMIT -1) f ON f.rowid=senses.id WHERE word=?2 OR gloss=?2 OR f.rowid IS NOT NULL ORDER BY CASE WHEN word=?2 THEN 0 WHEN gloss=?2 THEN 1 ELSE 2 END,f.score,source_id,sense_id LIMIT 20",(expression,word))]
        provenance=[]
        for row in rows:
            key=(row["source_id"],row["sense_id"])
            manifests=[raw.ls.strict_json(x[0]) for x in c.execute("SELECT p.manifest FROM snapshots p JOIN snapshot_senses m ON m.sha256=p.sha256 JOIN senses s ON s.id=m.sense_row WHERE s.source_id=? AND s.sense_id=? ORDER BY p.sha256",key)]
            evrow=c.execute("SELECT a.evidence FROM approval_evidence a JOIN senses s ON s.id=a.sense_row WHERE s.source_id='approved' AND s.sense_id=?",(row["sense_id"],)).fetchone() if row["source_id"]=="approved" else None
            provenance.append(dict(source_id=key[0],sense_id=key[1],manifests=manifests,approval=raw.ls.strict_json(evrow[0]) if evrow else None))
        require(bool(rows) and rows[0]==dict(source_id="approved",sense_id=sid,word=word,language="und",kind="lujvo",gloss=definition),"lookup_exact_word_first")
        lookup=dict(outcome="ambiguous",query=word,candidates=rows,provenance=provenance,sources=[raw.ls.strict_json(x[0]) for x in c.execute("SELECT manifest FROM snapshots ORDER BY sha256")],retrieval="lexical_only",semantic_status="unknown",place_status="unknown",reason="retrieval is not semantic equivalence; snapshot absence is not language absence")
        return dict(row_id=ident,revision=rev,exports=exports,lookup=lookup)


def commands(folder,pkt,ap):
    q=raw.native_path(w.Q_PATH);g=raw.native_path(G);r=raw.native_path(R);db=raw.native_path(raw.relative(folder)+"/candidate.sqlite")
    uri="file:"+db+"?mode=ro&immutable=1";word=ap["candidate"]["word"];sid=ap["sense_id"]
    pre=[q,"analyze",uri,g,r,pkt["query"]]
    return dict(baseline=pre+["--baseline"],replay=pre+[raw.native_path(raw.relative(folder)+"/decision.json")],
        decompose=[q,"decompose-multi",g,r,word],approve=[q,"approve-multi",db,g,r,word,ap["definition"],sid,*ap["candidate"]["components"],"--approve"],
        lookup=[q,"lookup",uri,word],history=[q,"history",uri,sid],export=[q,"export-approved",uri,"--local-export"])


def check_cli(stage,value,pkt,ap,expected=None):
    rev=revision(ap)
    if stage=="baseline":require(raw.sha(value)==pkt["baseline_sha256"],"fresh_baseline_changed")
    elif stage=="replay":require(raw.sha(value)==pkt["replay_sha256"],"fresh_replay_changed")
    else:
        doc=raw.ls.strict_json(value)
        if stage=="decompose":require(equal(doc,dict(candidates=[ap["candidate"]],scope=raw.MORPH_SCOPE,status="unique_in_supported_scope")),"unique_morphology_required")
        elif stage=="approve":require(equal(doc,dict(approval_status="approved_local_only",semantic_status="unknown",place_status="unknown",word=rev["word"],sense_id=rev["sense_id"],evidence=rev["evidence"])),"approve_result")
        elif stage=="history":require(equal(doc,dict(history=[rev])),"history_result")
        elif stage=="lookup":require(expected is not None and equal(doc,expected["lookup"]),"lookup_result")
        elif stage=="export":require(expected is not None and set(doc)=={"scope","entries"} and doc["scope"]=="local_approved_only"
            and equal(sorted(doc["entries"],key=lambda x:x["sense_id"]),expected["exports"]),"export_result")


def execution_inputs(folder,pkt,expected_db):
    require(sources()==pkt["sources"] and b.elf_identity(b.safe_under(ROOT,w.Q_PATH))==pkt["product_elf_sha256"],"Q_source_or_elf_changed")
    raw.fixed_inputs();require(db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"] and db_hash(folder/"candidate.sqlite")==expected_db
        and raw.sha(raw.raw_file(folder/"decision.json"))==pkt["decision_sha256"],"snapshot_or_decision_changed")


def child(attempt,parent,admission_pin):
    require(sys.platform=="linux" and str(ROOT)==raw.FIXED_ROOT,"X_linux_required")
    folder=output(attempt);raw.checked(folder,True);a=read(folder/"admission.json",admission_pin)
    c=dict(FLAGS,scope=SCOPE,attempt=attempt,admission_sha256=admission_pin,complete=False,processes={},db_chain={})
    try:
        require({x.name for x in folder.iterdir()}<={"admission.json","outer-stdout.bin","outer-stderr.bin"},"exclusive_child")
        validate_admission(a,attempt);c.update(namespace=raw.old.namespace(parent),route_probe=raw.old.route_probe());o.validate_network(c)
        o.sample(folder,c,"prerequisites",ram=o.m.MIN_RAM);pkt,ap=inputs(attempt,a["pins"],a["packet_sha256"],a["approval_sha256"])
        require(equal(pkt,a["packet"]) and equal(ap,a["approval"]),"admission_input_changed")
        base=ROOT/raw.old.DB;collision(base,ap)
        o.sample(folder,c,"copy",ram=o.m.MIN_RAM,disk=2*base.stat().st_size+1024**3)
        u.ck.copy_checkpoint(base,folder/"initial.sqlite",pkt["base_db_sha256"])
        u.ck.copy_checkpoint(folder/"initial.sqlite",folder/"candidate.sqlite",pkt["base_db_sha256"])
        raw.write_new(folder/"decision.json",raw.raw_file(w.OUT/"core/decision.json",expected=pkt["decision_sha256"]))
        env=o.env_for(folder);cmd=commands(folder,pkt,ap);before=pkt["base_db_sha256"]
        for stage in STAGES:
            o.sample(folder,c,stage,ram=o.m.MIN_RAM);execution_inputs(folder,pkt,before)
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
        o.sample(folder,c,"post",ram=o.m.MIN_RAM);execution_inputs(folder,pkt,before)
        p2,ap2=inputs(attempt,a["pins"],a["packet_sha256"],a["approval_sha256"])
        require(equal(p2,pkt) and equal(ap2,ap) and equal(raw.old.namespace(parent),c["namespace"]) and equal(raw.old.route_probe(),c["route_probe"]),"post_inputs_changed")
        c["db_sha256"]=before;validate_core(folder,c,pkt,ap);read(folder/"admission.json",admission_pin);c["complete"]=True
    except Exception as exc:c.update(complete=False,failure=type(exc).__name__)
    ch=write(folder/"child.json",c);print(json.dumps(dict(child_sha256=ch,complete=c["complete"]),sort_keys=True));return 0 if c["complete"] else 2


def validate_admission(a,attempt):
    require(set(a)=={"scope","attempt","pins","packet_sha256","approval_sha256","packet","approval","host","disk_free_bytes"}
        and a["scope"]==SCOPE and type(a["attempt"]) is int and a["attempt"]==attempt and w.gate_ok(a["host"],a["disk_free_bytes"]),"X_admission")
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


def outer_command(attempt,admission_pin):return ["wsl.exe","-d","Ubuntu","--","bash",raw.FIXED_ROOT+"/tools/product_native_user_adoption.sh",str(attempt),admission_pin]


def validate(folder,h,attempt,p,packet_pin,approval_pin):
    require(set(h)==set(FLAGS)|{"scope","attempt","pins","packet_sha256","approval_sha256","admission_sha256","child_sha256","outer_process","post_host","post_disk_free_bytes","complete","candidate_db_sha256","quarantined"}
        and h["scope"]==SCOPE and h["complete"] is True and type(h["attempt"]) is int and h["attempt"]==attempt and equal(h["pins"],p)
        and h["quarantined"] is False and h["packet_sha256"]==packet_pin and h["approval_sha256"]==approval_pin and w.gate_ok(h["post_host"],h["post_disk_free_bytes"]),"X_host_receipt")
    w.v.s.strict_flags(h,FLAGS);a=read(folder/"admission.json",h["admission_sha256"]);validate_admission(a,attempt)
    require(equal(a["pins"],p) and a["packet_sha256"]==packet_pin and a["approval_sha256"]==approval_pin,"X_host_binding")
    c=read(folder/"child.json",h["child_sha256"])
    require(set(c)==set(FLAGS)|{"scope","attempt","admission_sha256","complete","processes","db_chain","namespace","route_probe","wsl_stages","db_sha256"}
        and c["scope"]==SCOPE and c["complete"] is True and type(c["attempt"]) is int and c["attempt"]==attempt and c["admission_sha256"]==h["admission_sha256"],"X_child_receipt")
    w.v.s.strict_flags(c,FLAGS);o.validate_network(c);o.validate_stages(c,("prerequisites","copy",*STAGES,"post"),o.m.MIN_RAM)
    out=raw.raw_file(folder/"outer-stdout.bin");err=raw.raw_file(folder/"outer-stderr.bin")
    w.process_receipt(h["outer_process"],outer_command(attempt,h["admission_sha256"]),out,err,980)
    require(out==c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+w.v.u.canonical(dict(child_sha256=h["child_sha256"],complete=True)),"outer_child_binding")
    pkt,ap=inputs(attempt,p,packet_pin,approval_pin);require(equal(pkt,a["packet"]) and equal(ap,a["approval"]),"X_admitted_inputs")
    require(c["wsl_stages"]["copy"]["disk_free_bytes"]>=2*(ROOT/raw.old.DB).stat().st_size+1024**3,"X_copy_disk")
    names={"admission.json","child.json","outer-stdout.bin","outer-stderr.bin","initial.sqlite","candidate.sqlite","decision.json","home","tmp",*STAGES}
    require({x.name for x in folder.iterdir()} in (names,names|{"evidence.json"}),"X_census")
    for n in ("home","tmp"):raw.checked(folder/n,True)
    pin=validate_core(folder,c,pkt,ap);execution_inputs(folder,pkt,pin)
    require(pin==h["candidate_db_sha256"],"candidate_db_pin")
    read(folder/"admission.json",h["admission_sha256"]);read(folder/"child.json",h["child_sha256"])
    read(review_dir(attempt)/"packet.json",packet_pin);read(approval_path(attempt),approval_pin);read(w.OUT/"evidence.json",p["w_sha256"])
    raw.raw_file(folder/"outer-stdout.bin",expected=raw.sha(out));raw.raw_file(folder/"outer-stderr.bin",expected=raw.sha(err))
    require({x.name for x in folder.iterdir()} in (names,names|{"evidence.json"}),"X_post_census")
    return dict(FLAGS,local_adoption_verified=True,candidate_db_sha256=pin,approval_status="approved_local_only",semantic_status="unknown",place_status="unknown",syntax_status="unknown")


def gate(folder):
    from openvino_reference import resource_gate
    g=resource_gate();disk=shutil.disk_usage(folder).free;require(w.gate_ok(g,disk),"X_host_gate");return g,disk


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
        pkt=dict(base_db_sha256="a"*64,candidates=[candidate],query="synthetic",baseline_sha256="b"*64,replay_sha256="c"*64,decision_sha256="d"*64)
        ap=dict(scope=SCOPE,packet_sha256="e"*64,base_db_sha256="a"*64,candidate=candidate,definition="青い言語",sense_id="local-1",confirm_local_adoption=True)
        return pkt,ap

    def test_approval(self):
        pkt,ap=self.fixture();self.assertEqual(validate_approval(ap,pkt,"e"*64),ap)
        for bad in (dict(ap,confirm_local_adoption=1),dict(ap,packet_sha256="0"*64),dict(ap,base_db_sha256="0"*64),dict(ap,candidate=dict(ap["candidate"],score=101)),dict(ap,definition="\0"),dict(ap,sense_id="../x")):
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
        with self.assertRaises(ValueError):pins_ok(1,{k:v for k,v in p.items() if k!="w_sha256"})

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
                root=Path(tmp).resolve();home=root/".local-slice-x";home.mkdir()
                base=root/raw.old.DB;base.parent.mkdir(parents=True)
                with closing(sqlite3.connect(base)) as c:
                    c.executescript("PRAGMA user_version=1;CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id,sense_id,word,language,kind,gloss,approved);CREATE TABLE snapshots(sha256,row_count,manifest);CREATE TABLE snapshot_senses(sha256,sense_row);CREATE TABLE approval_evidence(sense_row,evidence);CREATE TABLE approval_history(sense_id,revision,action,word,definition,evidence);CREATE VIRTUAL TABLE search_fts USING fts5(tokens);INSERT INTO senses VALUES(1,'fixture','base','blanu','ja','gismu','青い',0);INSERT INTO snapshots VALUES('x',1,'{}');INSERT INTO snapshot_senses VALUES('x',1);INSERT INTO search_fts(rowid,tokens) VALUES(1,'blanu 青 い');");c.commit()
                bp=db_hash(base);source={"fixture":"a"*64};p={k:raw.sha(k.encode()) for k in PINS}
                pkt,ap=self.fixture();decision=b"public synthetic decision";baseline=b"public baseline";replay=b"public replay"
                pkt.update(base_db_sha256=bp,sources=source,product_elf_sha256="a"*64,decision_sha256=raw.sha(decision),
                    baseline_sha256=raw.sha(baseline),replay_sha256=raw.sha(replay))
                ap.update(base_db_sha256=bp)
                prior=root/".local-slice-w"/"fixture";(prior/"core").mkdir(parents=True);raw.write_new(prior/"core/decision.json",decision)
                st.enter_context(patch(__name__+".ROOT",root));st.enter_context(patch(__name__+".BASE",home))
                st.enter_context(patch.object(raw,"ROOT",root));st.enter_context(patch.object(raw,"FIXED_ROOT",str(root)))
                st.enter_context(patch.object(w,"OUT",prior));st.enter_context(patch(__name__+".sources",return_value=source))
                st.enter_context(patch(__name__+".packet",return_value=pkt));st.enter_context(patch.object(raw,"fixed_inputs"))
                st.enter_context(patch.object(b,"safe_under",return_value=root/"synthetic-elf"));st.enter_context(patch.object(b,"elf_identity",return_value="a"*64))
                st.enter_context(patch.object(shutil,"disk_usage",return_value=SimpleNamespace(free=10*o.GIB)))
                st.enter_context(patch(__name__+".os",SimpleNamespace(name="nt")))
                g=dict(admitted=True,cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
                st.enter_context(patch(__name__+".gate",return_value=(g,10*o.GIB)))
                net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
                st.enter_context(patch.object(raw.old,"namespace",return_value=net));st.enter_context(patch.object(raw.old,"route_probe",return_value=dict(ipv4=101,ipv6=99)))
                stages=dict(cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,disk_free_bytes=10*o.GIB)
                review_dir(1).mkdir();pp=write(review_dir(1)/"packet.json",pkt);ap["packet_sha256"]=pp;apn=write(approval_path(1),ap)
                # W envelope itself is a public synthetic pinned file for the
                # final postcheck; no actual upstream assets are accessed.
                wp=write(prior/"evidence.json",{"fixture":True});p["w_sha256"]=wp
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

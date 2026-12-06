"""Bounded edit/revoke of accepted v2 nonexact-dismissal adoption snapshots.

Separately supplied approvals, exact predecessor receipts and immutable
prior DBs. Reuses the existing lifecycle's independent SQL/CLI validators;
never accepts a fixed W/X approval or publishes a dictionary.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import product_user_adoption_v2 as x
import product_native_user_lifecycle as legacy

ROOT=x.ROOT;w=x.w;raw=x.raw;b=x.b;o=x.o;u=x.x.u;require=x.require;equal=x.equal
BASE=ROOT/".local-user-lifecycle-v2"
SCOPE="current-Q nonexact dismissal bounded lifecycle v2; unpublished snapshot"
ADOPTION_FIXED={"product_user_adoption_v2.py":"974ec54e38dae59bf4d36159ad237f8f8e7169d1529c64e5b4259da038ca231b",
    "product_user_adoption_v2.sh":"7226afa8f78c4ecd2559f4f7022aaa2ddd33e22701c21b8eb889e266915ce6eb"}
LEGACY_FIXED="21275818c90b9d1a67149060ab0380c92d9d0fd49c81323f64d0e6aaa8969d1f"
FLAGS=dict(x.FLAGS)
STAGES=legacy.STAGES
EXTRA={"adoption_packet_sha256","adoption_approval_sha256","adoption_evidence_sha256"}
PINS=set(x.PINS)|EXTRA
PREDECESSOR={"prior_lifecycle_packet_sha256","prior_lifecycle_approval_sha256","prior_lifecycle_evidence_sha256"}

check_operation=legacy.check_operation;current_state=legacy.current_state
validate_prefix=legacy.validate_prefix;next_revision=legacy.next_revision
state=legacy.state;commands=legacy.commands;check_cli=legacy.check_cli


def pin_fields(step):
    require(type(step) is int and step in (1,2),"lifecycle_step")
    return PINS if step==1 else PINS|PREDECESSOR


def pins_ok(attempt,p,step=1):
    require(isinstance(p,dict) and set(p)==pin_fields(step) and all(raw.hash_ok(v) for v in p.values()),"external_lifecycle_pins")
    x.pins_ok(attempt,{k:p[k] for k in x.PINS})


def sources():
    require(ROOT==x.ROOT==legacy.ROOT and Path(__file__).resolve()==ROOT/"tools/product_user_lifecycle_v2.py" and Path(legacy.__file__).resolve()==ROOT/"tools/product_native_user_lifecycle.py","v2_lifecycle_source_root")
    src=x.sources()
    for n,h in ADOPTION_FIXED.items():
        require(src.get(n)==h and b.digest(b.safe_under(ROOT,"tools/"+n),2**20)==h,"fixed_user_adoption_source")
    require(b.digest(b.safe_under(ROOT,"tools/product_native_user_lifecycle.py"),2**20)==LEGACY_FIXED,"fixed_lifecycle_validator")
    return dict(src,**{"product_native_user_lifecycle.py":LEGACY_FIXED},
        **{n:b.digest(b.safe_under(ROOT,"tools/"+n),2**20) for n in
            ("product_user_lifecycle_v2.py","product_user_lifecycle_v2.sh")})


def review_dir(n,step=1):pin_fields(step);x.v1.attempt_ok(n);return BASE/(("review-v" if step==1 else "review-revoke-v")+str(n))
def output(n,step=1):pin_fields(step);x.v1.attempt_ok(n);return BASE/(("lifecycle-v" if step==1 else "lifecycle-revoke-v")+str(n))
def approval_path(n,step=1):pin_fields(step);x.v1.attempt_ok(n);return BASE/(("approval-v" if step==1 else "approval-revoke-v")+str(n)+".json")
def base_db(n,step=1):pin_fields(step);return (x.output(n) if step==1 else output(n,1))/"candidate.sqlite"
read=x.read;write=x.write
read_canonical=x.read_canonical


def packet(attempt,p,operation,new,step=1):
    """Caller admitted; exact current-Q X and, for step 2, accepted edit."""
    pins_ok(attempt,p,step);src=sources();xp={k:p[k] for k in x.PINS}
    if step==1:
        prior=x.output(attempt);h=read(prior/"evidence.json",p["adoption_evidence_sha256"])
        accepted=x.validate(prior,h,attempt,xp,p["adoption_packet_sha256"],p["adoption_approval_sha256"])
        require(accepted["local_adoption_verified"] is True and accepted["auto_published"] is False,"accepted_user_adoption_required")
        xpkt=read(x.review_dir(attempt)/"packet.json",p["adoption_packet_sha256"])
        ap=x.validate_approval(read(x.approval_path(attempt),p["adoption_approval_sha256"]),xpkt,p["adoption_packet_sha256"])
        current=x.x.revision(ap);prefix=[current];elf=xpkt["product_elf_sha256"]
        dismissed=xpkt["dismissed_existing_ids"];existing=xpkt["existing_candidates"]
        require(equal(accepted["dismissed_existing_ids"],dismissed) and equal(accepted["existing_candidates"],existing),"adoption_dismissal_binding")
        evidence_pin=p["adoption_evidence_sha256"];prior_scope=x.SCOPE
    else:
        p1={k:p[k] for k in PINS}
        prior=output(attempt,1);evidence_pin=p["prior_lifecycle_evidence_sha256"]
        h=read(prior/"evidence.json",evidence_pin)
        pp=p["prior_lifecycle_packet_sha256"];ap=p["prior_lifecycle_approval_sha256"]
        accepted=validate(prior,h,attempt,p1,pp,ap,1)
        require(accepted["local_lifecycle_verified"] is True and accepted["auto_published"] is False
            and accepted["operation"]=="edit" and type(accepted["revision"]) is int and accepted["revision"]==2,
            "accepted_edit_required")
        previous=read(review_dir(attempt,1)/"packet.json",pp)
        require(previous["step"]==1 and previous["operation"]=="edit","predecessor_packet")
        current=next_revision(previous);prefix=previous["history_prefix"]+[current];elf=previous["product_elf_sha256"]
        prior_scope=SCOPE
        dismissed=previous["dismissed_existing_ids"];existing=previous["existing_candidates"]
        require(equal(accepted["dismissed_existing_ids"],dismissed) and equal(accepted["existing_candidates"],existing),"predecessor_dismissal_binding")
    check_operation(operation,new,current,step)
    db=base_db(attempt,step);pin=accepted["candidate_db_sha256"]
    require(x.db_hash(db)==pin,"prior_db_changed");ident=current_state(db,current,prefix)
    require(x.db_hash(db)==pin and sources()==src,"prior_changed")
    read(prior/"evidence.json",evidence_pin)
    pkt=dict(scope=SCOPE,attempt=attempt,step=step,pins=p,sources=src,prior_scope=prior_scope,query_scope=x.v2.SCOPE,
        operation=operation,new_definition=new,base_db_sha256=pin,product_elf_sha256=elf,
        current=current,history_prefix=prefix,row_id=ident,dismissed_existing_ids=dismissed,existing_candidates=existing,approval_status="approved_local_only",
        semantic_status="unknown",place_status="unknown",syntax_status="unknown")
    validate_prefix(pkt)
    return pkt


def approval_fields(pkt,pin):
    validate_prefix(pkt)
    step=pkt["step"];parent="adoption_evidence_sha256" if step==1 else "prior_lifecycle_evidence_sha256"
    return dict(scope=SCOPE,attempt=pkt["attempt"],step=step,packet_sha256=pin,prior_evidence_sha256=pkt["pins"][parent],
        base_db_sha256=pkt["base_db_sha256"],operation=pkt["operation"],current=pkt["current"],
        history_prefix=pkt["history_prefix"],dismissed_existing_ids=pkt["dismissed_existing_ids"],existing_candidates=pkt["existing_candidates"],new_definition=pkt["new_definition"],confirm_local_lifecycle=True)


def validate_approval(ap,pkt,pin):
    require(raw.hash_ok(pin) and equal(ap,approval_fields(pkt,pin)),"explicit_lifecycle_approval")
    return ap


def inputs(attempt,p,pp,ap,step=1):
    pins_ok(attempt,p,step);require(raw.hash_ok(pp) and raw.hash_ok(ap),"external_lifecycle_pins")
    pkt=read_canonical(review_dir(attempt,step)/"packet.json",pp)
    require(pkt["scope"]==SCOPE and type(pkt["attempt"]) is int and pkt["attempt"]==attempt and type(pkt["step"]) is int and pkt["step"]==step
        and equal(pkt["pins"],p),"lifecycle_packet_binding")
    approved=validate_approval(read_canonical(approval_path(attempt,step),ap),pkt,pp)
    require(equal(packet(attempt,p,pkt["operation"],pkt["new_definition"],step),pkt),"stale_lifecycle_packet")
    return pkt,approved


def execution_inputs(folder,pkt,dbpin):
    require(sources()==pkt["sources"] and b.elf_identity(b.safe_under(ROOT,w.Q_PATH))==pkt["product_elf_sha256"],"source_or_ELF_changed")
    require(x.db_hash(base_db(pkt["attempt"],pkt["step"]))==x.db_hash(folder/"initial.sqlite")==pkt["base_db_sha256"] and x.db_hash(folder/"candidate.sqlite")==dbpin,"snapshot_changed")


def validate_core(folder,c,pkt):
    require(set(c["processes"])==set(c["db_chain"])==set(STAGES),"stage_census")
    execution_inputs(folder,pkt,c["db_sha256"]);expected=state(folder/"initial.sqlite",folder/"candidate.sqlite",pkt);cmd=commands(folder,pkt);before=pkt["base_db_sha256"]
    for stage in STAGES:
        d=folder/stage;raw.checked(d,True);require({p.name for p in d.iterdir()}=={"baseline-stdout.bin","baseline-stderr.bin"},"stage_files")
        out=raw.raw_file(d/"baseline-stdout.bin");err=raw.raw_file(d/"baseline-stderr.bin")
        w.process_receipt(c["processes"][stage],cmd[stage],out,err,30);check_cli(stage,out,pkt,expected)
        link=c["db_chain"][stage];require(set(link)=={"before","after"} and link["before"]==before and raw.hash_ok(link["after"]) and ((link["after"]!=before)==(stage=="mutation")),"db_chain")
        before=link["after"]
    require(before==c["db_sha256"],"final_db_chain");execution_inputs(folder,pkt,before);return before


def admission(a,n,step=1):
    require(set(a)=={"scope","attempt","step","pins","packet_sha256","approval_sha256","packet","approval","host","disk_free_bytes"} and a["scope"]==SCOPE
        and type(a["attempt"]) is int and a["attempt"]==n and type(a["step"]) is int and a["step"]==step
        and x.v1.host_gate(a["host"],a["disk_free_bytes"],True),"admission")
    pins_ok(n,a["pins"],step);require(raw.hash_ok(a["approval_sha256"]),"approval_pin")
    pkt=a["packet"]
    require(type(pkt["attempt"]) is int and pkt["attempt"]==n and type(pkt["step"]) is int and pkt["step"]==step
        and equal(pkt["pins"],a["pins"]),"admission_packet_binding")
    validate_approval(a["approval"],pkt,a["packet_sha256"])


def child(n,parent,ah,step=1):
    require(sys.platform=="linux" and str(ROOT)==raw.FIXED_ROOT,"linux_required");folder=output(n,step);raw.checked(folder,True)
    a=read(folder/"admission.json",ah);c=dict(FLAGS,scope=SCOPE,attempt=n,step=step,admission_sha256=ah,complete=False,processes={},db_chain={})
    try:
        require({z.name for z in folder.iterdir()}<={"admission.json","outer-stdout.bin","outer-stderr.bin"},"exclusive_child")
        admission(a,n,step);c.update(namespace=raw.old.namespace(parent),route_probe=raw.old.route_probe());o.validate_network(c)
        o.sample(folder,c,"prerequisites",ram=3*o.GIB,disk=4*o.GIB);pkt,ap=inputs(n,a["pins"],a["packet_sha256"],a["approval_sha256"],step)
        require(equal(pkt,a["packet"]) and equal(ap,a["approval"]),"admitted_inputs")
        base=base_db(n,step);o.sample(folder,c,"copy",ram=3*o.GIB,disk=2*base.stat().st_size+1024**3)
        u.ck.copy_checkpoint(base,folder/"initial.sqlite",pkt["base_db_sha256"]);u.ck.copy_checkpoint(folder/"initial.sqlite",folder/"candidate.sqlite",pkt["base_db_sha256"])
        env=o.env_for(folder);cmd=commands(folder,pkt);before=pkt["base_db_sha256"]
        for stage in STAGES:
            o.sample(folder,c,stage,ram=3*o.GIB);execution_inputs(folder,pkt,before)
            if stage=="mutation":
                p3,ap3=inputs(n,a["pins"],a["packet_sha256"],a["approval_sha256"],step)
                require(equal(p3,pkt) and equal(ap3,ap),"approval_changed_before_mutation")
                execution_inputs(folder,pkt,before)
                require(equal(read_canonical(review_dir(n,step)/"packet.json",a["packet_sha256"]),pkt) and equal(read_canonical(approval_path(n,step),a["approval_sha256"]),ap),"approval_withdrawn")
                current_state(folder/"candidate.sqlite",pkt["current"],pkt["history_prefix"])
            d=folder/stage;d.mkdir();c["processes"][stage]=raw._capture(d,"baseline",cmd[stage],env,ROOT,30,native=True)
            out=raw.raw_file(d/"baseline-stdout.bin");err=raw.raw_file(d/"baseline-stderr.bin");w.process_receipt(c["processes"][stage],cmd[stage],out,err,30)
            after=x.db_hash(folder/"candidate.sqlite");require((after!=before)==(stage=="mutation"),"mutation_scope")
            c["db_chain"][stage]=dict(before=before,after=after);before=after
            check_cli(stage,out,pkt,state(folder/"initial.sqlite",folder/"candidate.sqlite",pkt))
        o.sample(folder,c,"post",ram=3*o.GIB);p2,ap2=inputs(n,a["pins"],a["packet_sha256"],a["approval_sha256"],step)
        require(equal(p2,pkt) and equal(ap2,ap) and equal(raw.old.namespace(parent),c["namespace"]) and equal(raw.old.route_probe(),c["route_probe"]),"post_inputs_changed")
        c["db_sha256"]=before;validate_core(folder,c,pkt);read(folder/"admission.json",ah);c["complete"]=True
    except Exception as exc:c.update(complete=False,failure=type(exc).__name__)
    ch=write(folder/"child.json",c);print(json.dumps(dict(child_sha256=ch,complete=c["complete"]),sort_keys=True));return 0 if c["complete"] else 2


def outer_command(n,ah,step=1):return ["wsl.exe","-d","Ubuntu","--","bash",raw.FIXED_ROOT+"/tools/product_user_lifecycle_v2.sh",str(n),str(step),ah]


def validate(folder,h,n,p,pp,ap,step=1):
    pins_ok(n,p,step);require(folder==output(n,step),"lifecycle_output_path");raw.checked(folder,True)
    require(set(h)==set(FLAGS)|{"scope","attempt","step","pins","packet_sha256","approval_sha256","complete","quarantined","admission_sha256","child_sha256","outer_process","post_host","post_disk_free_bytes","candidate_db_sha256"}
        and h["scope"]==SCOPE and type(h["attempt"]) is int and h["attempt"]==n and type(h["step"]) is int and h["step"]==step and equal(h["pins"],p) and h["packet_sha256"]==pp and h["approval_sha256"]==ap
        and h["complete"] is True and h["quarantined"] is False and x.v1.host_gate(h["post_host"],h["post_disk_free_bytes"]),"host_success")
    w.v.s.strict_flags(h,FLAGS);a=read(folder/"admission.json",h["admission_sha256"]);admission(a,n,step)
    require(equal(a["pins"],p) and a["packet_sha256"]==pp and a["approval_sha256"]==ap,"host_admission")
    c=read(folder/"child.json",h["child_sha256"])
    require(set(c)==set(FLAGS)|{"scope","attempt","step","admission_sha256","complete","processes","db_chain","namespace","route_probe","wsl_stages","db_sha256"} and c["scope"]==SCOPE
        and type(c["attempt"]) is int and c["attempt"]==n and type(c["step"]) is int and c["step"]==step and c["complete"] is True and c["admission_sha256"]==h["admission_sha256"],"child_success")
    w.v.s.strict_flags(c,FLAGS);o.validate_network(c);o.validate_stages(c,("prerequisites","copy",*STAGES,"post"),3*o.GIB)
    out=raw.raw_file(folder/"outer-stdout.bin");err=raw.raw_file(folder/"outer-stderr.bin");w.process_receipt(h["outer_process"],outer_command(n,h["admission_sha256"],step),out,err,980)
    require(out==c["namespace"]["parent_namespace"].encode("ascii")+b"\n"+w.v.u.canonical(dict(child_sha256=h["child_sha256"],complete=True)),"outer_binding")
    pkt,approved=inputs(n,p,pp,ap,step);require(equal(pkt,a["packet"]) and equal(approved,a["approval"]),"admitted_inputs")
    names={"admission.json","child.json","outer-stdout.bin","outer-stderr.bin","initial.sqlite","candidate.sqlite","home","tmp",*STAGES}
    require({z.name for z in folder.iterdir()} in (names,names|{"evidence.json"}),"output_census")
    for d in ("home","tmp"):raw.checked(folder/d,True)
    require(c["wsl_stages"]["prerequisites"]["disk_free_bytes"]>=4*o.GIB,"initial_disk")
    require(c["wsl_stages"]["copy"]["disk_free_bytes"]>=2*(folder/"initial.sqlite").stat().st_size+1024**3,"copy_disk")
    pin=validate_core(folder,c,pkt);require(pin==h["candidate_db_sha256"],"final_pin")
    read(folder/"admission.json",h["admission_sha256"]);read(folder/"child.json",h["child_sha256"]);read(review_dir(n,step)/"packet.json",pp);read(approval_path(n,step),ap)
    read(x.output(n)/"evidence.json",p["adoption_evidence_sha256"]);read(x.review_dir(n)/"packet.json",p["adoption_packet_sha256"]);read(x.approval_path(n),p["adoption_approval_sha256"])
    if step==2:
        read(output(n,1)/"evidence.json",p["prior_lifecycle_evidence_sha256"])
        read(review_dir(n,1)/"packet.json",p["prior_lifecycle_packet_sha256"])
        read(approval_path(n,1),p["prior_lifecycle_approval_sha256"])
    raw.raw_file(folder/"outer-stdout.bin",expected=raw.sha(out));raw.raw_file(folder/"outer-stderr.bin",expected=raw.sha(err))
    require({z.name for z in folder.iterdir()} in (names,names|{"evidence.json"}),"post_census")
    return dict(FLAGS,local_lifecycle_verified=True,dismissed_existing_ids=pkt["dismissed_existing_ids"],existing_candidates=pkt["existing_candidates"],operation=pkt["operation"],revision=step+1,candidate_db_sha256=pin,approval_status="approved_local_only" if pkt["operation"]=="edit" else "revoked")


def inspect(n,p,operation,new,step=1):
    require(os.name=="nt","windows_host");pins_ok(n,p,step);x.gate(ROOT);pkt=packet(n,p,operation,new,step)
    BASE.mkdir(exist_ok=True);raw.checked(BASE,True);folder=review_dir(n,step);folder.mkdir();pin=write(folder/"packet.json",pkt)
    print(json.dumps(dict(packet_sha256=pin,approval_required=True)));return 0


def host(n,p,pp,ap,step=1):
    require(os.name=="nt","windows_host");pins_ok(n,p,step);require(raw.hash_ok(pp) and raw.hash_ok(ap),"external_approval_required")
    raw.checked(BASE,True);folder=output(n,step);folder.mkdir();h=dict(FLAGS,scope=SCOPE,attempt=n,step=step,pins=p,packet_sha256=pp,approval_sha256=ap,complete=False,quarantined=True)
    try:
        g,disk=x.gate(folder);pkt,approved=inputs(n,p,pp,ap,step)
        a=dict(scope=SCOPE,attempt=n,step=step,pins=p,packet_sha256=pp,approval_sha256=ap,packet=pkt,approval=approved,host=g,disk_free_bytes=disk)
        admission(a,n,step)
        ah=write(folder/"admission.json",a);h["admission_sha256"]=ah;h["outer_process"]=raw._capture(folder,"outer",outer_command(n,ah,step),None,ROOT,980);raw.success_process(h["outer_process"])
        g,disk=x.gate(folder);h.update(post_host=g,post_disk_free_bytes=disk);ch=raw.raw_file(folder/"child.json")
        h.update(child_sha256=raw.sha(ch),candidate_db_sha256=raw.ls.strict_json(ch)["db_sha256"],complete=True,quarantined=False);validate(folder,h,n,p,pp,ap,step)
    except Exception as exc:h.update(complete=False,quarantined=True,failure=type(exc).__name__)
    pin=write(folder/"evidence.json",h);print(json.dumps(dict(complete=h["complete"],evidence_sha256=pin,auto_published=False)));return 0 if h["complete"] else 2


def verify_completed(n,p,pp,ap,evidence_pin,step=1):
    require(os.name=="nt" and raw.hash_ok(evidence_pin),"external_lifecycle_evidence");pins_ok(n,p,step);x.gate(ROOT)
    folder=output(n,step);h=read(folder/"evidence.json",evidence_pin);result=validate(folder,h,n,p,pp,ap,step);read(folder/"evidence.json",evidence_pin);return dict(result,evidence_sha256=evidence_pin)


class Tests(unittest.TestCase):
    def test_public_source_map(self):
        src=sources()
        self.assertEqual(src["product_user_adoption_v2.py"],ADOPTION_FIXED["product_user_adoption_v2.py"])
        self.assertEqual(src["product_native_user_lifecycle.py"],LEGACY_FIXED)

    def fixture(self,operation):
        cur=dict(sense_id="local-1",revision=1,action="approved",word="melbau",definition="青い言語",evidence=legacy.x.proof(dict(word="melbau",components=["melbi","bangu"],rafsi=["mel","bau"],score=100)))
        return dict(scope=SCOPE,attempt=1,step=1,dismissed_existing_ids=["existing-1"],existing_candidates=[dict(candidate_id="existing-1",row=dict(word="blanu",gloss="青い"))],pins={k:"a"*64 for k in PINS},base_db_sha256="b"*64,operation=operation,new_definition="赤い文" if operation=="edit" else None,current=cur,history_prefix=[cur],row_id=2)

    def test_approval(self):
        pkt=self.fixture("edit");pin="c"*64;ap=approval_fields(pkt,pin);self.assertEqual(validate_approval(ap,pkt,pin),ap)
        for bad in (dict(ap,scope=legacy.SCOPE),dict(ap,confirm_local_lifecycle=1),dict(ap,attempt=True),dict(ap,new_definition="different"),dict(ap,current=dict(pkt["current"],revision=True)),dict(ap,prior_evidence_sha256="0"*64)):
            with self.assertRaises(ValueError):validate_approval(bad,pkt,pin)
        with self.assertRaises(ValueError):check_operation("edit",pkt["current"]["definition"],pkt["current"])
        with self.assertRaises(ValueError):check_operation("revoke","x",pkt["current"])

    def test_state(self):
        import shutil
        for op in ("edit","revoke"):
            pkt=self.fixture(op);cur=pkt["current"];rev=next_revision(pkt);ev=json.dumps(cur["evidence"])
            with tempfile.TemporaryDirectory() as tmp:
                base=Path(tmp)/"base.sqlite";after=Path(tmp)/"after.sqlite"
                with closing(sqlite3.connect(base)) as c:
                    c.executescript("PRAGMA user_version=1;CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id,sense_id,word,language,kind,gloss,approved);CREATE TABLE snapshots(sha256,row_count,manifest);CREATE TABLE snapshot_senses(sha256,sense_row);CREATE TABLE approval_evidence(sense_row,evidence);CREATE TABLE approval_history(sense_id,revision,action,word,definition,evidence);CREATE VIRTUAL TABLE search_fts USING fts5(tokens);INSERT INTO senses VALUES(1,'fixture','base','blanu','ja','gismu','青い',0);INSERT INTO snapshots VALUES('x',1,'{}');INSERT INTO snapshot_senses VALUES('x',1);INSERT INTO search_fts(rowid,tokens) VALUES(1,'blanu 青 い');")
                    c.execute("INSERT INTO senses VALUES(2,'approved',? ,? ,'und','lujvo',?,1)",(cur["sense_id"],cur["word"],cur["definition"]));c.execute("INSERT INTO approval_evidence VALUES(2,?)",(ev,));c.execute("INSERT INTO approval_history VALUES(?,1,'approved',?,?,?)",(cur["sense_id"],cur["word"],cur["definition"],ev));c.execute("INSERT INTO search_fts(rowid,tokens) VALUES(2,'melbau 青 い 言 語')");c.commit()
                shutil.copyfile(base,after)
                with closing(sqlite3.connect(after)) as c:
                    c.execute("INSERT INTO approval_history VALUES(?,2,?,?,?,?)",(rev["sense_id"],rev["action"],rev["word"],rev["definition"],ev));c.execute("DELETE FROM search_fts WHERE rowid=2")
                    if op=="edit":c.execute("UPDATE senses SET gloss=? WHERE id=2",(rev["definition"],));c.execute("INSERT INTO search_fts(rowid,tokens) VALUES(2,'melbau 赤 い 文')")
                    else:c.execute("DELETE FROM approval_evidence WHERE sense_row=2");c.execute("DELETE FROM senses WHERE id=2")
                    c.commit()
                z=state(base,after,pkt);self.assertEqual(z["history"],[cur,rev]);check_cli("lookup",raw.wire(z["lookup"]),pkt,z);check_cli("history",raw.wire(dict(history=z["history"])),pkt,z)
                check_cli("export",raw.wire(dict(scope="local_approved_only",entries=z["exports"])),pkt,z)
                with self.assertRaises(ValueError):check_cli("history",raw.wire(dict(history=[rev])),pkt,z)
                with closing(sqlite3.connect(after)) as c:c.execute("UPDATE senses SET gloss='tampered' WHERE id=1");c.commit()
                with self.assertRaisesRegex(ValueError,"unchanged_senses"):state(base,after,pkt)

    def test_boundary(self):
        pkt=self.fixture("revoke");p=pkt["pins"]
        with tempfile.TemporaryDirectory() as tmp,patch(__name__+".BASE",Path(tmp).resolve()):
            review_dir(1).mkdir();pp=write(review_dir(1)/"packet.json",pkt);ap=approval_fields(pkt,pp);ah=write(approval_path(1),ap)
            with patch(__name__+".packet",return_value=pkt) as bound:
                self.assertEqual(inputs(1,p,pp,ah),(pkt,ap))
                with self.assertRaises(ValueError):inputs(1,p,pp,"0"*64)
                self.assertEqual(bound.call_count,1)
            with patch(__name__+".packet",return_value=dict(pkt,base_db_sha256="0"*64)):
                with self.assertRaisesRegex(ValueError,"stale_lifecycle_packet"):inputs(1,p,pp,ah)

    def test_host_child_and_withdrawal(self):
        # Public fixture only. Mock upstream acceptance, resource observations,
        # and native subprocess boundary; exercise actual host/child validator,
        # exclusive byte copies, SQLite delta and evidence/stream binding.
        from contextlib import ExitStack,redirect_stdout
        from types import SimpleNamespace
        import io
        for operation,withdraw in (("edit",False),("revoke",False),("edit",True)):
            with tempfile.TemporaryDirectory() as tmp,ExitStack() as st:
                root=Path(tmp).resolve();home=root/".local-user-lifecycle-v2";home.mkdir()
                prior=root/".local-user-query-adoption/adoption-v1";prior.mkdir(parents=True);base=prior/"candidate.sqlite"
                pkt=self.fixture(operation);cur=pkt["current"];rev=next_revision(pkt);ev=json.dumps(cur["evidence"])
                with closing(sqlite3.connect(base)) as c:
                    c.executescript("PRAGMA user_version=1;CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id,sense_id,word,language,kind,gloss,approved);CREATE TABLE snapshots(sha256,row_count,manifest);CREATE TABLE snapshot_senses(sha256,sense_row);CREATE TABLE approval_evidence(sense_row,evidence);CREATE TABLE approval_history(sense_id,revision,action,word,definition,evidence);CREATE VIRTUAL TABLE search_fts USING fts5(tokens);INSERT INTO senses VALUES(1,'fixture','base','blanu','ja','gismu','青い',0);INSERT INTO snapshots VALUES('x',1,'{}');INSERT INTO snapshot_senses VALUES('x',1);INSERT INTO search_fts(rowid,tokens) VALUES(1,'blanu 青 い');")
                    c.execute("INSERT INTO senses VALUES(2,'approved',?,?,'und','lujvo',?,1)",(cur["sense_id"],cur["word"],cur["definition"]));c.execute("INSERT INTO approval_evidence VALUES(2,?)",(ev,));c.execute("INSERT INTO approval_history VALUES(?,1,'approved',?,?,?)",(cur["sense_id"],cur["word"],cur["definition"],ev));c.execute("INSERT INTO search_fts(rowid,tokens) VALUES(2,'melbau 青 い 言 語')");c.commit()
                bp=x.db_hash(base);p=pkt["pins"];xr=prior.parent/"review-v1";xr.mkdir();xa=prior.parent/"approval-v1.json"
                p.update(adoption_evidence_sha256=write(prior/"evidence.json",{"public_fixture":True}),adoption_packet_sha256=write(xr/"packet.json",{"public_fixture":True}),adoption_approval_sha256=write(xa,{"public_fixture":True}))
                source={"public_fixture":"a"*64};pkt.update(scope=SCOPE,sources=source,base_db_sha256=bp,product_elf_sha256="b"*64)
                st.enter_context(patch(__name__+".ROOT",root));st.enter_context(patch(__name__+".BASE",home));st.enter_context(patch(__name__+".os",SimpleNamespace(name="nt")))
                st.enter_context(patch.object(raw,"ROOT",root));st.enter_context(patch.object(raw,"FIXED_ROOT",str(root)))
                st.enter_context(patch.object(x,"output",return_value=prior));st.enter_context(patch.object(x,"review_dir",return_value=xr));st.enter_context(patch.object(x,"approval_path",return_value=xa))
                st.enter_context(patch(__name__+".sources",return_value=source));real_packet=packet
                st.enter_context(patch(__name__+".packet",side_effect=lambda n,p,op,new,step=1:pkt if step==1 else real_packet(n,p,op,new,step)))
                st.enter_context(patch.object(b,"safe_under",return_value=root/"synthetic-elf"));st.enter_context(patch.object(b,"elf_identity",return_value="b"*64))
                st.enter_context(patch.object(x.shutil,"disk_usage",return_value=SimpleNamespace(free=10*o.GIB)))
                gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=3*o.GIB,gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
                st.enter_context(patch.object(x,"gate",return_value=(gate,10*o.GIB)))
                net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
                st.enter_context(patch.object(raw.old,"namespace",return_value=net));st.enter_context(patch.object(raw.old,"route_probe",return_value=dict(ipv4=101,ipv6=99)))
                resources=dict(cpu_percent=20,available_ram_bytes=3*o.GIB,disk_free_bytes=10*o.GIB)
                review_dir(1).mkdir();pp=write(review_dir(1)/"packet.json",pkt);ap=write(approval_path(1),approval_fields(pkt,pp))
                def sample(folder,report,stage,**kw):
                    report.setdefault("wsl_stages",{})[stage]=resources
                    if withdraw and stage=="mutation":approval_path(1).write_bytes(b"withdrawn")
                st.enter_context(patch.object(o,"sample",side_effect=sample));executed=[]
                second=None
                def capture(folder,stage,cmd,env,cwd,seconds,**kw):
                    code=0
                    if stage=="outer":
                        with patch(__name__+".sys",SimpleNamespace(platform="linux")),redirect_stdout(io.StringIO()) as emitted:code=child(1,"net:[1]",cmd[-1],int(cmd[-2]))
                        out=b"net:[1]\n"+emitted.getvalue().encode("ascii")
                    else:
                        kind=folder.name;executed.append(kind);db=folder.parent/"candidate.sqlite"
                        active=pkt if folder.parent==output(1,1) else second
                        r2=next_revision(active);op=active["operation"]
                        if kind=="mutation":
                            with closing(sqlite3.connect(db)) as c:
                                c.execute("INSERT INTO approval_history VALUES(?,?,?,?,?,?)",(r2["sense_id"],r2["revision"],r2["action"],r2["word"],r2["definition"],ev));c.execute("DELETE FROM search_fts WHERE rowid=2")
                                if op=="edit":c.execute("UPDATE senses SET gloss=? WHERE id=2",(r2["definition"],));c.execute("INSERT INTO search_fts(rowid,tokens) VALUES(2,'melbau 赤 い 文')")
                                else:c.execute("DELETE FROM approval_evidence WHERE sense_row=2");c.execute("DELETE FROM senses WHERE id=2")
                                c.commit()
                            out=raw.wire(dict(revision=r2["revision"],sense_id=r2["sense_id"],semantic_status="unknown",place_status="unknown") if op=="edit" else dict(revision=r2["revision"],sense_id=r2["sense_id"],approval_status="revoked"))
                        else:
                            expected=state(base_db(1,active["step"]),db,active)
                            out=raw.wire(expected["lookup"] if kind=="lookup" else dict(history=expected["history"]) if kind=="history" else dict(scope="local_approved_only",entries=expected["exports"]))
                    raw.write_new(folder/(stage+"-stdout.bin"),out);raw.write_new(folder/(stage+"-stderr.bin"),b"")
                    return dict(exit_code=code,elapsed_seconds=.1,timeout=False,overflow=False,complete=True,command_sha256=raw.sha(raw.wire(cmd)),streams=dict(stdout=raw.identity(out),stderr=raw.identity(b"")))
                st.enter_context(patch.object(raw,"_capture",side_effect=capture))
                with redirect_stdout(io.StringIO()):code=host(1,p,pp,ap)
                evidence=output(1)/"evidence.json";h=raw.ls.strict_json(raw.raw_file(evidence));self.assertEqual(x.db_hash(base),bp)
                if withdraw:
                    self.assertEqual(code,2);self.assertTrue(h["quarantined"]);self.assertEqual(executed,[]);self.assertEqual(x.db_hash(output(1)/"candidate.sqlite"),bp)
                else:
                    self.assertEqual(code,0,h);self.assertEqual(executed,list(STAGES));pin=raw.sha(raw.raw_file(evidence))
                    self.assertTrue(verify_completed(1,p,pp,ap,pin)["local_lifecycle_verified"])
                    p2=dict(p,prior_lifecycle_packet_sha256=pp,prior_lifecycle_approval_sha256=ap,prior_lifecycle_evidence_sha256=pin)
                    if operation=="edit":
                        second=real_packet(1,p2,"revoke",None,2)
                        self.assertEqual(second["history_prefix"],[cur,rev])
                        review_dir(1,2).mkdir();pp2=write(review_dir(1,2)/"packet.json",second)
                        ap2=write(approval_path(1,2),approval_fields(second,pp2))
                        with self.assertRaises(ValueError):inputs(1,p2,pp2,ap,2)
                        with redirect_stdout(io.StringIO()):self.assertEqual(host(1,p2,pp2,ap2,2),0)
                        ep2=raw.sha(raw.raw_file(output(1,2)/"evidence.json"))
                        result=verify_completed(1,p2,pp2,ap2,ep2,2)
                        self.assertEqual((result["revision"],result["operation"]),(3,"revoke"))
                        self.assertEqual(executed,list(STAGES)*2)
                        self.assertEqual(x.db_hash(base),bp)
                        self.assertEqual(x.db_hash(output(1,1)/"candidate.sqlite"),second["base_db_sha256"])
                    else:
                        with self.assertRaisesRegex(ValueError,"accepted_edit_required"):real_packet(1,p2,"revoke",None,2)
                    file=output(1)/"history/baseline-stdout.bin";file.write_bytes(file.read_bytes()+b"x")
                    with self.assertRaises(ValueError):verify_completed(1,p,pp,ap,pin)
                    if operation=="edit":
                        with self.assertRaises(ValueError):verify_completed(1,p2,pp2,ap2,ep2,2)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__);g=parser.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--inspect",action="store_true");g.add_argument("--apply",action="store_true");g.add_argument("--child",nargs=4)
    parser.add_argument("--attempt",type=int);parser.add_argument("--step",type=int,choices=[1,2],default=1);parser.add_argument("--operation",choices=["edit","revoke"]);parser.add_argument("--new-definition");parser.add_argument("--packet-sha256");parser.add_argument("--approval-sha256")
    for k in sorted(PINS|PREDECESSOR):parser.add_argument("--"+k.replace("_","-"))
    a=parser.parse_args()
    if a.self_test:raise SystemExit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.child:raise SystemExit(child(int(a.child[0]),a.child[2],a.child[3],int(a.child[1])))
    p={k:getattr(a,k) for k in pin_fields(a.step)}
    require(a.step==2 or all(getattr(a,k) is None for k in PREDECESSOR),"unexpected_predecessor_pins")
    if a.inspect:
        require(a.packet_sha256 is None and a.approval_sha256 is None,"inspect_no_approval")
        raise SystemExit(inspect(a.attempt,p,a.operation,a.new_definition,a.step))
    require(a.operation is None and a.new_definition is None,"apply_uses_only_reviewed_operation")
    raise SystemExit(host(a.attempt,p,a.packet_sha256,a.approval_sha256,a.step))

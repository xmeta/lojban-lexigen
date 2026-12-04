"""U: independently replay approval database checkpoints, not just a hash chain.

Public tests use temporary synthetic SQLite. Operational inputs remain local;
callers must meet resource admission before copying or verifying real DBs.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import unittest

import product_workflow_admission as t

s=t.s
b=t.b
require=s.require
CAP=512*2**20
CHECKPOINTS=("initial","approve","edit")
NAMES=("a8m_fresh","a8m_replay","a8m_invalid","a25m_fresh","a25m_replay","a25m_invalid",
       "before_export","compose","decompose","no_flag","approve","lookup_approved","stale_edit",
       "edit","lookup_edited","stale_revoke","revoke","lookup_revoked","history","retired_reuse","final_export")


def no_sidecars(db):
    require(all(not os.path.lexists(str(db)+suffix) for suffix in ("-wal","-shm","-journal")),"sqlite_sidecar")


def copy_checkpoint(db,destination,expected):
    """Copy closed DB bytes exactly; never migrate, checkpoint WAL or write source."""
    b.checked(db);b.checked(destination.parent,True);no_sidecars(db)
    size=db.stat().st_size
    require(0<size<=CAP and shutil.disk_usage(destination.parent).free>=size+1024**3,"checkpoint_disk")
    require(b.digest(db,CAP)==expected,"checkpoint_source_pin")
    with db.open("rb") as src,destination.open("xb") as dst:
        left=size
        while left:
            chunk=src.read(min(left,2**20));require(bool(chunk),"checkpoint_short_read")
            dst.write(chunk);left-=len(chunk)
        require(not src.read(1),"checkpoint_growth")
        dst.flush();os.fsync(dst.fileno())
    no_sidecars(db)
    require(b.digest(destination,CAP)==b.digest(db,CAP)==expected,"checkpoint_copy_pin")


def rows_equal(db,table,cols,where=""):
    # All SQL fragments are fixed by this module, never supplied by data.
    a="SELECT "+cols+" FROM main."+table+where
    z="SELECT "+cols+" FROM prior."+table
    require(db.execute("SELECT count(*) FROM ("+a+")").fetchone()==db.execute("SELECT count(*) FROM ("+z+")").fetchone(),"base_count")
    require(db.execute(a+" EXCEPT "+z+" LIMIT 1").fetchone() is None and
            db.execute(z+" EXCEPT "+a+" LIMIT 1").fetchone() is None,"base_state")


def state(db_path,reference,c,history,revision,retired_id=None):
    """Check a real checkpoint against the imported base and expected history.

    The S fixture is restricted to ASCII word/definitions; no independent
    general Unicode tokenizer or semantic correctness claim is made.
    """
    require(type(revision) is int and 0<=revision<=3,"revision")
    require(len(history)==3,"history_census")
    require(all(isinstance(c[k],str) and c[k].isascii() for k in ("word","definition","edited","rid")),"fixture_scope")
    for p in (db_path,reference):b.checked(p);no_sidecars(p)
    ident=None
    with closing(sqlite3.connect(db_path.resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        db.execute("ATTACH DATABASE ? AS prior",(reference.resolve().as_uri()+"?mode=ro&immutable=1",))
        db.execute("PRAGMA query_only=ON")
        require(db.execute("PRAGMA quick_check").fetchall()==[("ok",)],"checkpoint_integrity")
        live=revision in (1,2)
        rows_equal(db,"senses","id,source_id,sense_id,word,language,kind,gloss,approved"," WHERE source_id<>'approved' AND approved=0")
        rows_equal(db,"snapshots","sha256,row_count,manifest")
        rows_equal(db,"snapshot_senses","sha256,sense_row")
        rows_equal(db,"search_fts","rowid,tokens"," WHERE rowid IN (SELECT id FROM main.senses WHERE source_id<>'approved' AND approved=0)")
        actual=db.execute("SELECT id,source_id,sense_id,word,language,kind,gloss,approved FROM senses WHERE source_id='approved' OR approved<>0").fetchall()
        require(len(actual)==int(live),"live_census")
        evidence=db.execute("SELECT sense_row,evidence FROM approval_evidence").fetchall()
        require(len(evidence)==int(live),"evidence_census")
        base_count=db.execute("SELECT count(*) FROM prior.search_fts").fetchone()[0]
        require(db.execute("SELECT count(*) FROM main.search_fts").fetchone()==(base_count+int(live),),"fts_census")
        if live:
            row=actual[0];ident=row[0];definition=c["definition"] if revision==1 else c["edited"]
            require(row[1:]==("approved",c["rid"],c["word"],"und","lujvo",definition,1),"live_row")
            require(evidence[0][0]==ident and s.r.canonical(s.m.ls.strict_json(evidence[0][1]))==s.r.canonical(history[revision-1]["evidence"]),"live_evidence")
            tokens=re.findall(r"[a-z0-9]+",(c["word"]+" "+definition).lower())
            require(bool(tokens) and db.execute("SELECT tokens FROM search_fts WHERE rowid=?",(ident,)).fetchall()==[(" ".join(tokens),)],"live_fts_tokens")
            for token in set(tokens):
                require(db.execute("SELECT rowid FROM search_fts WHERE search_fts MATCH ? AND rowid=?",('"'+token+'"',ident)).fetchall()==[(ident,)],"live_fts_match")
            if revision==2:
                for token in set(re.findall(r"[a-z0-9]+",(c["word"]+" "+c["definition"]).lower()))-set(tokens):
                    require(db.execute("SELECT rowid FROM search_fts WHERE search_fts MATCH ? AND rowid=?",('"'+token+'"',ident)).fetchall()==[],"stale_fts_match")
        elif revision==3 and retired_id is not None:
            require(type(retired_id) is int and db.execute("SELECT id FROM senses WHERE id=?",(retired_id,)).fetchall()==[],"retired_row_reused")
            for token in set(re.findall(r"[a-z0-9]+",(c["word"]+" "+c["definition"]+" "+c["edited"]).lower())):
                require(db.execute("SELECT rowid FROM search_fts WHERE search_fts MATCH ? AND rowid=?",('"'+token+'"',retired_id)).fetchall()==[],"revoked_fts_match")
        raw=db.execute("SELECT sense_id,revision,action,word,definition,evidence FROM approval_history ORDER BY sense_id,revision").fetchall()
        actual_history=[dict(zip(("sense_id","revision","action","word","definition","evidence"),(*r[:5],s.m.ls.strict_json(r[5])))) for r in raw]
        require(s.r.canonical(actual_history)==s.r.canonical(history[:revision]),"checkpoint_history")
    return ident


def verify(folder,child,reference,c,report,history):
    """Recompute every checkpoint, bind the other 18 operations to unchanged bytes."""
    require(report["steps"]==list(NAMES),"step_census")
    b.checked(folder,True);b.checked(child,True);b.checked(reference)
    require({p.name for p in folder.iterdir()}=={name+".sqlite" for name in CHECKPOINTS},"checkpoint_census")
    pins={"initial":report["initial_db_sha256"]}
    before=pins["initial"]
    for name in NAMES:
        row=b.read_json(child/(name+".json"))
        require(row["db_before"]==before,"checkpoint_chain")
        if name in ("approve","edit","revoke"):
            require(row["db_after"]!=before,"missing_mutation");pins[name]=row["db_after"]
        else:require(row["db_after"]==before,"unexpected_mutation")
        before=row["db_after"]
    require(before==pins["revoke"]==report["final_db_sha256"],"checkpoint_final_chain")
    require(len(history)==3 and all(s.r.canonical(h["evidence"])==s.r.canonical(history[0]["evidence"]) for h in history),"immutable_approval_evidence")
    ref_pin=b.digest(reference,CAP);approved_id=None
    for revision,name in enumerate((*CHECKPOINTS,"revoke")):
        p=child/"fixture.sqlite" if name=="revoke" else folder/(name+".sqlite")
        require(b.digest(p,CAP)==pins[name],"checkpoint_hash")
        ident=state(p,reference,c,history,revision,approved_id)
        if revision==1:approved_id=ident
        if revision==2:require(ident==approved_id,"approval_row_changed")
        require(b.digest(p,CAP)==pins[name],"checkpoint_changed")
    require(b.digest(reference,CAP)==ref_pin,"reference_changed")
    return pins


def proof_binding(c,history,compose,decompose,approval,lookups,source_hashes):
    """Tie the retained approval evidence to the actual CLI morphology proof.

    No independent linguistic certification is implied by agreement.
    """
    proof=history[0]["evidence"]
    require(set(proof)=={"candidate","gismu_sha256","rafsi_sha256","morphology_scope","semantic_status","place_status"} and
            proof["semantic_status"]==proof["place_status"]=="unknown" and proof["morphology_scope"]=="cll-4.11-4.12/gismu-only/2-6/v1" and
            (proof["gismu_sha256"],proof["rafsi_sha256"])==source_hashes,"approval_proof_scope")
    candidate=proof["candidate"]
    require(set(candidate)=={"word","components","rafsi","score"} and candidate["word"]==c["word"] and candidate["components"]==c["roots"] and
            type(candidate["score"]) is int and len(candidate["rafsi"])==len(c["roots"]) and
            all(type(x) is str and bool(x) for x in candidate["rafsi"]),"approval_candidate")
    same=lambda a,b:s.r.canonical(a)==s.r.canonical(b)
    require(same(decompose["candidates"],[candidate]) and any(same(x,candidate) for x in compose["candidates"]) and
            same(approval["evidence"],proof),"approval_morphology_binding")
    for value in lookups:
        row=value["candidates"][0];prov=value["provenance"][0]
        require((row["source_id"],row["sense_id"],row["word"])==("approved",c["rid"],c["word"]) and
                (prov["source_id"],prov["sense_id"])==("approved",c["rid"]) and same(prov["approval"],proof),"approval_lookup_provenance")


class Tests(unittest.TestCase):
    def test_proof_binding(self):
        c=dict(rid="fixture",word="melnau",roots=["melbi","nanmu"])
        candidate=dict(word=c["word"],components=c["roots"],rafsi=["mel","nau"],score=1)
        proof=dict(candidate=candidate,gismu_sha256="a"*64,rafsi_sha256="b"*64,
                   morphology_scope="cll-4.11-4.12/gismu-only/2-6/v1",semantic_status="unknown",place_status="unknown")
        value=dict(candidates=[dict(source_id="approved",sense_id=c["rid"],word=c["word"])],
                   provenance=[dict(source_id="approved",sense_id=c["rid"],approval=proof)])
        args=([dict(evidence=proof)],dict(candidates=[candidate]),dict(candidates=[candidate]),dict(evidence=proof),[value,value],("a"*64,"b"*64))
        proof_binding(c,*args)
        with self.assertRaisesRegex(ValueError,"approval_proof_scope"):proof_binding(c,*args[:-1],("c"*64,"b"*64))
        bad=dict(value,provenance=[dict(source_id="approved",sense_id="other",approval=proof)])
        with self.assertRaisesRegex(ValueError,"approval_lookup_provenance"):proof_binding(c,*args[:4],[bad,value],args[-1])
    def test_checkpoint_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);p=d/"source.sqlite";p.write_bytes(b"synthetic")
            pin=b.digest(p,CAP);q=d/"copy.sqlite"
            copy_checkpoint(p,q,pin);self.assertEqual(q.read_bytes(),p.read_bytes())
            with self.assertRaises(OSError):copy_checkpoint(p,q,pin)
            (d/"source.sqlite-wal").touch()
            with self.assertRaisesRegex(ValueError,"sqlite_sidecar"):copy_checkpoint(p,d/"other.sqlite",pin)

    def test_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);p=d/"base.sqlite";q=d/"live.sqlite"
            with closing(sqlite3.connect(p)) as db:
                db.executescript("CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id,sense_id,word,language,kind,gloss,approved);"
                    "CREATE TABLE snapshots(sha256,row_count,manifest);CREATE TABLE snapshot_senses(sha256,sense_row);"
                    "CREATE VIRTUAL TABLE search_fts USING fts5(tokens);CREATE TABLE approval_evidence(sense_row,evidence);"
                    "CREATE TABLE approval_history(sense_id,revision,action,word,definition,evidence);"
                    "INSERT INTO senses VALUES(1,'base','a','gismu','ja','gismu','base',0);"
                    "INSERT INTO search_fts(rowid,tokens) VALUES(1,'gismu base');"
                    "INSERT INTO snapshots VALUES('h',1,'m');INSERT INTO snapshot_senses VALUES('h',1);");db.commit()
            c=dict(rid="fixture",word="melbiword",definition="old fixture",edited="new fixture")
            history=[dict(sense_id=c["rid"],revision=i,action=a,word=c["word"],definition=v,evidence={"synthetic":True}) for i,a,v in ((1,"approved",c["definition"]),(2,"edited",c["edited"]),(3,"revoked",c["edited"]))]
            shutil.copyfile(p,q);state(q,p,c,history,0)
            with closing(sqlite3.connect(q)) as db:
                for i,h in enumerate(history,1):
                    ev=json.dumps(h["evidence"])
                    db.execute("INSERT INTO approval_history VALUES(?,?,?,?,?,?)",(h["sense_id"],i,h["action"],h["word"],h["definition"],ev))
                    if i==1:
                        db.execute("INSERT INTO senses VALUES(2,'approved',?,?,'und','lujvo',?,1)",(c["rid"],c["word"],c["definition"]))
                        db.execute("INSERT INTO approval_evidence VALUES(2,?)",(ev,))
                    elif i==2:db.execute("UPDATE senses SET gloss=? WHERE id=2",(c["edited"],))
                    else:
                        db.execute("DELETE FROM senses WHERE id=2");db.execute("DELETE FROM approval_evidence")
                    db.execute("DELETE FROM search_fts WHERE rowid=2")
                    if i<3:db.execute("INSERT INTO search_fts(rowid,tokens) VALUES(2,?)",(c["word"]+" "+h["definition"],))
                    db.commit();state(q,p,c,history,i)
                    if i==2:
                        db.execute("UPDATE search_fts SET tokens='stale' WHERE rowid=2");db.commit()
                        with self.assertRaisesRegex(ValueError,"live_fts_tokens"):state(q,p,c,history,i)
                        db.execute("UPDATE search_fts SET tokens=? WHERE rowid=2",(c["word"]+" "+h["definition"],));db.commit()
                db.execute("UPDATE snapshots SET manifest='tampered'");db.commit()
                with self.assertRaisesRegex(ValueError,"base_state"):state(q,p,c,history,3)


if __name__=="__main__":unittest.main()

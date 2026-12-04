"""T: public full S workflow/replay regression. No historical inputs or Q ELF."""
import copy
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath, PurePosixPath
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch

import product_workflow_replay as s
import product_workflow_admission as t

NAMES=("a8m_fresh","a8m_replay","a8m_invalid","a25m_fresh","a25m_replay","a25m_invalid",
       "before_export","compose","decompose","no_flag","approve","lookup_approved","stale_edit",
       "edit","lookup_edited","stale_revoke","revoke","lookup_revoked","history","retired_reuse","final_export")
REJECT={"no_flag","stale_edit","stale_revoke","retired_reuse"}
MUTATE={"approve","edit","revoke"}
RES=dict(cpu_percent=1.0,available_ram_bytes=4*1024**3,disk_free_bytes=2*1024**3)


def request(tag):
    # Ordered Rust Request v1 and Row fields, independently hashed.
    req=dict(schema_version=1,query="public synthetic concept",hints=[],corpus_sha256="a"*64,
             provenance_sha256="b"*64,retrieval="hybrid",
             existing=[dict(id="s0",row=dict(source_id="synthetic",sense_id=tag,
                 word="synthetic word",language="jbo",kind="gismu",gloss="synthetic gloss"))],
             roots=[])
    return dict(request=req,request_sha256=hashlib.sha256(json.dumps(req,ensure_ascii=False,
                separators=(",",":")).encode()).hexdigest(),index_status="validated_index")


def semantic(req,status):
    result=dict(model_status=status,semantic_status="unknown",syntax_status="unknown",
                place_status="unknown",approval_status="unapproved",selected_existing=[],
                new_candidates=[],component_evidence=[],outcome="ambiguous")
    if status=="untrusted_decision_validated":
        result.update(model_requested_decision="existing",selected_existing=[dict(candidate_id="s0")])
    return dict(req,result=result)


def context():
    fresh=request("a")
    old=semantic(fresh,"untrusted_decision_validated")
    return dict(old=old,decision=dict(request_sha256=fresh["request_sha256"],
        selection=dict(decision="existing",existing_ids=["s0"],component_ids=[])),
        q=fresh["request"]["query"],roots=["synthetic-a","synthetic-b"],
        definition="synthetic old",edited="synthetic new",synthetic="synthetic input",
        rid="public-fixture",word="synthetic compound")


def setup_db(db):
    with closing(sqlite3.connect(db)) as conn:
        conn.executescript("CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id TEXT,sense_id TEXT,word TEXT,language TEXT,kind TEXT,gloss TEXT,approved INTEGER);"
            "CREATE TABLE snapshots(sha256 TEXT PRIMARY KEY,row_count INTEGER,manifest TEXT);"
            "CREATE TABLE snapshot_senses(sha256 TEXT,sense_row INTEGER,PRIMARY KEY(sha256,sense_row));"
            "CREATE VIRTUAL TABLE search_fts USING fts5(tokens);"
            "CREATE TABLE approval_evidence(sense_row INTEGER PRIMARY KEY,evidence TEXT);"
            "CREATE TABLE approval_history(sense_id TEXT,revision INTEGER,action TEXT,word TEXT,definition TEXT,evidence TEXT,PRIMARY KEY(sense_id,revision));")
        conn.executemany("INSERT INTO senses VALUES(?,?,?,?,?,?,?,?)",
            ((i+1,"synthetic",str(i),"base","jbo","gismu","fixture",0) for i in range(15685)))
        conn.execute("INSERT INTO snapshots VALUES('synthetic-snapshot',15685,'synthetic manifest')")
        conn.execute("INSERT INTO snapshot_senses SELECT 'synthetic-snapshot',id FROM senses")
        conn.execute("INSERT INTO search_fts(rowid,tokens) SELECT id,'base fixture' FROM senses")
        conn.commit()


def cli_fixture(name,db,c):
    """Synthetic CLI semantics, actual DB transitions and readbacks."""
    if name in REJECT:
        return 1,b"",b'{"error":"synthetic rejection"}'
    if name.startswith(("a8m_","a25m_")):
        req=request("a" if name.startswith("a8m_") else "b")
        status=("invalid_decision" if name.endswith("_invalid") else
                "untrusted_decision_validated" if name=="a8m_replay" else
                "missing_invalid_or_stale_decision")
        value=semantic(req,status)
    elif name in ("before_export","final_export"):
        with closing(sqlite3.connect(db)) as conn:
            value=dict(entries=[dict(sense_id=x[0]) for x in conn.execute("SELECT sense_id FROM senses WHERE approved=1")])
    elif name=="compose":
        value=dict(outcome="proposed",approval_status="unapproved",semantic_status="unknown",
                   candidates=[dict(word=c["word"])])
    elif name=="decompose":
        value=dict(candidates=[dict(components=c["roots"])])
    else:
        with closing(sqlite3.connect(db)) as conn:
            rid=c["rid"];word=c["word"]
            ev=json.dumps(dict(synthetic=True))
            if name=="approve":
                conn.execute("INSERT INTO senses VALUES(15686,'approved',?,?,'jbo','lujvo',?,1)",(rid,word,c["definition"]))
                conn.execute("INSERT INTO search_fts(rowid,tokens) VALUES(15686,?)",(word+" "+c["definition"],))
                conn.execute("INSERT INTO approval_evidence VALUES(15686,?)",(ev,))
                conn.execute("INSERT INTO approval_history VALUES(?,1,'approved',?,?,?)",(rid,word,c["definition"],ev))
                value=dict(approval_status="approved_local_only",semantic_status="unknown",sense_id=rid)
            elif name=="edit":
                conn.execute("UPDATE senses SET gloss=? WHERE approved=1",(c["edited"],))
                conn.execute("DELETE FROM search_fts WHERE rowid=15686")
                conn.execute("INSERT INTO search_fts(rowid,tokens) VALUES(15686,?)",(word+" "+c["edited"],))
                conn.execute("INSERT INTO approval_history VALUES(?,2,'edited',?,?,?)",(rid,word,c["edited"],ev))
                value=dict(revision=2)
            elif name=="revoke":
                conn.execute("DELETE FROM approval_evidence")
                conn.execute("DELETE FROM search_fts WHERE rowid=15686")
                conn.execute("DELETE FROM senses WHERE approved=1")
                conn.execute("INSERT INTO approval_history VALUES(?,3,'revoked',?,?,?)",(rid,word,c["edited"],ev))
                value=dict(revision=3,approval_status="revoked")
            elif name.startswith("lookup_"):
                value=dict(candidates=[dict(zip(("source_id","sense_id","word","gloss"),row))
                    for row in conn.execute("SELECT source_id,sense_id,word,gloss FROM senses WHERE word=?",(word,))])
            elif name=="history":
                value=dict(history=[dict(sense_id=x[0],revision=x[1],action=x[2],word=x[3],definition=x[4],
                    evidence=json.loads(x[5])) for x in conn.execute("SELECT * FROM approval_history ORDER BY revision")])
            else:
                raise AssertionError(name)
            conn.commit()
            if name in MUTATE:
                revision={"approve":1,"edit":2,"revoke":3}[name]
                assert conn.execute("SELECT revision FROM approval_history ORDER BY revision").fetchall()==[(i,) for i in range(1,revision+1)]
                live=revision!=3
                definition=c["definition"] if revision==1 else c["edited"]
                assert conn.execute("SELECT gloss FROM senses WHERE id=15686").fetchall()==([(definition,)] if live else [])
                assert conn.execute("SELECT tokens FROM search_fts WHERE rowid=15686").fetchall()==([(word+" "+definition,)] if live else [])
                assert conn.execute("SELECT count(*) FROM approval_evidence").fetchone()==(int(live),)
    return 0,s.r.canonical(value),b""


def fixture(folder,partial=False):
    db=folder/"fixture.sqlite";setup_db(db)
    c=context();ap="c"*64
    report=dict(s.FLAGS,complete=False,scope=s.SCOPE,admission_sha256=ap,steps=[],
        namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],
            ipv4_routes=0,ipv6_nonloopback_usable_routes=0),route_probe=dict(ipv4=101,ipv6=99),
        resources=RES,initial_db_sha256=s.db_hash(db))
    (folder/"admission.json").write_bytes(b"{}")
    def call(name,args,ok=True,mutates=False):
        assert name==NAMES[len(report["steps"])]
        assert ok==(name not in REJECT) and mutates==(name in MUTATE)
        before=s.db_hash(db)
        code,out,err=cli_fixture(name,db,c)
        row=dict(name=name,command_sha256=s.command_sha(args,folder.parent),expected_exit=0 if ok else 1,
            exit_code=code,stdout_sha256=s.sha(out),stderr_sha256=s.sha(err),db_before=before,
            db_after=s.db_hash(db),resources=RES)
        s.write_raw(folder/(name+".out"),out);s.write_raw(folder/(name+".err"),err)
        s.cold.write_new(folder/(name+".json"),row);report["steps"].append(name)
        if partial and name=="approve":
            raise ValueError("synthetic interruption")
        return s.validate_step(row,name,args,ok,mutates,before,out,err)
    def invalid(model,bad):
        p=folder/(model+"-invalid.json");s.write_raw(p,s.r.canonical(bad));return p
    # Temporary root only: keep production path identity function, substitute
    # its bound default root so all typed paths remain under this test root.
    original=s.command_sha
    with patch.object(s,"ROOT",folder.parent),patch.object(s,"command_sha",side_effect=lambda args,*_:original(args,folder.parent)):
        try:
            report["classifications"]=s.workflow(call,folder,c,invalid)
            report.update(complete=True,final_db_sha256=s.db_hash(db))
        except ValueError:
            if not partial:raise
            report["failure"]="synthetic interruption"
    s.cold.write_new(folder/"child.json",report)
    return report,ap,c


def replay(folder,report,ap,c):
    original=s.command_sha
    with patch.object(s,"ROOT",folder.parent),patch.object(s,"command_sha",side_effect=lambda args,*_:original(args,folder.parent)):
        s.replay(folder,report,{},ap,"net:[1]",c)


class Tests(unittest.TestCase):
    def test_outer_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);folder=root/"t";folder.mkdir();child=folder/"child";child.mkdir()
            reference=root/"reference";reference.mkdir()
            setup_db(reference/"fixture.sqlite")
            cr,_,c=fixture(child)
            pin="a"*64;runner={"synthetic":"b"*64};sources={"synthetic":"c"*64}
            prior={"r_evidence_sha256":pin}
            gate=dict(admitted=True,cpu_percent=1,available_ram_bytes=4*1024**3,
                      gpu_observation=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
            sa=dict(host=gate,disk=2*1024**3,r=prior,sources=sources)
            def replace(path,value):
                raw=s.r.canonical(value);path.write_bytes(raw);return s.sha(raw)
            cr["admission_sha256"]=replace(child/"admission.json",sa)
            ap=replace(folder/"admission.json",dict(runner=runner,child_admission_sha256=cr["admission_sha256"],r_evidence_sha256=pin))
            def bind():
                cp=replace(child/"child.json",cr)
                out=b"net:[1]\n"+s.r.canonical(dict(child_sha256=cp,complete=True))+b"\n"
                (folder/"stdout.raw").write_bytes(out);(folder/"stderr.raw").write_bytes(b"")
                return dict(t.FLAGS,complete=True,scope=t.SCOPE,admission_sha256=ap,child_sha256=cp,
                    stdout_sha256=s.sha(out),stderr_sha256=s.sha(b""),child_exit_code=0,
                    shell_parent_namespace="net:[1]",child_files=t.manifest(child))
            original=s.command_sha
            with patch.object(s,"ROOT",folder),patch.object(s,"command_sha",side_effect=lambda args,*_:original(args,folder)), \
                 patch.object(t,"runner_pins",return_value=runner),patch.object(s,"pins",return_value=sources), \
                 patch.object(s,"accept_r",return_value=prior),patch.object(s,"fixture_context",return_value=c), \
                 patch.object(s.r,"OUT",reference):
                report=bind()
                self.assertEqual(t.check_success(folder,report,pin)["steps"],21)
                db=child/"fixture.sqlite"
                for sql,undo in (
                    ("UPDATE senses SET language='wrong' WHERE id=1","UPDATE senses SET language='jbo' WHERE id=1"),
                    ("UPDATE snapshots SET manifest='wrong'","UPDATE snapshots SET manifest='synthetic manifest'"),
                    ("UPDATE search_fts SET tokens='wrong' WHERE rowid=1","UPDATE search_fts SET tokens='base fixture' WHERE rowid=1")):
                    with self.subTest(sql=sql):
                        with closing(sqlite3.connect(db)) as conn:
                            conn.execute(sql);conn.commit()
                        old=cr["final_db_sha256"];new=s.db_hash(db)
                        for name in NAMES:
                            path=child/(name+".json");row=json.loads(path.read_bytes())
                            for key in ("db_before","db_after"):
                                if row[key]==old:row[key]=new
                            replace(path,row)
                        cr["final_db_sha256"]=new
                        with self.assertRaisesRegex(ValueError,"base_content_changed"):
                            t.check_success(folder,bind(),pin)
                        with closing(sqlite3.connect(db)) as conn:
                            conn.execute(undo);conn.commit()
                        new=s.db_hash(db)
                        for name in NAMES:
                            path=child/(name+".json");row=json.loads(path.read_bytes())
                            for key in ("db_before","db_after"):
                                if row[key]==cr["final_db_sha256"]:row[key]=new
                            replace(path,row)
                        cr["final_db_sha256"]=new
                self.assertEqual(t.check_success(folder,bind(),pin)["steps"],21)

    def test_complete_and_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)/"fixture";folder.mkdir()
            report,ap,c=fixture(folder)
            self.assertEqual(tuple(report["steps"]),NAMES)
            self.assertTrue(report["complete"])
            replay(folder,report,ap,c)
            # Tamper raw lookup, and rehash receipt: semantic guard must reject.
            path=folder/"lookup_edited.out";original=path.read_bytes()
            rowpath=folder/"lookup_edited.json";oldrow=rowpath.read_bytes()
            value=json.loads(original);value["candidates"][0]["gloss"]="wrong"
            raw=s.r.canonical(value);path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError,"step_binding"):replay(folder,report,ap,c)
            row=json.loads(oldrow);row["stdout_sha256"]=s.sha(raw);rowpath.write_bytes(s.r.canonical(row))
            with self.assertRaisesRegex(ValueError,"exact_lookup"):replay(folder,report,ap,c)
            path.write_bytes(original);rowpath.write_bytes(oldrow)
            # A rejected operation cannot claim a DB change even with a valid hash.
            p=folder/"stale_edit.json";original=p.read_bytes();row=json.loads(original)
            row["db_after"]="f"*64;p.write_bytes(s.r.canonical(row))
            with self.assertRaisesRegex(ValueError,"db_mutation"):replay(folder,report,ap,c)
            p.write_bytes(original)
            with self.assertRaisesRegex(ValueError,"workflow_binding"):
                replay(folder,dict(report,steps=list(reversed(NAMES))),ap,c)
            # Actual terminal DB history tamper; rebind the terminal hash chain.
            db=folder/"fixture.sqlite"
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("UPDATE approval_history SET definition='tampered' WHERE revision=3");conn.commit()
            new=s.db_hash(db);bad=copy.deepcopy(report);bad["final_db_sha256"]=new
            old=report["final_db_sha256"]
            for name in NAMES:
                p=folder/(name+".json");row=json.loads(p.read_bytes())
                for key in ("db_before","db_after"):
                    if row[key]==old:row[key]=new
                p.write_bytes(s.r.canonical(row))
            with self.assertRaisesRegex(ValueError,"final_db_history"):replay(folder,bad,ap,c)

    def test_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)/"fixture";folder.mkdir()
            report,ap,c=fixture(folder,partial=True)
            self.assertFalse(report["complete"])
            self.assertEqual(report["steps"][-1],"approve")
            self.assertTrue((folder/"approve.out").is_file())
            with self.assertRaisesRegex(ValueError,"child_schema"):replay(folder,report,ap,c)
            fake=dict(report,complete=True);fake.pop("failure")
            fake.update(final_db_sha256=s.db_hash(folder/"fixture.sqlite"),classifications={})
            with self.assertRaises((OSError,ValueError)):replay(folder,fake,ap,c)

    def test_cross_platform(self):
        w=PureWindowsPath("D:/synthetic");l=PurePosixPath("/mnt/d/synthetic")
        self.assertEqual(s.command_sha(["lookup",w/"db","D:/literal"],w),
                         s.command_sha(["lookup",l/"db","D:/literal"],l))
        self.assertNotEqual(s.command_sha(["lookup",w/"db","D:/literal"],w),
                            s.command_sha(["lookup",l/"db","/mnt/d/literal"],l))

    def test_capture(self):
        # Windows selectors cannot register anonymous subprocess pipes.
        # Production S capture is Linux-only; exercise real lightweight
        # subprocess on both platforms, and actual S capture on POSIX.
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp);cmd=[sys.executable,"-B","-S","-c","import sys; print('fixture'); print('notice',file=sys.stderr)"]
            if os.name=="posix":
                with patch.object(s,"OUT",folder):
                    with (folder/"out").open("xb") as out,(folder/"err").open("xb") as err:
                        self.assertEqual(s.capture(cmd,out,err),0)
                    self.assertEqual((folder/"out").read_bytes(),b"fixture\n")
                    self.assertEqual((folder/"err").read_bytes(),b"notice\n")
                    with patch.object(s,"CAP",32):
                        with (folder/"overflow").open("xb") as out,(folder/"overflow-err").open("xb") as err:
                            with self.assertRaisesRegex(ValueError,"cli_output_cap"):
                                s.capture([sys.executable,"-B","-S","-c","print('x'*1000)"],out,err)
                        self.assertEqual((folder/"overflow").stat().st_size,32)
            else:
                p=subprocess.run(cmd,capture_output=True,timeout=5)
                self.assertEqual(p.returncode,0)
                self.assertEqual(p.stdout.splitlines(),[b"fixture"])
                self.assertEqual(p.stderr.splitlines(),[b"notice"])


if __name__=="__main__":
    unittest.main()

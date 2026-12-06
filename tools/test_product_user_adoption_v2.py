"""Synthetic v2 adoption regression; no Q, WSL, model or actual local DB."""
from contextlib import closing, redirect_stdout
import copy
import io
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import product_user_adoption_v2 as a
import test_product_user_query_resolve_v2 as fixtures

raw=a.raw
v1=a.v1
v2=a.v2
x=a.x
o=a.o


class SourcePinTests(unittest.TestCase):
    def test_actual_fixed_sources_and_changed_helper_rejected(self):
        pinned=a.sources()
        self.assertEqual(set(pinned),set(a.FIXED)|set(a.ADOPTION_FIXED)|set(a.NEW))
        self.assertEqual({k:pinned[k] for k in a.FIXED},a.FIXED)
        self.assertEqual({k:pinned[k] for k in a.ADOPTION_FIXED},a.ADOPTION_FIXED)
        digest=a.b.digest
        def altered(path,*args,**kwargs):
            if path.name=="product_workflow_checkpoints.py":
                return "0"*64
            return digest(path,*args,**kwargs)
        with patch.object(a.b,"digest",side_effect=altered),self.assertRaisesRegex(ValueError,"v2_adoption_fixed_helpers"):
            a.sources()


class AdoptionTests(unittest.TestCase):
    def setUp(self):
        # Use the actual PR82 receipt and v1 inspect validators over synthetic
        # captures. Only admission of upstream source/ELF/DB assets is mocked.
        class Fixture(fixtures.ResolveV2Tests):
            def inspect_receipt(f,n=1):
                f.db=f.root/v1.DB
                f.db.parent.mkdir(parents=True)
                with closing(sqlite3.connect(f.db)) as c:
                    c.executescript("""
                        PRAGMA user_version=1;
                        CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id,sense_id,word,language,kind,gloss,approved);
                        CREATE TABLE snapshots(sha256,row_count,manifest);
                        CREATE TABLE snapshot_senses(sha256,sense_row);
                        CREATE TABLE approval_evidence(sense_row,evidence);
                        CREATE TABLE approval_history(sense_id,revision,action,word,definition,evidence);
                        CREATE VIRTUAL TABLE search_fts USING fts5(tokens);
                        INSERT INTO senses VALUES(1,'fixture','s0','blanu','ja','gismu','青い',0);
                        INSERT INTO senses VALUES(2,'fixture','s1','xrula','ja','gismu','花',0);
                        INSERT INTO snapshots VALUES('x',2,'{}');
                        INSERT INTO snapshot_senses VALUES('x',1),('x',2);
                        INSERT INTO search_fts(rowid,tokens) VALUES(1,'blanu 青 い'),(2,'xrula 花');
                    """)
                    c.commit()
                f.oldinputs["db_sha256"]=a.db_hash(f.db)
                f.oldinputs["build"]=dict(elf_path=a.w.Q_PATH,elf_sha256="a"*64)
                f.stack.enter_context(patch.dict(raw.old.PINS,{
                    v1.DB:f.oldinputs["db_sha256"],x.G:f.oldinputs["gismu_sha256"],x.R:f.oldinputs["rafsi_sha256"]}))
                return super().inspect_receipt(n)
        f=Fixture()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f=f
        self.root=f.root
        self.stack=f.stack
        self.home=self.root/".local-user-adoption-v2"
        self.home.mkdir()
        self.source=dict(f.src,**{n:"9"*64 for n in (*a.NEW,*a.ADOPTION_FIXED)})
        for module,name,value in ((a,"ROOT",self.root),(a,"BASE",self.home),(a,"sources",lambda:self.source)):
            self.stack.enter_context(patch.object(module,name,value))
        self.stack.enter_context(patch.object(a.b,"elf_identity",return_value="a"*64))
        elf=self.root/a.w.Q_PATH
        elf.parent.mkdir(parents=True,exist_ok=True)
        elf.write_bytes(b"synthetic ELF placeholder")
        self.stack.enter_context(patch.object(a.shutil,"disk_usage",return_value=SimpleNamespace(free=10*o.GIB)))

    def packet(self,**kwargs):
        ep=self.f.v2_receipt(**kwargs)
        p=dict(self.f.pins,resolve_evidence_sha256=ep)
        return p,a.packet(1,p)

    def approval(self,p,pkt):
        a.review_dir(1).mkdir()
        pp=a.write(a.review_dir(1)/"packet.json",pkt)
        ap=dict(scope=a.SCOPE,packet_sha256=pp,resolve_evidence_sha256=p["resolve_evidence_sha256"],
                base_db_sha256=pkt["base_db_sha256"],candidate=pkt["candidates"][0],
                definition="青い言語",sense_id="local-1",confirm_local_adoption=True)
        ah=a.write(a.approval_path(1),ap)
        return pp,ap,ah

    def test_packet_retains_full_dismissal_and_receipt(self):
        p,pkt=self.packet()
        self.assertEqual(pkt["dismissed_existing_ids"],["s0","s1"])
        self.assertEqual(pkt["existing_candidates"],self.f.baseline["result"]["existing_candidates"])
        self.assertEqual(pkt["baseline_sha256"],raw.sha(self.f.oldraw))
        self.assertEqual(pkt["replay_sha256"],raw.sha(raw.wire(self.f.replay)))
        self.assertFalse(pkt["resolve_receipt"]["adoption_eligible"])
        self.assertFalse(pkt["resolve_receipt"]["approval"])
        self.assertEqual(pkt["approval_status"],"unapproved")
        self.assertFalse(a.approval_path(1).exists())
        self.assertNotEqual(a.SCOPE,v1.SCOPE)
        self.assertNotEqual(a.SCOPE,v2.SCOPE)
        pp,ap,ah=self.approval(p,pkt)
        self.assertEqual(a.inputs(1,p,pp,ah),(pkt,ap))

    def test_partial_replay_dismissal_rejected(self):
        r=copy.deepcopy(self.f.replay)
        r["result"]["existing_candidates"].pop()
        with self.assertRaisesRegex(ValueError,"user_existing_changed"):
            self.packet(replay=r)

    def test_exact_existing_hit_rejected(self):
        # The PR82 verifier must reject compose when query exactly matches.
        ep=self.f.v2_receipt()
        p=dict(self.f.pins,resolve_evidence_sha256=ep)
        # Recomputed selection pin cannot bypass exact/changed baseline.
        path=v1.stage_paths(v2.folder(1),"baseline")[0]
        base=copy.deepcopy(self.f.baseline)
        base["request"]["existing"][0]["row"]["word"]=base["request"]["query"]
        path.write_bytes(raw.wire(base))
        with self.assertRaises(ValueError):
            a.packet(1,p)
        from product_user_query_dismissal_v2 import prepare
        with self.assertRaisesRegex(ValueError,"exact_existing_requires_review"):
            # Pure policy check with self-consistent exact-match baseline.
            base["request"]["existing"][0]["row"]["word"]="blanu"
            base["request"]["query"]="blanu"
            data=raw.wire(base)
            sel=dict(self.f.sel,baseline_stdout_sha256=raw.sha(data))
            selection=a.u.canonical(sel)
            prepare(selection,reviewed_baseline_raw=data,fresh_baseline_raw=data,
                    request_sha256=self.f.qp,baseline_evidence_sha256=self.f.bp,selection_sha256=raw.sha(selection))

    def test_wrong_scope_approval_and_noncanonical_bytes_rejected(self):
        p,pkt=self.packet()
        pp,ap,ah=self.approval(p,pkt)
        for bad in (dict(ap,scope=x.SCOPE),dict(ap,scope=v2.SCOPE),
                    dict(ap,confirm_local_adoption=1),dict(ap,resolve_evidence_sha256="0"*64),
                    dict(ap,packet_sha256="0"*64),dict(ap,base_db_sha256="0"*64),
                    dict(ap,candidate=dict(ap["candidate"],score=101)),dict(ap,sense_id="../bad")):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                a.validate_approval(bad,pkt,pp)
        # Noncanonical even with the newly supplied matching hash.
        data=json.dumps(ap,ensure_ascii=False).encode("utf-8")
        a.approval_path(1).write_bytes(data)
        with self.assertRaisesRegex(ValueError,"v2_adoption_canonical"):
            a.inputs(1,p,pp,raw.sha(data))

    def test_stale_packet_and_withdrawal_rejected(self):
        p,pkt=self.packet()
        pp,ap,ah=self.approval(p,pkt)
        path=v2.selection_path(1)
        old=path.read_bytes()
        path.write_bytes(old+b" ")
        with self.assertRaises(ValueError):
            a.inputs(1,p,pp,ah)
        path.write_bytes(old)
        a.approval_path(1).unlink()
        with self.assertRaises(OSError):
            a.inputs(1,p,pp,ah)

    def test_mixed_scope_receipt_rejected(self):
        ep=self.f.v2_receipt(host_change=lambda h:h.update(scope=v1.SCOPE))
        with self.assertRaises(ValueError):
            a.packet(1,dict(self.f.pins,resolve_evidence_sha256=ep))

    def test_hybrid_command_preserves_index_and_hints(self):
        p,pkt=self.packet()
        pp,ap,ah=self.approval(p,pkt)
        request=dict(pkt["request"],hints=["one","two"],retrieval="hybrid",index_sha256="a"*64,embedding_sha256="b"*64)
        folder=a.output(1)
        commands=a.commands(folder,dict(pkt,request=request),ap)
        for stage in ("baseline","replay"):
            decision="--baseline" if stage=="baseline" else raw.native_path(raw.relative(folder)+"/decision.json")
            expected=v1.command(1,request,decision)
            expected[2]="file:"+raw.native_path(raw.relative(folder)+"/candidate.sqlite")+"?mode=ro&immutable=1"
            self.assertEqual(commands[stage],expected)
            self.assertEqual(commands[stage][1],"analyze-index")
            self.assertEqual(commands[stage][-2:],["one","two"])

    def synthetic_run(self,withdraw=False,changed_replay=False):
        p,pkt=self.packet()
        pp,ap,ah=self.approval(p,pkt)
        f=self.f
        self.stack.enter_context(patch.object(a,"os",SimpleNamespace(name="nt")))
        g=f.gate
        stages=f.resources
        self.stack.enter_context(patch.object(a,"gate",return_value=(g,10*o.GIB)))
        self.stack.enter_context(patch.object(raw.old,"namespace",return_value=f.net))
        self.stack.enter_context(patch.object(raw.old,"route_probe",return_value=f.probe))
        def sample(folder,report,stage,**kwargs):
            report.setdefault("wsl_stages",{})[stage]=stages
            if withdraw and stage=="approve":
                a.approval_path(1).write_bytes(b"withdrawn")
        self.stack.enter_context(patch.object(o,"sample",side_effect=sample))
        executed=[]
        rev=x.revision(ap)
        def receipt(folder,stage,cmd,out,code=0):
            raw.write_new(folder/(stage+"-stdout.bin"),out)
            raw.write_new(folder/(stage+"-stderr.bin"),b"")
            proc=f.proc(cmd,out)
            proc["exit_code"]=code
            return proc
        def capture(folder,stage,cmd,env,cwd,seconds,**kwargs):
            if stage=="outer":
                with patch.object(a,"sys",SimpleNamespace(platform="linux")),redirect_stdout(io.StringIO()) as emitted:
                    code=a.child(1,"net:[1]",cmd[-1])
                return receipt(folder,stage,cmd,b"net:[1]\n"+emitted.getvalue().encode("ascii"),code)
            kind=folder.name
            executed.append(kind)
            db=folder.parent/"candidate.sqlite"
            self.assertEqual(a.db_hash(f.db),pkt["base_db_sha256"])
            if kind=="baseline":
                out=f.oldraw
            elif kind=="replay":
                out=raw.wire(f.replay)+(b" " if changed_replay else b"")
            elif kind=="decompose":
                out=raw.wire(dict(candidates=[ap["candidate"]],scope=raw.MORPH_SCOPE,status="unique_in_supported_scope"))
            elif kind=="approve":
                ev=json.dumps(rev["evidence"])
                with closing(sqlite3.connect(db)) as c:
                    c.execute("INSERT INTO senses VALUES(3,'approved',?,?,'und','lujvo',?,1)",(rev["sense_id"],rev["word"],rev["definition"]))
                    c.execute("INSERT INTO approval_evidence VALUES(3,?)",(ev,))
                    c.execute("INSERT INTO approval_history VALUES(?,1,'approved',?,?,?)",(rev["sense_id"],rev["word"],rev["definition"],ev))
                    c.execute("INSERT INTO search_fts(rowid,tokens) VALUES(3,'melbau 青 い 言 語')")
                    c.commit()
                out=raw.wire(dict(approval_status="approved_local_only",semantic_status="unknown",place_status="unknown",
                    word=rev["word"],sense_id=rev["sense_id"],evidence=rev["evidence"]))
            elif kind=="lookup":
                out=raw.wire(a.state(f.db,db,ap)["lookup"])
            elif kind=="history":
                out=raw.wire(dict(history=[rev]))
            elif kind=="export":
                out=raw.wire(dict(scope="local_approved_only",entries=a.state(f.db,db,ap)["exports"]))
            else:
                raise AssertionError(kind)
            return receipt(folder,stage,cmd,out)
        self.stack.enter_context(patch.object(raw,"_capture",side_effect=capture))
        with redirect_stdout(io.StringIO()):
            code=a.host(1,p,pp,ah)
        evidence=a.output(1)/"evidence.json"
        data=raw.raw_file(evidence)
        h=raw.ls.strict_json(data)
        self.assertEqual(a.db_hash(f.db),pkt["base_db_sha256"])
        child_path=a.output(1)/"child.json"
        self.assertTrue((a.output(1)/"initial.sqlite").exists(),(h,raw.ls.strict_json(raw.raw_file(child_path)) if child_path.exists() else None))
        self.assertEqual(a.db_hash(a.output(1)/"initial.sqlite"),pkt["base_db_sha256"])
        if withdraw or changed_replay:
            self.assertEqual(code,2,h)
            self.assertTrue(h["quarantined"])
            self.assertFalse(h["complete"])
            self.assertEqual(executed,["baseline","replay"] if changed_replay else ["baseline","replay","decompose"])
            self.assertEqual(a.db_hash(a.output(1)/"candidate.sqlite"),pkt["base_db_sha256"])
            return
        self.assertEqual(code,0,h)
        self.assertEqual(executed,list(a.STAGES))
        pin=raw.sha(data)
        result=a.verify_completed(1,p,pp,ah,pin)
        self.assertTrue(result["local_adoption_verified"])
        self.assertFalse(result["auto_published"])
        self.assertEqual(result["dismissed_existing_ids"],["s0","s1"])
        self.assertEqual(result["existing_candidates"],pkt["existing_candidates"])
        self.assertFalse(v2.verify_completed(1,f.pins,p["resolve_evidence_sha256"])["adoption_eligible"])
        with self.assertRaisesRegex(ValueError,"v2_adoption_output_path"):
            a.validate(a.review_dir(1),h,1,p,pp,ah)
        old_child=raw.raw_file(child_path)
        outer_path=a.output(1)/"outer-stdout.bin"
        old_outer=raw.raw_file(outer_path)
        try:
            bad_child=raw.ls.strict_json(old_child)
            bad_child["wsl_stages"]["prerequisites"]["disk_free_bytes"]=3*o.GIB
            bad_bytes=a.u.canonical(bad_child)
            child_path.write_bytes(bad_bytes)
            ch=raw.sha(bad_bytes)
            bad_h=copy.deepcopy(h)
            bad_h["child_sha256"]=ch
            outer_bytes=b"net:[1]\n"+a.u.canonical(dict(child_sha256=ch,complete=True))
            outer_path.write_bytes(outer_bytes)
            bad_h["outer_process"]=f.proc(a.outer_command(1,h["admission_sha256"]),outer_bytes)
            with self.assertRaisesRegex(ValueError,"v2_adoption_initial_disk"):
                a.validate(a.output(1),bad_h,1,p,pp,ah)
        finally:
            child_path.write_bytes(old_child)
            outer_path.write_bytes(old_outer)
        candidate=a.output(1)/"candidate.sqlite"
        with closing(sqlite3.connect(candidate)) as c:
            c.execute("UPDATE search_fts SET tokens='stale' WHERE rowid=3")
            c.commit()
        with self.assertRaises(ValueError):
            a.verify_completed(1,p,pp,ah,pin)

    def test_host_child_real_synthetic_sqlite(self):
        self.synthetic_run()

    def test_host_child_withdrawn_before_mutation(self):
        self.synthetic_run(withdraw=True)

    def test_host_child_fresh_replay_bytes_changed(self):
        self.synthetic_run(changed_replay=True)


if __name__=="__main__":
    unittest.main()

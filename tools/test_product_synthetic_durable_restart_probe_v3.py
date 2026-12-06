"""Complete service process restart tests, using only owned synthetic DBs."""
import copy
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import product_synthetic_durable_restart_probe_v3 as d


class Tests(unittest.TestCase):
    def setUp(self):
        self.h=self.enterContext(d.CompleteRestartProbe())
        # Only the fixed command schema is reused, not a live Sandbox.
        self.tx=d._load(d.PRIOR98,self.h._sources[d.PRIOR98])

    def command(self,action="adopt",rev=0,definition="fixture initial",old=None,label="initial",
                sense="synthetic-restart-sense",word="melnau"):
        pin=lambda k:d.sha((k+":"+label).encode())
        return dict(schema=1,scope=self.tx.COMMAND_SCOPE,evidence_kind="synthetic",
            sense_id=sense,action=action,expected_revision=rev,word=word,definition=definition,
            expected_current_definition=old,nonce=pin("nonce"),approval_sha256=pin("approval"),
            packet_sha256=pin("packet"),action_sha256=pin("action"),runtime_input_binding_sha256=pin("runtime"),
            selected_candidate_sha256=d.sha(("selected:"+word).encode()),
            candidate_sha256=self.tx.candidate_digest(word,definition))

    def apply(self,c,**kw):
        raw=d.canonical(c)
        return self.h.apply(raw,d.sha(raw),**kw)

    def ok(self,r):
        self.assertEqual(r["status"],"completed")
        self.assertTrue(all(r[k] is False for k in d.FLAGS))
        self.assertNotEqual(r["service_instance"],self.h.created_service["service_instance"])
        return r["result"]

    def reject(self,r,reason):
        self.assertEqual(r["status"],"rejected")
        self.assertEqual(r["reason"],reason)
        self.assertTrue(all(r[k] is False for k in d.FLAGS))

    def owned_db(self):
        # Test-only mutation of the just-created sandbox. No path parameter.
        p=d._load(d.PRIOR99,self.h._sources[d.PRIOR99])
        root=self.h._root
        d._parent(root,self.h._root_id)
        cap=d._unsigned(self.h._cap,self.h._secret,"capability_mac")
        marker=root/d.MARKER
        self.assertEqual(d.sha(d._read(marker,d.SOURCE_CAP)),cap["marker_sha256"])
        # Same fixed header/identity check used in the service, with a scoped
        # tempfile cache override only while verifying the owned sandbox.
        with patch("tempfile.tempdir",str(root)):
            path=p._scoped_root(root/cap["sandbox_name"],cap["sandbox_name"],
                                cap["sandbox_root_id"],cap["db_id"],self.tx)
        return sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,isolation_level=None)

    def resign(self,request):
        q=copy.deepcopy(request);q.pop("mac",None)
        return d._signed(q,self.h._secret)

    def test_complete_restart_lifecycle(self):
        a=self.command();r=self.apply(a)
        self.assertEqual(self.ok(r)["revision"],1)
        x=self.h.lookup("melnau");self.assertEqual(self.ok(x)["definition"],"fixture initial")
        self.assertNotEqual(r["service_instance"],x["service_instance"])
        self.reject(self.apply(a),"command_replayed")
        edit=self.command("edit",1,"fixture edited","fixture initial","edit")
        for field,reason in (("nonce","nonce_conflict"),("approval_sha256","replayed_approval_sha256"),
                             ("packet_sha256","replayed_packet_sha256"),("action_sha256","replayed_action_sha256")):
            self.reject(self.apply(dict(edit,**{field:a[field]})),reason)
        self.assertEqual(self.ok(self.apply(edit))["revision"],2)
        stale=self.command("edit",1,"stale","fixture initial","stale")
        self.reject(self.apply(stale),"stale_revision")
        revoke=self.command("revoke",2,"fixture edited","fixture edited","revoke")
        self.assertEqual(self.ok(self.apply(revoke))["revision"],3)
        self.assertIsNone(self.ok(self.h.lookup("melnau")))
        history=self.ok(self.h.history(a["sense_id"]))
        self.assertEqual([x["action"] for x in history],["approved","edited","revoked"])
        self.assertEqual([x["command_sha256"] for x in history],[d.sha(d.canonical(c)) for c in (a,edit,revoke)])
        self.reject(self.apply(self.command(label="retired")),"retired_or_existing_sense")
        self.reject(self.apply(self.command(label="retired-word",sense="other")),"retired_or_existing_word")
        self.assertEqual(len(self.h._prefix),3)
        from contextlib import closing
        with closing(self.owned_db()) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM search_fts").fetchone()[0],0)

    def test_precommit_crash_and_retry(self):
        a=self.command()
        for fault in ("after_history","after_fts"):
            lost=self.apply(a,fault=fault)
            self.assertEqual(lost["status"],"service_lost")
            self.assertFalse(lost["transaction_outcome_known"])
            self.assertIsNone(self.ok(self.h.lookup("melnau")))
            self.assertEqual(self.ok(self.h.history(a["sense_id"])),[])
        self.assertEqual(self.ok(self.apply(a))["revision"],1)
        edit=self.command("edit",1,"fixture edited","fixture initial","edit-crash")
        self.assertEqual(self.apply(edit,fault="after_fts")["status"],"service_lost")
        self.assertEqual(self.ok(self.h.lookup("melnau"))["definition"],"fixture initial")
        self.assertEqual(self.ok(self.apply(edit))["revision"],2)
        revoke=self.command("revoke",2,"fixture edited","fixture edited","revoke-crash")
        self.assertEqual(self.apply(revoke,fault="after_fts")["status"],"service_lost")
        self.assertEqual(self.ok(self.h.lookup("melnau"))["revision"],2)
        self.assertEqual(self.ok(self.apply(revoke))["revision"],3)
        self.assertIsNone(self.ok(self.h.lookup("melnau")))

    def test_commit_ack_loss(self):
        a=self.command()
        lost=self.apply(a,fault="after_commit")
        self.assertEqual(lost["status"],"service_lost")
        self.assertEqual(self.h._prefix,[])
        self.assertEqual(self.ok(self.h.lookup("melnau"))["revision"],1)
        self.assertEqual(len(self.h._prefix),1)
        self.reject(self.apply(a),"command_replayed")
        self.assertEqual(len(self.ok(self.h.history(a["sense_id"]))),1)

    def test_concurrency_and_lock(self):
        a=self.command()
        from contextlib import closing
        with closing(self.owned_db()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:self.reject(self.apply(a),"sqlite_contention_retry")
            finally:db.execute("ROLLBACK")
        self.assertEqual(self.ok(self.apply(a))["revision"],1)
        commands=[self.command("edit",1,"fixture edit "+str(i),"fixture initial","race"+str(i)) for i in (1,2)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(self.apply,commands))
        self.assertEqual(sorted(r["status"] for r in results),["completed","rejected"])
        self.assertEqual(len({r["service_instance"] for r in results}),2)
        self.reject(next(r for r in results if r["status"]=="rejected"),"stale_revision")
        self.assertEqual(self.ok(self.h.lookup("melnau"))["revision"],2)
        self.assertEqual(len(self.h._prefix),2)

    def test_coherent_journal_command_tamper(self):
        from contextlib import closing
        a=self.command();self.ok(self.apply(a))
        # Repin the changed command and history link coherently, preserving
        # word/definition/candidate and nonce. The original permit cannot
        # authenticate the new command; even without an observed prefix fail.
        with closing(self.owned_db()) as db:
            db.execute("PRAGMA foreign_keys=OFF")
            old=d.sha(d.canonical(a));a["runtime_input_binding_sha256"]="a"*64
            raw=d.canonical(a);new=d.sha(raw)
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE synthetic_commands SET command_sha256=?,command=? WHERE command_sha256=?",(new,raw,old))
            db.execute("UPDATE approval_history SET command_sha256=? WHERE command_sha256=?",(new,old))
            db.execute("COMMIT")
        request=self.h._request("lookup",{"word":"melnau"});request["prefix"]=[]
        self.reject(self.h._launch(self.resign(request)),"journal_permit_binding")
        self.reject(self.h.lookup("melnau"),"journal_permit_binding")

    def test_journal_history_semantic_tamper(self):
        from contextlib import closing
        a=self.command();self.ok(self.apply(a))
        # Live row, FTS, and history all agree on a fabricated definition,
        # but exact canonical command remains different.
        with closing(self.owned_db()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE approval_history SET definition='fabricated'")
            db.execute("UPDATE senses SET gloss='fabricated'")
            db.execute("UPDATE search_fts SET tokens='melnau fabricated'")
            db.execute("COMMIT")
        self.reject(self.h.lookup("melnau"),"history_command_binding")
        self.reject(self.apply(self.command("edit",1,"another","fabricated","tamper-edit")),"history_command_binding")

    def test_observed_truncation(self):
        from contextlib import closing
        self.ok(self.apply(self.command()))
        # A fully consistent empty state with the same header and marker.
        # The external harness's observed prefix detects this rollback.
        with closing(self.owned_db()) as db:
            db.execute("BEGIN IMMEDIATE")
            for table in ("approval_history","approval_evidence","search_fts","senses","synthetic_commands"):
                db.execute("DELETE FROM "+table)
            db.execute("COMMIT")
        self.reject(self.h.lookup("melnau"),"journal_observed_prefix")
        self.reject(self.apply(self.command(label="new")),"journal_observed_prefix")

    def test_scope_capability_marker_and_source_negatives(self):
        request=self.h._request("lookup",{"word":"melnau"})
        for field,value,reason in (("scope","production","capability_scope"),
            ("root_id",[0,0],"capability_scope"),("sandbox_name","../other","sandbox_name"),
            ("db_id",[0,0],"marker_binding"),("fixture_key","1"*64,"marker_binding"),
            ("marker_sha256","2"*64,"marker_binding")):
            q=copy.deepcopy(request);cap=d._unsigned(q["capability"],self.h._secret,"capability_mac")
            cap[field]=value;q["capability"]=d._signed(cap,self.h._secret)
            self.reject(self.h._launch(self.resign(q)),reason)
        q=copy.deepcopy(request);q["capability"]["mac"]="3"*64
        self.reject(self.h._launch(self.resign(q)),"capability_mac")
        q=copy.deepcopy(request);q["db_path"]="other.sqlite"
        self.reject(self.h._launch(self.resign(q)),"request_scope")
        q=copy.deepcopy(request);q["sources"][d.PRIOR98]=d._encode(b'raise AssertionError("tampered")')
        self.reject(self.h._launch(self.resign(q)),"prior_source_pin")
        marker=self.h._root/d.MARKER;marker.write_bytes(d.canonical({"wrong":True}))
        self.reject(self.h.lookup("melnau"),"marker_binding")
        with self.assertRaises(TypeError):d.CompleteRestartProbe("arbitrary.sqlite")

    def test_schema_tamper_and_preexecution(self):
        from contextlib import closing
        with patch("builtins.compile",side_effect=AssertionError("compiled")) as comp, \
             patch("builtins.exec",side_effect=AssertionError("executed")) as exe:
            for name in d.PINS:
                with self.assertRaisesRegex(ValueError,"prior_source_pin"):d._load(name,b"raise RuntimeError()")
            comp.assert_not_called();exe.assert_not_called()
        with closing(self.owned_db()) as db:db.execute("CREATE TABLE extra_fixture_only(x)")
        self.reject(self.h.lookup("melnau"),"journal_schema")

    def test_cleanup_no_live_service_object(self):
        with d.CompleteRestartProbe() as harness:
            root=harness._root
            self.assertFalse(hasattr(harness,"_owner"))
            self.assertTrue(root.is_dir())
            self.assertTrue((root/d.MARKER).is_file())
        self.assertFalse(root.exists())
        with self.assertRaisesRegex(ValueError,"probe_closed"):harness.lookup("melnau")


if __name__=="__main__":unittest.main()

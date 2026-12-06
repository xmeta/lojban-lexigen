"""Real external harness and service process exit/restart, synthetic only."""
import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import sqlite3
import unittest
from unittest.mock import patch

import product_synthetic_custodian_restart_probe_v4 as c


class Tests(unittest.TestCase):
    def setUp(self):
        self.h=self.enterContext(c.FixtureCustodian())
        self.v3=c._v3(self.h._sources)
        self.tx=self.v3._load(self.v3.PRIOR98,self.h._sources[self.v3.PRIOR98])

    def command(self,action="adopt",rev=0,definition="fixture initial",old=None,label="initial",
                sense="synthetic-custodian-sense",word="melnau"):
        pin=lambda k:c.sha((k+":"+label).encode())
        return dict(schema=1,scope=self.tx.COMMAND_SCOPE,evidence_kind="synthetic",
            sense_id=sense,action=action,expected_revision=rev,word=word,definition=definition,
            expected_current_definition=old,nonce=pin("nonce"),approval_sha256=pin("approval"),
            packet_sha256=pin("packet"),action_sha256=pin("action"),runtime_input_binding_sha256=pin("runtime"),
            selected_candidate_sha256=c.sha(("selected:"+word).encode()),
            candidate_sha256=self.tx.candidate_digest(word,definition))

    def apply(self,command,**kw):
        raw=c.canonical(command)
        return self.h.apply(raw,c.sha(raw),**kw)

    def body(self):
        return c._capsule(self.h._capsule,self.h._key,self.h._root_id,self.h._fixture_id)

    def ok(self,r):
        self.assertEqual(r["status"],"completed")
        self.assertTrue(all(r[k] is False for k in c.FLAGS))
        self.assertNotIn("capsule",r)
        self.assertNotEqual(r["harness_instance"],self.h.created["harness_instance"])
        service=r["service"]
        self.assertEqual(service["status"],"completed")
        self.assertNotEqual(service["service_instance"],self.h.created["service_instance"])
        self.assertNotEqual(service["service_pid"],r["harness_pid"])
        self.assertTrue(all(service[k] is False for k in self.v3.FLAGS))
        return service["result"]

    def reject(self,r,reason):
        self.assertEqual(r["status"],"completed")
        self.assertEqual(r["service"]["status"],"rejected")
        self.assertEqual(r["service"]["reason"],reason)
        self.assertTrue(all(r[k] is False for k in c.FLAGS))

    def owned_db(self):
        # Only the exact service-created sandbox; never a supplied path.
        b=self.body()
        root=self.h._root;self.v3._parent(root,self.h._root_id)
        prior=self.v3._load(self.v3.PRIOR99,self.h._sources[self.v3.PRIOR99])
        with patch("tempfile.tempdir",str(root)):
            owner,_=self.v3._attach(root,self.h._root_id,b["v3_capability"],
                                    bytes.fromhex(b["v3_secret"]),self.tx,prior)
        return sqlite3.connect(owner._path.as_uri()+"?mode=rw",uri=True,isolation_level=None)

    def resign(self,req):
        q=copy.deepcopy(req);q.pop("mac",None)
        return c.sign(q,self.h._key)

    def test_harness_restart_lifecycle_and_replay(self):
        a=self.command();first=self.apply(a)
        self.assertEqual(self.ok(first)["revision"],1)
        second=self.h.lookup("melnau")
        self.assertEqual(self.ok(second)["definition"],"fixture initial")
        self.assertNotEqual(first["harness_instance"],second["harness_instance"])
        self.assertNotEqual(first["service"]["service_instance"],second["service"]["service_instance"])
        self.assertFalse(hasattr(self.h,"_owner"))
        self.reject(self.apply(a),"command_replayed")
        edit=self.command("edit",1,"fixture edited","fixture initial","edit")
        for field,reason in (("nonce","nonce_conflict"),("approval_sha256","replayed_approval_sha256"),
                             ("packet_sha256","replayed_packet_sha256"),("action_sha256","replayed_action_sha256")):
            self.reject(self.apply(dict(edit,**{field:a[field]})),reason)
        self.assertEqual(self.ok(self.apply(edit))["revision"],2)
        self.reject(self.apply(self.command("edit",1,"stale","fixture initial","stale")),"stale_revision")
        revoke=self.command("revoke",2,"fixture edited","fixture edited","revoke")
        self.assertEqual(self.ok(self.apply(revoke))["revision"],3)
        self.assertIsNone(self.ok(self.h.lookup("melnau")))
        self.assertEqual([x["action"] for x in self.ok(self.h.history(a["sense_id"]))],
                         ["approved","edited","revoked"])
        self.reject(self.apply(self.command(label="retired")),"retired_or_existing_sense")
        self.reject(self.apply(self.command(label="retired-word",sense="other")),"retired_or_existing_word")
        self.assertEqual(len(self.body()["prefix"]),3)

    def test_precommit_crash_retry(self):
        a=self.command();gen=self.body()["generation"]
        for fault in ("after_history","after_fts"):
            r=self.apply(a,fault=fault)
            self.assertEqual(r["service"]["status"],"service_lost")
            self.assertFalse(r["service"]["transaction_outcome_known"])
            self.assertIsNone(self.ok(self.h.lookup("melnau")))
            self.assertEqual(self.ok(self.h.history(a["sense_id"])),[])
        self.assertGreater(self.body()["generation"],gen)
        self.assertEqual(self.ok(self.apply(a))["revision"],1)
        edit=self.command("edit",1,"fixture edited","fixture initial","edit-crash")
        self.assertEqual(self.apply(edit,fault="after_fts")["service"]["status"],"service_lost")
        self.assertEqual(self.ok(self.h.lookup("melnau"))["definition"],"fixture initial")
        self.assertEqual(self.ok(self.apply(edit))["revision"],2)

    def test_service_and_harness_ack_loss(self):
        a=self.command()
        old=copy.deepcopy(self.h._capsule)
        lost=self.apply(a,fault="after_commit")
        self.assertEqual(lost["service"]["status"],"service_lost")
        self.assertFalse(lost["service"]["transaction_outcome_known"])
        self.assertEqual(self.body()["prefix"],[])
        self.assertEqual(self.ok(self.h.lookup("melnau"))["revision"],1)
        self.reject(self.apply(a),"command_replayed")
        edit=self.command("edit",1,"fixture edited","fixture initial","edit-lost")
        gen=self.body()["generation"]
        r=self.apply(edit,harness_ack_loss=True)
        self.assertEqual(r["status"],"harness_lost")
        self.assertFalse(r["transaction_outcome_known"])
        self.assertEqual(self.body()["generation"],gen+1)
        self.assertEqual(len(self.body()["prefix"]),1)
        self.assertEqual(self.ok(self.h.lookup("melnau"))["revision"],2)
        self.reject(self.apply(edit),"command_replayed")
        self.assertEqual(len(self.body()["prefix"]),2)
        req=self.h._request("lookup",{"word":"melnau"},None,False,capsule=old)
        count=self.h._launch_count
        with self.assertRaisesRegex(ValueError,"stale_capsule"):self.h._launch(req)
        self.assertEqual(self.h._launch_count,count)

    def test_capsule_stale_tamper_revocation(self):
        old=copy.deepcopy(self.h._capsule)
        request=self.h._request("lookup",{"word":"melnau"},None,False)
        self.ok(self.h.lookup("melnau"))
        count=self.h._launch_count
        with self.assertRaisesRegex(ValueError,"stale_capsule"):self.h._launch(request)
        req=self.h._request("lookup",{"word":"melnau"},None,False,capsule=old)
        with self.assertRaisesRegex(ValueError,"stale_capsule"):self.h._launch(req)
        for key,value in (("fixture_id","1"*64),("root_id",[0,0]),("scope","production"),
                          ("generation",999),("prefix",[["1"*64,"2"*64]]),("v3_secret","3"*64)):
            cap=self.body();cap[key]=value
            req=self.h._request("lookup",{"word":"melnau"},None,False,capsule=c.sign(cap,self.h._key))
            with self.assertRaisesRegex(ValueError,"capsule_scope|stale_capsule"):self.h._launch(req)
        cap=copy.deepcopy(self.h._capsule);cap["mac"]="1"*64
        req=self.h._request("lookup",{"word":"melnau"},None,False,capsule=cap)
        with self.assertRaisesRegex(ValueError,"capsule_mac"):self.h._launch(req)
        self.assertEqual(self.h._launch_count,count)
        with c.FixtureCustodian() as other:
            req=self.h._request("lookup",{"word":"melnau"},None,False,capsule=other._capsule)
            with self.assertRaisesRegex(ValueError,"capsule_mac"):self.h._launch(req)
        current=self.h._request("lookup",{"word":"melnau"},None,False)
        self.h.revoke()
        count=self.h._launch_count
        for call in (lambda:self.h.lookup("melnau"),lambda:self.h._launch(current),
                     lambda:self.apply(self.command())):
            with self.assertRaisesRegex(ValueError,"capsule_revoked"):call()
        self.assertEqual(self.h._launch_count,count)

    def test_actual_child_source_scope_and_marker_rejection(self):
        # A trusted test custodian deliberately repins malformed requests.
        q=self.h._request("lookup",{"word":"melnau"},None,False)
        q["sources"][c.V3]=c.encode(b'raise AssertionError("untrusted source executed")')
        out=self.h._launch(self.resign(q))
        self.assertEqual((out["status"],out["reason"]),("rejected","prior_source_pin"))
        q=self.h._request("lookup",{"word":"melnau"},None,False)
        q["db_path"]="arbitrary.sqlite"
        out=self.h._launch(self.resign(q))
        self.assertEqual((out["status"],out["reason"]),("rejected","request_scope"))
        (self.h._root/self.v3.MARKER).write_bytes(c.canonical({"wrong":True}))
        self.reject(self.h.lookup("melnau"),"marker_binding")
        with self.assertRaises(TypeError):c.FixtureCustodian("arbitrary.sqlite")
        with patch("builtins.compile",side_effect=AssertionError("unverified compile")) as comp, \
             patch("builtins.exec",side_effect=AssertionError("unverified exec")) as exe:
            sources=dict(self.h._sources);sources[c.V3]=b"raise RuntimeError()"
            with self.assertRaisesRegex(ValueError,"prior_source_pin"):c._v3(sources)
            comp.assert_not_called();exe.assert_not_called()

    def test_checkpoint_tamper_and_concurrency(self):
        a=self.command();self.ok(self.apply(a))
        commands=[self.command("edit",1,"fixture edit "+str(i),"fixture initial","race"+str(i)) for i in (1,2)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            out=list(pool.map(self.apply,commands))
        self.assertEqual(sorted(x["service"]["status"] for x in out),["completed","rejected"])
        self.reject(next(x for x in out if x["service"]["status"]=="rejected"),"stale_revision")
        self.assertEqual(len({x["harness_instance"] for x in out}),2)
        self.assertEqual(self.ok(self.h.lookup("melnau"))["revision"],2)
        self.assertEqual(len(self.body()["prefix"]),2)
        # All rows removed coherently, still same service DB/marker. The
        # independently retained custodian checkpoint rejects rollback.
        with closing(self.owned_db()) as db:
            db.execute("BEGIN IMMEDIATE")
            for table in ("approval_history","approval_evidence","search_fts","senses","synthetic_commands"):
                db.execute("DELETE FROM "+table)
            db.execute("COMMIT")
        self.reject(self.h.lookup("melnau"),"journal_observed_prefix")

    def test_cleanup_no_live_harness(self):
        with c.FixtureCustodian() as custodian:
            root=custodian._root
            self.assertFalse(hasattr(custodian,"_owner"))
            self.assertTrue(root.is_dir())
        self.assertFalse(root.exists())
        with self.assertRaisesRegex(ValueError,"custodian_closed"):custodian.lookup("melnau")


if __name__=="__main__":unittest.main()

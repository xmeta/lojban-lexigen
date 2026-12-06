"""Actual fresh-process recovery tests over the frozen PR98 SQLite service."""
from concurrent.futures import ThreadPoolExecutor
import copy
from pathlib import Path
import unittest
from unittest.mock import patch

import product_synthetic_recovery_probe_v2 as recovery


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.probe=self.enterContext(recovery.RecoveryProbe())
        self.tx=self.probe._tx

    def command(self,action="adopt",revision=0,definition="synthetic initial",old=None,
                label="initial",sense="fixture-recovery-sense",word="melnau"):
        digest=lambda tag:recovery.sha((tag+":"+label).encode())
        return dict(schema=1,scope=self.tx.COMMAND_SCOPE,evidence_kind="synthetic",
            sense_id=sense,action=action,expected_revision=revision,word=word,definition=definition,
            expected_current_definition=old,nonce=digest("nonce"),approval_sha256=digest("approval"),
            packet_sha256=digest("packet"),action_sha256=digest("action"),
            runtime_input_binding_sha256=digest("runtime"),
            selected_candidate_sha256=recovery.sha(("selected:"+word).encode()),
            candidate_sha256=self.tx.candidate_digest(word,definition))

    def apply(self,c,**kwargs):
        raw=self.tx.canonical(c)
        return self.probe.apply(raw,self.tx.sha(raw),**kwargs)

    def completed(self,out):
        self.assertEqual(out["status"],"completed")
        self.assertTrue(all(out[k] is False for k in recovery.FLAGS))
        return out["result"]

    def rejected(self,out,reason):
        self.assertEqual(out["status"],"rejected")
        self.assertEqual(out["reason"],reason)
        self.assertTrue(all(out[k] is False for k in recovery.FLAGS))

    def test_process_restart_lifecycle_and_replay(self):
        a=self.command();first=self.apply(a)
        self.assertEqual(self.completed(first)["revision"],1)
        second=self.probe.lookup("melnau")
        self.assertNotEqual(first["worker_instance"],second["worker_instance"])
        self.assertEqual(self.completed(second)["definition"],"synthetic initial")
        self.rejected(self.apply(a),"command_replayed")
        edit=self.command("edit",1,"synthetic edited","synthetic initial","edit")
        for field,reason in (("nonce","nonce_conflict"),("approval_sha256","replayed_approval_sha256"),
                             ("packet_sha256","replayed_packet_sha256"),("action_sha256","replayed_action_sha256")):
            self.rejected(self.apply(dict(edit,**{field:a[field]})),reason)
        edited=self.apply(edit);self.assertEqual(self.completed(edited)["revision"],2)
        self.rejected(self.apply(self.command("edit",1,"stale edit","synthetic initial","stale")),"stale_revision")
        revoke=self.command("revoke",2,"synthetic edited","synthetic edited","revoke")
        revoked=self.apply(revoke);self.assertEqual(self.completed(revoked)["revision"],3)
        self.assertIsNone(self.completed(self.probe.lookup("melnau")))
        history=self.completed(self.probe.history(a["sense_id"]))
        self.assertEqual([r["revision"] for r in history],[1,2,3])
        self.assertEqual([r["action"] for r in history],["approved","edited","revoked"])
        self.assertEqual([r["command_sha256"] for r in history],
                         [self.tx.sha(self.tx.canonical(c)) for c in (a,edit,revoke)])
        self.rejected(self.apply(self.command(label="new")),"retired_or_existing_sense")
        self.rejected(self.apply(self.command(label="new-word",sense="different")),"retired_or_existing_word")
        self.rejected(self.apply(self.command("edit",3,"late","synthetic edited","late")),"inactive_sense")
        with self.probe._owner._db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM synthetic_commands").fetchone()[0],3)
            self.assertEqual(db.execute("SELECT count(*) FROM search_fts").fetchone()[0],0)

    def test_crash_uncommitted_then_recovery(self):
        a=self.command()
        for fault in ("after_history","after_fts"):
            lost=self.apply(a,fault=fault)
            self.assertEqual(lost["status"],"worker_lost")
            self.assertEqual(lost["worker_exit_code"],recovery.CRASH_CODES[fault])
            self.assertFalse(lost["transaction_outcome_known"])
            self.assertIsNone(self.completed(self.probe.lookup("melnau")))
            self.assertEqual(self.completed(self.probe.history(a["sense_id"])),[])
        self.assertEqual(self.completed(self.apply(a))["revision"],1)
        edit=self.command("edit",1,"synthetic edited","synthetic initial","edit-crash")
        self.assertEqual(self.apply(edit,fault="after_fts")["status"],"worker_lost")
        self.assertEqual(self.completed(self.probe.lookup("melnau"))["definition"],"synthetic initial")
        self.assertEqual(self.completed(self.apply(edit))["revision"],2)
        revoke=self.command("revoke",2,"synthetic edited","synthetic edited","revoke-crash")
        self.assertEqual(self.apply(revoke,fault="after_fts")["status"],"worker_lost")
        self.assertEqual(self.completed(self.probe.lookup("melnau"))["revision"],2)
        self.assertEqual(self.completed(self.apply(revoke))["revision"],3)
        self.assertIsNone(self.completed(self.probe.lookup("melnau")))

    def test_commit_ack_loss_replay(self):
        a=self.command();lost=self.apply(a,fault="after_commit")
        self.assertEqual(lost["status"],"worker_lost")
        self.assertFalse(lost["transaction_outcome_known"])
        self.assertEqual(self.completed(self.probe.lookup("melnau"))["revision"],1)
        self.rejected(self.apply(a),"command_replayed")
        self.assertEqual(len(self.completed(self.probe.history(a["sense_id"]))),1)

    def test_distinct_worker_contention_and_race(self):
        a=self.command()
        with self.probe._owner._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:self.rejected(self.apply(a),"sqlite_contention_retry")
            finally:db.execute("ROLLBACK")
        self.assertEqual(self.completed(self.apply(a))["revision"],1)
        commands=[self.command("edit",1,"edited "+str(i),"synthetic initial","race"+str(i)) for i in (1,2)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(self.apply,commands))
        self.assertEqual(sorted(o["status"] for o in outcomes),["completed","rejected"])
        self.assertEqual(len({o["worker_instance"] for o in outcomes}),2)
        self.rejected(next(o for o in outcomes if o["status"]=="rejected"),"stale_revision")
        self.assertEqual(self.completed(self.probe.lookup("melnau"))["revision"],2)
        with self.probe._owner._db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM synthetic_commands").fetchone()[0],2)
            self.assertEqual(db.execute("SELECT count(*) FROM search_fts").fetchone()[0],1)

    def test_capability_rejection_no_arbitrary_path(self):
        original=self.probe._request("lookup",{"word":"melnau"})
        # These private harness mutations go through actual child execution.
        # Even with a recomputed MAC, path/scope/identity changes fail closed.
        for field,value,reason in (
            ("sandbox_name","../user-db","sandbox_name"),
            ("sandbox_name","lexigen-public-synthetic-v2-aaaaaaaa","sandbox_root_scope"),
            ("root_id",[0,0],"sandbox_root_identity"),
            ("file_id",[0,0],"sandbox_file_identity"),
            ("scope","production","recovery_scope"),
            ("parent_pid",1,"supervisor_binding")):
            request=copy.deepcopy(original);request[field]=value
            request.pop("mac")
            request["mac"]=recovery._request_mac(request,self.probe._owner._key)
            self.rejected(self.probe._launch(request),reason)
        request=copy.deepcopy(original);request["mac"]="1"*64
        self.rejected(self.probe._launch(request),"recovery_capability_mac")
        request=copy.deepcopy(original);request["db_path"]="other.sqlite";request.pop("mac")
        request["mac"]=recovery._request_mac(request,self.probe._owner._key)
        self.rejected(self.probe._launch(request),"recovery_scope")
        self.assertIsNone(self.completed(self.probe.lookup("melnau")))
        with self.assertRaises(TypeError):recovery.RecoveryProbe("other.sqlite")

    def test_prior_source_preexecution_and_cleanup(self):
        with patch("builtins.compile",side_effect=AssertionError("unverified compiled")) as comp, \
             patch("builtins.exec",side_effect=AssertionError("unverified executed")) as exe:
            with self.assertRaisesRegex(ValueError,"prior_source_pin"):
                recovery._load_prior(b'raise AssertionError("tampered")')
            comp.assert_not_called();exe.assert_not_called()
        with recovery.RecoveryProbe() as p:
            path=p._owner._path
            self.assertTrue(path.is_file())
        self.assertFalse(path.exists())
        with self.assertRaisesRegex(ValueError,"probe_closed"):p.lookup("melnau")


if __name__=="__main__":unittest.main()

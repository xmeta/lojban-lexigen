"""Real SQLite fixture transactions, no production DB or external input."""
import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import threading
import unittest
from unittest.mock import patch

import product_synthetic_transaction_v2 as tx


def digest(label):return tx.sha(label.encode("utf8"))


def fixture_command(action="adopt",revision=0,word="melnau",definition="美しい男",
                    old=None,sense_id="fixture-sense-1",label="initial"):
    return dict(schema=1,scope=tx.COMMAND_SCOPE,evidence_kind="synthetic",
                nonce=digest("nonce:"+label),approval_sha256=digest("approval:"+label),
                packet_sha256=digest("packet:"+label),action_sha256=digest("action:"+label),
                runtime_input_binding_sha256=digest("runtime:"+label),
                selected_candidate_sha256=digest("original-selected:"+word),
                candidate_sha256=tx.candidate_digest(word,definition),sense_id=sense_id,
                action=action,expected_revision=revision,word=word,definition=definition,
                expected_current_definition=old)


def sealed(sandbox,command):
    raw=tx.canonical(command);pin=tx.sha(raw)
    return raw,pin,*sandbox.permit(raw,pin)


class Tests(unittest.TestCase):
    def setUp(self):
        self.s=self.enterContext(tx.Sandbox())
        self.svc=self.s.connect()
        self.initial=fixture_command()

    def apply(self,command,service=None):
        return (self.svc if service is None else service).apply(*sealed(self.s,command))

    def assert_rejected(self,command,reason):
        with self.assertRaisesRegex(ValueError,reason):self.apply(command)

    def test_persistent_reopen_lifecycle(self):
        a=self.apply(self.initial)
        self.assertEqual(a["revision"],1);self.assertEqual(a["action"],"approved")
        self.assertTrue(a["synthetic_transaction_committed"])
        self.assertTrue(all(a[k] is False for k in tx.FLAGS))
        # Each call opens a fresh SQLite connection; separate service instances
        # reuse the same service-created temporary file, not in-memory state.
        reopened=self.s.connect();self.assertEqual(reopened.lookup("melnau"),a["lookup"])
        self.assertIsNone(reopened.lookup("mel"))
        b=fixture_command("edit",1,definition="青い男",old="美しい男",label="edit")
        edit=self.apply(b,reopened)
        self.assertEqual(edit["revision"],2)
        self.assertEqual(self.s.connect().lookup("melnau")["definition"],"青い男")
        with self.s._db() as db:
            self.assertEqual(db.execute("SELECT tokens FROM search_fts").fetchall(),[("melnau 青い男",)])
            self.assertEqual(db.execute("SELECT count(*) FROM search_fts WHERE search_fts MATCH ?",('"美しい男"',)).fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM search_fts WHERE search_fts MATCH ?",('"青い男"',)).fetchone()[0],1)
        revoke=fixture_command("revoke",2,definition="青い男",old="青い男",label="revoke")
        c=self.apply(revoke,self.s.connect());self.assertEqual(c["revision"],3)
        self.assertIsNone(c["lookup"]);self.assertIsNone(self.s.connect().lookup("melnau"))
        h=self.s.connect().history(self.initial["sense_id"])
        self.assertEqual([x["action"] for x in h],["approved","edited","revoked"])
        self.assertEqual([x["revision"] for x in h],[1,2,3])
        self.assertEqual([x["command_sha256"] for x in h],[tx.sha(tx.canonical(x)) for x in (self.initial,b,revoke)])
        with self.s._db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM search_fts").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT count(*) FROM synthetic_commands").fetchone()[0],3)
            self.assertEqual(db.execute("SELECT count(*) FROM approval_evidence").fetchone()[0],0)
        self.assert_rejected(fixture_command(label="new-id"),"retired_or_existing_sense")
        self.assert_rejected(fixture_command(sense_id="fixture-new",label="new-word"),"retired_or_existing_word")
        self.assert_rejected(fixture_command("edit",3,definition="再編集",old="青い男",label="after-revoke"),"inactive_sense")

    def test_replay_after_reconnect(self):
        sealed_original=sealed(self.s,self.initial)
        self.svc.apply(*sealed_original)
        with self.assertRaisesRegex(ValueError,"command_replayed"):
            self.s.connect().apply(*sealed_original)
        c=fixture_command("edit",1,definition="新しい定義",old="美しい男",label="fresh")
        for field,reason in (("nonce","nonce_conflict"),("approval_sha256","replayed_approval_sha256"),
                             ("packet_sha256","replayed_packet_sha256"),("action_sha256","replayed_action_sha256")):
            changed=dict(c,**{field:self.initial[field]})
            self.assert_rejected(changed,reason)
        self.assertEqual(len(self.s.connect().history(c["sense_id"])),1)
        self.assertEqual(self.apply(c,self.s.connect())["revision"],2)

    def test_stale_prior_and_candidate_bindings(self):
        self.apply(self.initial)
        self.assert_rejected(fixture_command("edit",2,definition="新しい定義",old="美しい男",label="stale"),"stale_revision")
        self.assert_rejected(fixture_command("edit",1,definition="新しい定義",old="異なる定義",label="old"),"prior_candidate_binding")
        c=fixture_command("edit",1,definition="新しい定義",old="美しい男",label="selected")
        self.assert_rejected(dict(c,selected_candidate_sha256=digest("other candidate")),"prior_candidate_binding")
        c=fixture_command("edit",1,word="blanu",definition="新しい定義",old="美しい男",label="word")
        self.assert_rejected(c,"prior_candidate_binding")
        self.assertEqual(len(self.svc.history(self.initial["sense_id"])),1)

    def test_permit_scope_and_rebinding(self):
        raw,pin,permit,permit_pin=sealed(self.s,self.initial)
        with tx.Sandbox() as other:
            with self.assertRaisesRegex(ValueError,"synthetic_permit_binding"):
                other.connect().apply(raw,pin,permit,permit_pin)
            self.assertIsNone(other.connect().lookup("melnau"))
        for change in ({"production_authorized":True},{"scope":"production"},
                       {"sandbox_id":digest("other")},{"mac":digest("fake")},{"decision":"authorized"}):
            altered=dict(tx.read_document(permit,permit_pin),**change)
            data=tx.canonical(altered)
            with self.assertRaises(ValueError):self.svc.apply(raw,pin,data,tx.sha(data))
        c=dict(self.initial,nonce=digest("other nonce"))
        cb=tx.canonical(c)
        with self.assertRaisesRegex(ValueError,"synthetic_permit_binding"):
            self.svc.apply(cb,tx.sha(cb),permit,permit_pin)
        self.assertIsNone(self.svc.lookup("melnau"))
        self.svc.apply(raw,pin,permit,permit_pin)

    def test_malicious_command_json_and_semantics(self):
        raw=tx.canonical(self.initial)
        for malformed in (raw+b" ",b'{"schema":1,"schema":1}',b'{"x":NaN}',b"\xff",b"{}",
                          b"["+raw+b"]",b" "* (tx.CAP+1)):
            with self.subTest(raw=malformed[:48]):
                with self.assertRaises((ValueError,UnicodeError)):
                    self.s.permit(malformed,tx.sha(malformed))
        for change in ({"schema":True},{"scope":"production"},{"evidence_kind":"external-claim"},
                       {"action":"execute"},{"expected_revision":True},{"expected_revision":1},
                       {"expected_current_definition":"old"},{"word":"melnau' OR 1=1"},
                       {"sense_id":"../real.sqlite"},{"definition":"bad\x00def"},
                       {"candidate_sha256":digest("incorrect")},{"nonce":"0"*64},
                       {"approval_sha256":"a"*63},{"action_sha256":"X"*64},{"production_authorized":True}):
            with self.subTest(change=change):
                c=dict(self.initial,**change);raw=tx.canonical(c)
                with self.assertRaises(ValueError):self.s.permit(raw,tx.sha(raw))
        self.assertIsNone(self.svc.lookup("melnau"))
        self.assertEqual(self.svc.history(self.initial["sense_id"]),[])

    def test_atomic_failure_retry(self):
        for label in ("after_nonce","after_history","after_fts","before_commit"):
            with self.subTest(label=label):
                command=sealed(self.s,self.initial)
                def fault(point):
                    if point==label:raise RuntimeError("synthetic injected fault")
                with patch.object(tx,"_checkpoint",side_effect=fault):
                    with self.assertRaisesRegex(RuntimeError,"injected fault"):self.svc.apply(*command)
                self.assertIsNone(self.s.connect().lookup("melnau"))
                self.assertEqual(self.s.connect().history(self.initial["sense_id"]),[])
                with self.s._db() as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM synthetic_commands").fetchone()[0],0)
                    self.assertEqual(db.execute("SELECT count(*) FROM search_fts").fetchone()[0],0)
        self.assertEqual(self.svc.apply(*command)["revision"],1)
        edit=fixture_command("edit",1,definition="新しい定義",old="美しい男",label="edit-retry")
        command=sealed(self.s,edit)
        def fault(point):
            if point=="after_fts":raise RuntimeError("synthetic injected fault")
        with patch.object(tx,"_checkpoint",side_effect=fault):
            with self.assertRaises(RuntimeError):self.svc.apply(*command)
        self.assertEqual(self.s.connect().lookup("melnau")["definition"],"美しい男")
        self.assertEqual(self.s.connect().apply(*command)["revision"],2)
        revoke=fixture_command("revoke",2,definition="新しい定義",old="新しい定義",label="revoke-retry")
        command=sealed(self.s,revoke)
        with patch.object(tx,"_checkpoint",side_effect=fault):
            with self.assertRaises(RuntimeError):self.svc.apply(*command)
        self.assertEqual(self.s.connect().lookup("melnau")["revision"],2)
        self.assertEqual(self.s.connect().apply(*command)["revision"],3)
        self.assertIsNone(self.s.connect().lookup("melnau"))

    def test_concurrent_expected_revision(self):
        self.apply(self.initial)
        commands=[sealed(self.s,fixture_command("edit",1,definition="定義"+str(i),old="美しい男",label="race"+str(i))) for i in (1,2)]
        barrier=threading.Barrier(2,timeout=5)
        def attempt(args):
            svc=self.s.connect();barrier.wait()
            try:return ("committed",svc.apply(*args))
            except ValueError as exc:return ("rejected",str(exc))
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(attempt,commands))
        self.assertEqual(sorted(x[0] for x in results),["committed","rejected"])
        loser=next(x for x in results if x[0]=="rejected")
        self.assertEqual(loser[1],"stale_revision")
        self.assertEqual(self.s.connect().lookup("melnau")["revision"],2)
        self.assertEqual(len(self.s.connect().history(self.initial["sense_id"])),2)
        with self.s._db() as db:self.assertEqual(db.execute("SELECT count(*) FROM synthetic_commands").fetchone()[0],2)

    def test_write_lock_contention_retry(self):
        command=sealed(self.s,self.initial)
        with self.s._db() as lock:
            lock.execute("BEGIN IMMEDIATE")
            try:
                with self.assertRaisesRegex(ValueError,"sqlite_contention_retry"):
                    self.s.connect().apply(*command)
            finally:lock.execute("ROLLBACK")
        self.assertEqual(self.s.connect().apply(*command)["revision"],1)

    def test_sandbox_lifetime_and_no_path_api(self):
        with tx.Sandbox() as sandbox:
            service=sandbox.connect()
            path=sandbox._path
            service.apply(*sealed(sandbox,self.initial))
            self.assertTrue(path.is_file())
        self.assertFalse(path.exists())
        with self.assertRaisesRegex(ValueError,"sandbox_closed"):service.lookup("melnau")
        with self.assertRaises(TypeError):tx.Sandbox(path)
        with self.assertRaises(ValueError):tx._Service(path)


if __name__=="__main__":unittest.main()

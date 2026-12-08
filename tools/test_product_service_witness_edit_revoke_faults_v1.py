"""Non-overlapping actual witness edit/revoke faults; owned synthetic only."""
import hashlib
from pathlib import Path
import stat
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
HELPER=ROOT/'tools/test_product_synthetic_service_witness_v2.py'
PIN=('998602c2dc44beb24a66a2bcf8884b699fbf3c74','2803dd3b39dbca6b3c0643e153567f2b424b837d15cc7b1d5b9bde044a39cd2f')
raw=HELPER.read_bytes()
assert (hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PIN
T=types.ModuleType('_fixed_service_witness_test');T.__file__=str(HELPER)
exec(compile(raw,str(HELPER),'exec',dont_inherit=True),T.__dict__)
M=T.M

def state_paths(s):
    owner=s.owner;c=s.restart;v3=c._v3(owner._sources)
    body=c._capsule(owner._capsule,owner._key,owner._root_id,owner._fixture_id)
    cap=body['v3_capability'];sandbox=owner._root/cap['sandbox_name']
    db=sandbox/'synthetic.sqlite';marker=owner._root/v3.MARKER
    assert {p.name for p in owner._root.iterdir()}=={sandbox.name,marker.name}
    for p in (db,marker):
        st=p.lstat();assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p
    return v3,db,marker,sandbox

def snapshot(db,marker,sandbox):
    assert {p.name for p in sandbox.iterdir()}=={db.name}
    return db.read_bytes(),marker.read_bytes()

def recovered_snapshot(db,marker,sandbox):
    # A killed SQLite writer can leave a cold rollback journal. Do not
    # delete it ourselves or equate its existence with a committed write.
    # The actual restarted read must have restored the owned DB, and any
    # remaining journal must be a regular, non-hot SQLite-owned file.
    journal=sandbox/(db.name+'-journal')
    names={p.name for p in sandbox.iterdir()}
    assert names in ({db.name},{db.name,journal.name})
    if journal.name in names:
        st=journal.lstat()
        assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and journal.resolve()==journal
        with journal.open('rb') as f:header=f.read(8)
        assert st.st_size<=512 or header==bytes(8),'unexpected active rollback journal'
        print('post-crash journal retained: bytes='+str(st.st_size)+'; header='+header.hex(),flush=True)
    else:print('post-crash journal absent after actual read',flush=True)
    return db.read_bytes(),marker.read_bytes()

class Tests(unittest.TestCase):
    def test_edit_after_history_exit_rollback_retry_and_replay(self):
        with T.fixture_session() as s:
            self.assertTrue(T.dispatch(s)['service_witness_verified'])
            owner=s.owner;v3,db,marker,sandbox=state_paths(s)
            before=snapshot(db,marker,sandbox);old=s.actual_state()
            good=T.capture_without_dispatch(s,'edit','合成改訂')
            self.assertEqual(good['command']['expected_revision'],1)
            r=T.apply_bundle(owner,good,fault='after_history')
            lost=r['service'];self.assertEqual(lost['status'],'service_lost')
            self.assertEqual(lost['service_exit_code'],v3.CRASH_CODES['after_history'])
            self.assertIs(lost['transaction_outcome_known'],False)
            # Actual subsequent service processes read/recover the owned DB.
            self.assertEqual(s.actual_state(),old)
            self.assertEqual(recovered_snapshot(db,marker,sandbox),before)
            r=T.apply_bundle(owner,good);committed=r['service']
            self.assertEqual(committed['status'],'completed')
            self.assertIs(committed['service_witness_verified'],True)
            self.assertEqual(committed['result']['revision'],2)
            self.assertIs(committed['result']['synthetic_transaction_committed'],True)
            h,found=s.actual_state();self.assertEqual(h[:-1],old[0])
            self.assertEqual(found['definition'],'合成改訂')
            self.assertEqual(h[-1]['command_sha256'],M.sha(M.canonical(good['command'])))
            after=snapshot(db,marker,sandbox)
            r=T.apply_bundle(owner,good);self.assertEqual(r['service']['status'],'rejected')
            self.assertEqual(r['service']['reason'],'service_witness_live_state')
            self.assertEqual(s.actual_state(),(h,found));self.assertEqual(snapshot(db,marker,sandbox),after)
        print('actual witness edit after_history exit; DB/marker byte rollback; retry revision2 once; replay denied',flush=True)

    def test_revoke_after_commit_exit_reconcile_and_replay(self):
        # Build a separate valid adoption proof in a distinct fixture before
        # opening the target owner; nested fixed importers are forbidden.
        with T.fixture_session() as other:
            new=T.capture_without_dispatch(other)
        with T.fixture_session() as s:
            self.assertTrue(T.dispatch(s)['service_witness_verified'])
            owner=s.owner;v3,db,marker,sandbox=state_paths(s)
            before=snapshot(db,marker,sandbox);old=s.actual_state()
            good=T.capture_without_dispatch(s,'revoke',T.QUERY)
            self.assertEqual(good['command']['expected_revision'],1)
            r=T.apply_bundle(owner,good,fault='after_commit')
            lost=r['service'];self.assertEqual(lost['status'],'service_lost')
            self.assertEqual(lost['service_exit_code'],v3.CRASH_CODES['after_commit'])
            self.assertIs(lost['transaction_outcome_known'],False)
            h,found=s.actual_state()
            self.assertEqual(h[:-1],old[0]);self.assertEqual(len(h),2)
            self.assertEqual(h[-1]['action'],'revoked')
            self.assertEqual(h[-1]['command_sha256'],M.sha(M.canonical(good['command'])))
            self.assertIsNone(found)
            after=snapshot(db,marker,sandbox);self.assertNotEqual(after[0],before[0])
            self.assertEqual(after[1],before[1])
            r=T.apply_bundle(owner,good);self.assertEqual(r['service']['status'],'rejected')
            self.assertEqual(r['service']['reason'],'service_witness_live_state')
            self.assertEqual(s.actual_state(),(h,None));self.assertEqual(snapshot(db,marker,sandbox),after)
            # A separately prepared adoption proof is valid in its own empty
            # fixture only, not after this owner's recorded word revocation.
            self.assertNotEqual(new['command']['nonce'],good['command']['nonce'])
            r=T.apply_bundle(owner,new);self.assertEqual(r['service']['status'],'rejected')
            self.assertIn(r['service']['reason'],('service_witness_live_state','retired_or_existing_word'))
            self.assertEqual(s.actual_state(),(h,None));self.assertEqual(snapshot(db,marker,sandbox),after)
        print('actual witness revoke after_commit exit; durable revision2 and empty FTS lookup; replay and new adoption denied',flush=True)

if __name__=='__main__':unittest.main(verbosity=2)

"""Competing distinct v7 proofs and actual live fixture tamper denial.

Trusted test observation only. Shared custodian serializes its own apply
calls; this is not a multi-custodian or hostile-process locking claim.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import threading
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).absolute().parent
PINS={
 'test_product_synthetic_service_witness_v2.py':('998602c2dc44beb24a66a2bcf8884b699fbf3c74','2803dd3b39dbca6b3c0643e153567f2b424b837d15cc7b1d5b9bde044a39cd2f'),
 'run_product_synthetic_operation_boundary_v7.py':('4e5216949e2963766faf9def3befa5bf054b3703','bd867ddb6c2858a39087d6b944d6957d38f2f179be05d167568ee5d3ac15c358'),
 'product_synthetic_service_witness_v2.py':('75bb5d7a4cab41c7386d8a3db5a45a67eda3ae9c','edc0ac02c49f43a31a48ebfcdf765fab534e30d6a016fac5c655658554e8986d'),
 'product_synthetic_operation_witness_v1.py':('3b4cd14b1ce54f17bf8e2efb5996b7c7f08aefaf','7c65bdc142b11d9f156a182b7f2a51d3677040f36a0244cee4f455d698555920'),
}
def load_fixture():
    raw={}
    for n,p in PINS.items():
        b=(ROOT/n).read_bytes()
        if (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())!=p:
            raise ValueError('source pin')
        raw[n]=b
    n='test_product_synthetic_service_witness_v2.py'
    f=types.ModuleType('_fixed_competing_proof_fixture');f.__file__=str(ROOT/n)
    exec(compile(raw[n],f.__file__,'exec'),f.__dict__)
    return f
F=load_fixture()
M=F.M

def proof_for(s,definition):
    """Actual operation constructor/consent/execute, observed before dispatch.

    The prior test stop intentionally poisons the session. To create a second
    independent proof use a fresh Operation constructed on the same immutable
    reviewed baseline and actual history/current, not a reset of its approval.
    This test-only observation uses the exact command generation path.
    """
    v=s.v
    s.unchanged()
    op=M.Operation(s,'edit',definition)
    # Isolate the test observation's pending operation; no service is called
    # here and the ordinary production session transition is not replaced.
    s.pending=op
    try:
        a=op.consent('承認')
        assert op.execute(a,'実行')
        captured=[]
        def stop(bundle,*args):
            captured.append(copy.deepcopy(bundle))
            raise ValueError('test_stop')
        with patch.object(M,'witness',side_effect=stop):
            try:op.dispatch(json.loads(op.receipt),op.packet,json.loads(op.stage),a[0],op.review)
            except ValueError as exc:
                if str(exc)!='test_stop':raise
            else:raise AssertionError('not stopped')
        assert len(captured)==1 and s.failed and op.used
        return captured[0]
    finally:
        # Test-only reset after known pre-service stop. No production retry
        # or unknown outcome recovery claim.
        s.pending=None;s.failed=False

def owned_db(s):
    h=s.owner;c=s.restart;v3=c._v3(h._sources)
    body=c._capsule(h._capsule,h._key,h._root_id,h._fixture_id)
    v3._parent(h._root,h._root_id)
    tx=v3._load(v3.PRIOR98,h._sources[v3.PRIOR98])
    prior=v3._load(v3.PRIOR99,h._sources[v3.PRIOR99])
    with patch('tempfile.tempdir',str(h._root)):
        o,_=v3._attach(h._root,h._root_id,body['v3_capability'],bytes.fromhex(body['v3_secret']),tx,prior)
    return sqlite3.connect(o._path.as_uri()+'?mode=rw',uri=True,isolation_level=None)

def rows(db):
    return {t:db.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall()
        for t in ('synthetic_commands','approval_history','senses','approval_evidence','search_fts')}

class Tests(unittest.TestCase):
    def test_distinct_competing_edits(self):
        with F.fixture_session() as s:
            self.assertTrue(F.dispatch(s)['service_witness_verified'])
            old=s.actual_state()
            proofs=[proof_for(s,d) for d in ('alphaedit','betaedit')]
            self.assertEqual(s.actual_state(),old)
            a,b=[p['command'] for p in proofs]
            self.assertEqual(a['expected_revision'],1);self.assertEqual(b['expected_revision'],1)
            self.assertEqual(a['sense_id'],b['sense_id'])
            for key in ('nonce','packet_sha256','approval_sha256','action_sha256','runtime_input_binding_sha256','candidate_sha256'):
                self.assertNotEqual(a[key],b[key],key)
            for proof in proofs:
                c=proof['command']
                self.assertEqual(M.witness(proof,M.sha(M.canonical(c)),'edit',1,M.sha(M.canonical(proof['g0_manifest']))),M.sha(M.canonical(proof)))
            gate=threading.Barrier(2)
            def attempt(p):
                gate.wait(timeout=10)
                return F.apply_bundle(s.owner,p)
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures=[pool.submit(attempt,p) for p in proofs]
                out=[f.result(timeout=300) for f in futures]
            self.assertTrue(all(x['status']=='completed' for x in out),out)
            status=[x['service']['status'] for x in out]
            self.assertCountEqual(status,['completed','rejected'])
            win=status.index('completed');lose=1-win
            self.assertEqual(out[lose]['service']['reason'],'service_witness_live_state')
            self.assertTrue(out[win]['service']['service_witness_verified'])
            self.assertNotEqual(out[0]['service']['service_instance'],out[1]['service']['service_instance'])
            history,current=s.actual_state()
            self.assertEqual(len(history),2);self.assertEqual(history[:1],old[0])
            winner=proofs[win]['command'];loser=proofs[lose]['command']
            self.assertEqual(history[-1]['command_sha256'],M.sha(M.canonical(winner)))
            self.assertEqual(current['revision'],2);self.assertEqual(current['definition'],winner['definition'])
            with closing(owned_db(s)) as db:
                state=rows(db)
                self.assertEqual([len(state[k]) for k in state],[2,2,1,1,1])
                self.assertEqual(db.execute('SELECT tokens FROM search_fts').fetchall(),[(winner['word']+' '+winner['definition'],)])
                for term,n in ((winner['definition'],1),(loser['definition'],0)):
                    self.assertEqual(db.execute('SELECT count(*) FROM search_fts WHERE search_fts MATCH ?',('"'+term+'"',)).fetchone()[0],n)
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(),[('ok',)])
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
            for proof in (proofs[win],proofs[lose]):
                rejected=F.apply_bundle(s.owner,proof)
                self.assertEqual(rejected['service']['status'],'rejected')
                self.assertEqual(rejected['service']['reason'],'service_witness_live_state')
            self.assertEqual(s.actual_state(),(history,current))
            with closing(owned_db(s)) as db:self.assertEqual(rows(db),state)
            print('competing edits: one commit, one stale rejection, both retries denied; revision=2 census=2/2/1/1/1',flush=True)

    def test_live_journal_and_fts_tamper(self):
        with F.fixture_session() as s:
            self.assertTrue(F.dispatch(s)['service_witness_verified'])
            proof=proof_for(s,'alphaedit')
            before=s.actual_state()
            with closing(owned_db(s)) as db:original=rows(db)
            cases=(
                ('UPDATE synthetic_commands SET authorization_sha256=?',('a'*64,), 'journal_permit_binding',
                 'UPDATE synthetic_commands SET authorization_sha256=?',(before[0][0]['authorization_sha256'],)),
                ('UPDATE approval_history SET definition=?',('tamperedhistory',),'history_command_binding',
                 'UPDATE approval_history SET definition=?',(before[0][0]['definition'],)),
                ('UPDATE search_fts SET tokens=?',('melnau tamperedfts',),'fts_exact_binding',
                 'UPDATE search_fts SET tokens=?',(before[1]['word']+' '+before[1]['definition'],)),
            )
            for sql,args,reason,restore,restore_args in cases:
                with self.subTest(reason=reason):
                    with closing(owned_db(s)) as db:
                        db.execute(sql,args);tampered=rows(db)
                    out=F.apply_bundle(s.owner,proof)
                    self.assertEqual(out['status'],'completed',out)
                    self.assertEqual(out['service']['status'],'rejected',out)
                    self.assertEqual(out['service']['reason'],reason)
                    with closing(owned_db(s)) as db:
                        self.assertEqual(rows(db),tampered)
                        db.execute(restore,restore_args)
                        self.assertEqual(rows(db),original)
                    self.assertEqual(s.actual_state(),before)
                    print('actual tamper rejected: '+reason+'; no partial commit',flush=True)

if __name__=='__main__':
    if not(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):raise RuntimeError('use python -I -B -S')
    unittest.main(verbosity=2)


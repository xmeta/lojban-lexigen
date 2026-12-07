"""Actual lease failure and exact retained-ticket boundary; synthetic only."""
import hashlib
import json
from pathlib import Path
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
PINS={
 'tools/product_synthetic_owner_scoped_lease_v1.py':('3cba1c0f3bd58679739bfc4441d644a50575fe26','f908d226b1d8201ef2e76074378856c8bea758b6b860d167e540bdf2bbc40a86'),
 'tools/test_product_synthetic_service_witness_v2.py':('e0999876a7fb1f4dead923b491701f8f86e7c975','e145ce4c2380504fdf36fd11813326c5af08ea459109e7dabdfc0edddae1037d')}
def load(n):
    p=ROOT/n;b=p.read_bytes()
    assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())==PINS[n]
    m=types.ModuleType('_fixed_'+p.stem);m.__file__=str(p);exec(compile(b,str(p),'exec',dont_inherit=True),m.__dict__);return m
L=load('tools/product_synthetic_owner_scoped_lease_v1.py')
T=load('tools/test_product_synthetic_service_witness_v2.py')
C=L.canonical;H=L.sha
def proof():
    with T.fixture_session() as s:
        p=T.capture_without_dispatch(s)
        assert s.owner is None
    raw=C(p);c=p['command']
    return raw,H(raw),H(C(c)),c['sense_id'],c['word']
def files(owner):
    o=owner._owner;v3=owner._v3
    cap=owner._h._capsule(o._capsule,o._key,o._root_id,o._fixture_id)
    folder=o._root/cap['v3_capability']['sandbox_name']
    return folder/'synthetic.sqlite',o._root/v3.MARKER
def snapshot(owner):
    db,marker=files(owner)
    return db.read_bytes(),marker.read_bytes(),owner._owner._launch_count

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.first=proof();cls.second=proof()
    def test_retained_ticket_and_rehashed_proof(self):
        raw,pin,cp,sense,word=self.first
        with L.ScopedCustodian() as a:
            before=snapshot(a)
            with self.assertRaisesRegex(ValueError,'command pin'):a.issue(raw,pin,'1'*64)
            self.assertEqual(snapshot(a),before)
            forged=json.loads(raw);forged['review']['stage_sha256']='1'*64
            forged=C(forged)
            with self.assertRaisesRegex(ValueError,'actual witness rejected'):a.issue(forged,H(forged),cp)
            self.assertEqual(snapshot(a),before)
            ticket=a.issue(raw,pin,cp);before=snapshot(a)
            # Test-only access to the local key proves the byte-retention check
            # is independent of MAC validity. It is NOT a same-user boundary.
            body=a._h.unsigned(json.loads(ticket),a._owner._key,'test ticket')
            body['lease_id']='1'*64 if body['lease_id']!='1'*64 else '2'*64
            resealed=C(a._h.sign(body,a._owner._key))
            with self.assertRaisesRegex(ValueError,'lease absent or consumed'):a.apply(resealed)
            self.assertEqual(snapshot(a),before)
            out=a.apply(ticket)
            self.assertTrue(out['lease_consumed'])
            self.assertEqual(out['result']['service']['result']['revision'],1)
        print('repinned false proof and MAC-valid nonretained ticket denied before any target mutation',flush=True)
    def test_service_exit_consumes_ticket(self):
        raw,pin,cp,sense,word=self.first
        new,np,nc,ns,nw=self.second
        self.assertNotEqual(cp,nc);self.assertEqual((ns,nw),(sense,word))
        with L.ScopedCustodian() as a:
            t=a.issue(raw,pin,cp);before=snapshot(a)
            out=a.apply(t,fault='after_history')
            self.assertTrue(out['lease_consumed'])
            fault=out['result']['service'];self.assertEqual(fault['status'],'service_lost')
            self.assertIs(fault['transaction_outcome_known'],False);self.assertEqual(fault['service_exit_code'],73)
            self.assertEqual(a.history(sense),[]);self.assertIsNone(a.lookup(word))
            self.assertEqual(snapshot(a)[:2],before[:2])
            before_retry=snapshot(a)
            with self.assertRaisesRegex(ValueError,'lease absent or consumed'):a.apply(t)
            with self.assertRaisesRegex(ValueError,'proof already issued'):a.issue(raw,pin,cp)
            self.assertEqual(snapshot(a),before_retry)
            # Fresh independently prepared synthetic operation, not auto-retry.
            nt=a.issue(new,np,nc);out=a.apply(nt,fault='after_commit')
            self.assertTrue(out['lease_consumed'])
            fault=out['result']['service'];self.assertEqual(fault['status'],'service_lost')
            self.assertIs(fault['transaction_outcome_known'],False);self.assertEqual(fault['service_exit_code'],75)
            h=a.history(sense);self.assertEqual(len(h),1);self.assertEqual(h[0]['command_sha256'],nc)
            self.assertEqual(a.lookup(word)['revision'],1)
            before=snapshot(a)
            with self.assertRaisesRegex(ValueError,'lease absent or consumed'):a.apply(nt)
            with self.assertRaisesRegex(ValueError,'proof already issued'):a.issue(new,np,nc)
            self.assertEqual(snapshot(a),before)
            db,_=files(a);self.assertFalse(db.with_name(db.name+'-journal').exists())
        print('actual service exits: rollback then fresh explicit issuance, committed readback, no ticket retry',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)

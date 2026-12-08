"""Actual witness, owner-local lease, real service, separate disposable DBs."""
import copy
import hashlib
import json
from pathlib import Path
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
PINS={
 'tools/product_synthetic_owner_scoped_lease_v1.py':('113e45e134ab7df3190ec8b5139280532f82c968','6863a67c4968de3e1fa89dbb2488c5591c782940421490e0a73f8be8c8be089d'),
 'tools/test_product_synthetic_service_witness_v2.py':('998602c2dc44beb24a66a2bcf8884b699fbf3c74','2803dd3b39dbca6b3c0643e153567f2b424b837d15cc7b1d5b9bde044a39cd2f')}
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

def snapshot(owner):
    o=owner._owner;v3=owner._v3
    body=owner._h._capsule(o._capsule,o._key,o._root_id,o._fixture_id)
    folder=o._root/body['v3_capability']['sandbox_name']
    db=folder/'synthetic.sqlite';marker=o._root/v3.MARKER
    assert {p.name for p in folder.iterdir()}=={db.name}
    return db.read_bytes(),marker.read_bytes(),o._launch_count

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.proof=proof()
    def test_foreign_stale_and_consumed_lease(self):
        raw,pin,cp,sense,word=self.proof
        with L.ScopedCustodian() as a,L.ScopedCustodian() as b:
            # Same raw synthetic proof can be deliberately issued by two
            # trusted local owners; it is not an external principal.
            ta=a.issue(raw,pin,cp);tb=b.issue(raw,pin,cp)
            self.assertNotEqual(ta,tb)
            before=snapshot(b)
            with self.assertRaisesRegex(ValueError,'owner lease mac'):b.apply(ta)
            forged=json.loads(tb);forged['generation']+=1
            with self.assertRaisesRegex(ValueError,'owner lease mac'):b.apply(C(forged))
            self.assertEqual(snapshot(b),before)
            self.assertEqual(b.history(sense),[])
            before=snapshot(b)
            with self.assertRaisesRegex(ValueError,'stale owner lease'):b.apply(tb)
            self.assertEqual(snapshot(b),before)
            b.discard()
            with self.assertRaisesRegex(ValueError,'proof already issued'):b.issue(raw,pin,cp)
            result=a.apply(ta);self.assertTrue(result['lease_consumed'])
            for k,v in L.FLAGS.items():self.assertIs(result[k],v,k)
            s=result['result']['service'];self.assertEqual(s['status'],'completed')
            self.assertIs(s['service_witness_verified'],True);self.assertEqual(s['result']['revision'],1)
            self.assertEqual(s['witness_command_sha256'],cp);self.assertEqual(s['witness_bundle_sha256'],pin)
            after=snapshot(a)
            with self.assertRaisesRegex(ValueError,'lease absent or consumed'):a.apply(ta)
            self.assertEqual(snapshot(a),after)
            self.assertEqual(a.lookup(word)['revision'],1);self.assertIsNone(b.lookup(word))
        print('actual separate owned DBs: foreign/tampered/stale/consumed lease denied; one own commit',flush=True)
    def test_ack_loss_consumes_lease_and_actual_read_reconciles(self):
        raw,pin,cp,sense,word=self.proof
        with L.ScopedCustodian() as a:
            ticket=a.issue(raw,pin,cp)
            result=a.apply(ticket,harness_ack_loss=True)
            self.assertIs(result['lease_consumed'],True)
            self.assertEqual(result['result']['status'],'harness_lost')
            self.assertIs(result['result']['transaction_outcome_known'],False)
            h=a.history(sense);self.assertEqual(len(h),1);self.assertEqual(h[0]['command_sha256'],cp)
            self.assertEqual(a.lookup(word)['revision'],1)
            before=snapshot(a)
            with self.assertRaisesRegex(ValueError,'lease absent or consumed'):a.apply(ticket)
            with self.assertRaisesRegex(ValueError,'proof already issued'):a.issue(raw,pin,cp)
            self.assertEqual(snapshot(a),before)
        with self.assertRaisesRegex(ValueError,'custodian_closed'):a.apply(ticket)
        print('actual harness ACK loss: lease consumed before launch, durable readback, no reissue or lost-owner recovery',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)

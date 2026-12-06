"""Real managed revoke and cross-operation wheel subject separation, synthetic only."""
import copy
import hashlib
from pathlib import Path
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parent
PINS={
 'test_product_managed_entry_v8.py':('d86e950894977ebdc8b132c9afba1887eede0060','e3f6ba5b78d3b7f40ea14707d3c0b772e13222d3549023992f37b45d0b093683'),
 'test_product_wheel_claim_subject_v1.py':('3acf75c0e3bb2b84b3020774e2089b6adaec055e','24b3595645f21369f8d65f712dfef4f133346bb613b22e77fdbdc37baad627b0'),
 'product_wheel_claim_subject_v1.py':('840195de73334cf67d25776ec5fa02692a1c3142','7cfd9dc0208fa45a21817058bf740d2223b314892ccf629bff14625b7e165d1b'),
 'run_product_managed_entry_v8.py':('f9185019035f386843c402d64e4b08a5443b2662','281a492b5c3db25f7cd0faefb55c4ee93e9fabebd0ac9b67212b039e67dde1fc'),
 'test_product_complete_external_request_v1.py':('706bd2a40e44e3e337b3007e1724cae1411029b8','171b5a3c027df3f0d928201161b7d8c5027f1d25f2df6304909d3d316c7f3daa'),
}
def load():
    raw={}
    for n,pin in PINS.items():
        b=(ROOT/n).read_bytes()
        if (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())!=pin:
            raise ValueError('fixed helper pin')
        raw[n]=b
    n='test_product_managed_entry_v8.py'
    m=types.ModuleType('_fixed_managed_v8_helpers');m.__file__=str(ROOT/n)
    exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
    return m
M=load();T=M.T;W=M.W;A=T.T.A;C=W.canonical;H=W.sha
SETUP='美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n'

class Tests(unittest.TestCase):
    def managed(self,route,data,args):
        raw=C(data);rc,events=M.cli([route,H(raw),*args],raw)
        self.assertEqual(rc,2);out,=events;return out
    def denied(self,out,flags=W.FLAGS):
        self.assertEqual(out['status'],'BLOCKED');self.assertEqual(out['admission'],'DENIED')
        for k,v in flags.items():self.assertIs(out[k],v,k)
    def prepare_operation(self,op,managed):
        route='prepare-external-revoke' if op=='revoke' else 'prepare-external'
        rc,events=M.cli([route],(SETUP+('承認\n実行\n' if op=='revoke' else '')).encode('utf8'))
        self.assertEqual(rc,2);e=events[-1];self.assertEqual(e['status'],'BLOCKED_REQUEST_PREPARED',e)
        if op=='revoke':
            self.assertIs(e['synthetic_setup_committed'],True)
            self.assertIs(e['target_fixture_bytes_unchanged'],True)
            self.assertIs(e['target_mutation_dispatched'],False)
        else:
            for k in ('service_invoked','service_db_created','service_db_opened'):self.assertIs(e[k],False)
        data,args=T.T.fixture(e);raw=C(data)
        prior=self.managed('prepare-complete-external',data,args) if managed else A.prepare(raw,H(raw),*args)
        self.denied(prior,A.FLAGS)
        j=prior['request']['joint_request'];self.assertEqual((j['operation'],j['expected_revision']),(op,1 if op=='revoke' else 0))
        self.assertEqual(j['nonce'],e['proof']['packet']['nonce'])
        self.assertEqual(j['proof_sha256'],e['proof_sha256'])
        if managed:
            b=dict(schema=1,scope=A.SCOPE,evidence=data,request=prior['request'],envelope=T.T.envelope(prior['request_sha256']))
            checked=self.managed('complete-external-authorization',b,(*args,prior['request_sha256']))
            self.denied(checked,A.FLAGS);self.assertTrue(checked['signature_structure_checked'])
            self.assertEqual(checked['phase'],'pre-dispatch-denied')
        _,mods=W.load();projection=W.projection(data,mods[W.LEDGER])
        claims=T.claims(projection,prior['request_sha256'])
        d=dict(schema=1,scope=W.SCOPE,complete_evidence=data,wheel_claims=claims)
        args=(*args,prior['request_sha256'],H(C(claims)));raw=C(d)
        out=self.managed('prepare-wheel-claims',d,args) if managed else W.prepare(raw,H(raw),*args)
        self.denied(out);self.assertEqual(out['operation'],op);self.assertEqual(out['selected_union_count'],35)
        self.assertEqual(out['request']['domain'],W.DOMAIN);self.assertEqual(out['request']['audience'],W.AUDIENCE)
        self.assertEqual(out['selected_role_counts'],{'generation':34,'embedding':25})
        self.assertFalse(out['signature_structure_checked'])
        b=dict(schema=1,scope=W.SCOPE,evidence=d,request=out['request'],envelope=T.envelope(out['request_sha256']))
        raw=C(b)
        checked=self.managed('wheel-claim-authorization',b,(*args,out['request_sha256'])) if managed else W.intake(raw,H(raw),*args,out['request_sha256'])
        self.denied(checked);self.assertTrue(checked['signature_structure_checked'])
        self.assertEqual(checked['request'],out['request']);self.assertEqual(checked['phase'],'pre-dispatch-denied')
        for k in ('wheel_archive_notice_audit','wheel_execution_permission','wheel_redistribution_permission'):self.assertEqual(checked[k],'0/35')
        print('actual '+op+' complete and wheel prepare/intake denied; revision '+str(j['expected_revision']),flush=True)
        return d,args,out
    def test_actual_revoke_and_independent_adopt_cross_operation(self):
        revoke,ra,r=self.prepare_operation('revoke',True)
        adopt,aa,a=self.prepare_operation('adopt',False)
        self.assertNotEqual(r['request_sha256'],a['request_sha256'])
        self.assertNotEqual(ra[0],aa[0]);self.assertNotEqual(ra[-2],aa[-2])
        self.assertNotEqual(r['request']['complete_request']['joint_request']['nonce'],a['request']['complete_request']['joint_request']['nonce'])
        # Valid other-operation claims, with their actual claim digest, must
        # not be accepted against the revoke complete evidence and pins.
        bad=dict(revoke,wheel_claims=copy.deepcopy(adopt['wheel_claims']))
        args=(*ra[:-1],H(C(bad['wheel_claims'])));raw=C(bad)
        with self.assertRaisesRegex(ValueError,'claim scope/binding'):W.prepare(raw,H(raw),*args)
        # A coherent reattachment of prospective labels is structurally valid
        # for the new operation, but can never reuse the old wheel subject.
        bad['wheel_claims']['complete_request_sha256']=ra[-2]
        args=(*ra[:-1],H(C(bad['wheel_claims'])));raw=C(bad)
        new=W.prepare(raw,H(raw),*args);self.denied(new)
        self.assertNotEqual(new['request_sha256'],a['request_sha256'])
        b=dict(schema=1,scope=W.SCOPE,evidence=bad,request=a['request'],envelope=T.envelope(a['request_sha256']))
        raw=C(b)
        with self.assertRaisesRegex(ValueError,'recomputed wheel subject'):
            W.intake(raw,H(raw),*args,a['request_sha256'])
        # The exact prior complete subject itself cannot stand in for the
        # new wheel-domain request, even when coherently hashed.
        old=r['request']['complete_request'];pin=H(C(old))
        b=dict(schema=1,scope=W.SCOPE,evidence=revoke,request=old,envelope=T.envelope(pin));raw=C(b)
        with self.assertRaisesRegex(ValueError,'recomputed wheel subject'):W.intake(raw,H(raw),*ra,pin)
        print('cross-operation claim rejected; reattached claims require new wheel subject; old complete subject rejected',flush=True)

if __name__=='__main__':
    if not(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):raise RuntimeError('isolated test')
    unittest.main(verbosity=2)


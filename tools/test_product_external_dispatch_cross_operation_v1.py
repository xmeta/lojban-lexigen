"""Actual distinct edit/revoke final admission subjects; synthetic only."""
import hashlib
from pathlib import Path
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
HELPER=ROOT/'tools/test_product_external_dispatch_admission_v1.py'
PIN=('2448bc3d91b8ede1f206cbf10b08904625a970e0','55dbe99c47fe1917a66a63acdf90710cda1fb1e318a931a8fe319d90dac273c1')
raw=HELPER.read_bytes()
assert (hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PIN
T=types.ModuleType('_fixed_final_dispatch_test');T.__file__=str(HELPER)
exec(compile(raw,str(HELPER),'exec',dont_inherit=True),T.__dict__)
A,F,C,H=T.A,T.F,T.C,T.H
W=F.W;D=F.D;M=F.M
SETUP='美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n'

class Tests(unittest.TestCase):
    def prepare_operation(self,op):
        route='prepare-external-'+op
        lines=SETUP+('合成改訂\n承認\n実行\n' if op=='edit' else '承認\n実行\n')
        rc,events=M.cli([route],lines.encode('utf8'));self.assertEqual(rc,2)
        e=events[-1];self.assertEqual(e['status'],'BLOCKED_REQUEST_PREPARED')
        self.assertIs(e['synthetic_setup_committed'],True)
        self.assertIs(e['target_fixture_bytes_unchanged'],True)
        self.assertIs(e['target_mutation_dispatched'],False)
        data,args=F.T.T.fixture(e);raw=C(data)
        complete=F.T.T.A.prepare(raw,H(raw),*args)
        self.assertEqual(complete['operation'],op)
        _,mods=W.load();projection=W.projection(data,mods[W.LEDGER])
        claims=F.T.claims(projection,complete['request_sha256'])
        evidence=dict(schema=1,scope=W.SCOPE,complete_evidence=data,wheel_claims=claims)
        raw=C(evidence);args=(*args,complete['request_sha256'],H(C(claims)))
        wheel=W.prepare(raw,H(raw),*args)
        args=(*args,wheel['request_sha256'])
        diagnostic=D.prepare(raw,H(raw),*args)
        self.assertEqual(diagnostic['operation'],op)
        bundle=dict(schema=1,scope=D.SCOPE,wheel_evidence=evidence,diagnostic=diagnostic['diagnostic'])
        command_pin=H(C(e['proof']['command']))
        args=(*args,diagnostic['diagnostic_sha256'],command_pin)
        raw=C(bundle);out=A.prepare(raw,H(raw),*args);request=out['request']
        self.assertEqual((request['operation'],request['expected_revision']),(op,1))
        self.assertEqual(request['command_sha256'],command_pin)
        self.assertEqual(request['nonce'],e['proof']['packet']['nonce'])
        intake=dict(schema=1,scope=A.SCOPE,diagnostic_bundle=bundle,request=request,envelope=T.envelope(out['request_sha256']))
        raw=C(intake)
        if op=='revoke':
            rc,checked=T.cli('admit',intake,(*args,out['request_sha256']))
            self.assertEqual(rc,2)
        else:checked=A.admit(raw,H(raw),*args,out['request_sha256'])
        self.assertEqual((checked['status'],checked['admission'],checked['phase']),('BLOCKED','DENIED','pre-dispatch-denied'))
        self.assertEqual(checked['request'],request);self.assertTrue(checked['signature_structure_checked'])
        for k,v in A.FLAGS.items():self.assertIs(checked[k],v,k)
        print('actual '+op+' final admission subject denied; revision1, target never dispatched',flush=True)
        return intake,args,out
    def test_actual_edit_and_revoke_final_subject_separation(self):
        edit,ea,e=self.prepare_operation('edit')
        revoke,ra,r=self.prepare_operation('revoke')
        self.assertNotEqual(e['request_sha256'],r['request_sha256'])
        self.assertNotEqual(e['request']['nonce'],r['request']['nonce'])
        self.assertNotEqual(e['request']['command_sha256'],r['request']['command_sha256'])
        # Use the independently valid edit subject and its actual envelope
        # with correctly pinned revoke evidence: fresh outer digest cannot
        # transfer authorization to another action.
        bad=dict(revoke,request=edit['request'],envelope=edit['envelope']);raw=C(bad)
        with self.assertRaisesRegex(ValueError,'recomputed dispatch subject'):
            A.admit(raw,H(raw),*ra,e['request_sha256'])
        print('independently valid edit final subject rejected for revoke; fresh outer digest insufficient',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)

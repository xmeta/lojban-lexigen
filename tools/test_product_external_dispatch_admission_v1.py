"""Final external pre-dispatch subject with actual v9 operation proof."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
PINS={
 'tools/product_external_dispatch_admission_v1.py':('f35b97c5c5c3b5fd3450b13c0ed2acd82da87a80','dc400cb54dd6c590afe4b60f426a5d83d422b4d9f61913a0cdf4b150debbe7e0'),
 'tools/test_product_onnx_operation_diagnostic_v1.py':('733c09dd52a86585ed06fac6f0f734f3fc3f60a1','f32a7c31a3bac42421fe0dbf21f27afd345e01c635cb349fdd334e3e9e5b755d')}
def load(n):
    p=ROOT/n;b=p.read_bytes()
    assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())==PINS[n]
    m=types.ModuleType('_fixed_'+p.stem);m.__file__=str(p);exec(compile(b,str(p),'exec',dont_inherit=True),m.__dict__);return m
A=load('tools/product_external_dispatch_admission_v1.py')
F=load('tools/test_product_onnx_operation_diagnostic_v1.py')
C=A.canonical;H=A.sha
def envelope(pin):
    return dict(protected=dict(schema=1,domain=A.DOMAIN,audience=A.AUDIENCE,algorithm='Ed25519',
        issuer='unverified-fixture',key_id='unverified-fixture-key',issued_at=0,not_before=0,expires_at=300,
        request_sha256=pin),signature_b64=base64.b64encode(bytes(64)).decode('ascii'))
def cli(route,d,args):
    raw=C(d);p=subprocess.run([sys.executable,'-I','-B','-S',A.__file__,route,H(raw),*args],
        input=raw,cwd=ROOT,capture_output=True,timeout=300)
    if p.stderr:raise AssertionError('unexpected CLI stderr')
    return p.returncode,json.loads(p.stdout)

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        F.Tests.setUpClass();cls.d=F.Tests.b
        cls.proof=cls.d['wheel_evidence']['complete_evidence']['joint_evidence']['proof']
        cls.command_pin=H(C(cls.proof['command']))
        cls.args=(*F.Tests.args,F.Tests.prepared['diagnostic_sha256'],cls.command_pin)
        raw=C(cls.d);cls.prepared=A.prepare(raw,H(raw),*cls.args)
        cls.intake=dict(schema=1,scope=A.SCOPE,diagnostic_bundle=cls.d,request=cls.prepared['request'],
            envelope=envelope(cls.prepared['request_sha256']))
    def denied(self,x):
        self.assertEqual(x['admission'],'DENIED')
        self.assertEqual(x['dispatch_state'],'not-dispatched')
        for k,v in A.FLAGS.items():self.assertIs(x[k],v,k)
    def test_final_subject_and_actual_cli_admission(self):
        x=self.prepared;self.denied(x);self.assertEqual(x['status'],'BLOCKED')
        r=x['request'];self.assertEqual((r['operation'],r['expected_revision']),('adopt',0))
        self.assertEqual(r['command_sha256'],self.command_pin);self.assertEqual(r['diagnostic_sha256'],self.args[-2])
        self.assertEqual(r['operation_commitments'],{k:H(C(self.proof[k])) for k in r['operation_commitments']})
        self.assertEqual(set(x['g0_gates']),set(A.GATES))
        self.assertTrue(all(v['status']=='blocked' for v in x['g0_gates'].values()))
        self.assertEqual(x['g0_gates_blocked'],8);self.assertEqual(x['missing_trust_reasons'],list(A.TRUST_MISSING))
        rc,out=cli('admit',self.intake,(*self.args,x['request_sha256']))
        self.assertEqual(rc,2);self.denied(out);self.assertEqual(out['phase'],'pre-dispatch-denied')
        self.assertTrue(out['signature_structure_checked']);self.assertEqual(out['request'],r)
        print('actual command/proof/ONNX diagnostic and eight blocked gates bound; external pre-dispatch denied',flush=True)
    def test_resealed_subject_and_wrong_command(self):
        d=copy.deepcopy(self.intake);r=d['request'];r['operation_commitments']['history']='f'*64
        new=H(C(r));d['envelope']=envelope(new);raw=C(d)
        with self.assertRaisesRegex(ValueError,'recomputed dispatch subject'):
            A.admit(raw,H(raw),*self.args,new)
        raw=C(self.d)
        with self.assertRaisesRegex(ValueError,'exact command commitment'):
            A.prepare(raw,H(raw),*self.args[:-1],'e'*64)
    def test_old_domain_and_malformed_input(self):
        d=copy.deepcopy(self.intake);d['envelope']['protected']['domain']=F.W.DOMAIN
        raw=C(d)
        with self.assertRaisesRegex(ValueError,'protected binding'):
            A.admit(raw,H(raw),*self.args,self.prepared['request_sha256'])
        d=copy.deepcopy(self.intake);d['request']['production_authorized']=True
        raw=C(d)
        with self.assertRaisesRegex(ValueError,'admission schema'):
            A.admit(raw,H(raw),*self.args,self.prepared['request_sha256'])
        raw=C(self.intake)[:-1]+b',"schema":1}'
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):
            A.admit(raw,H(raw),*self.args,self.prepared['request_sha256'])
        p=subprocess.run([sys.executable,'-I','-B','-S',A.__file__,'admit','--db','arbitrary'],
            cwd=ROOT,capture_output=True)
        self.assertEqual(p.returncode,1);out=json.loads(p.stdout);self.denied(out);self.assertEqual(out['status'],'REJECTED')
if __name__=='__main__':unittest.main(verbosity=2)

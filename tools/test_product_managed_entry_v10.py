"""Actual fixed v10 managed final admission: no permit or dispatch."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v10.py'
ENTRY_PIN=('9d2f998e91cd78d4b3cfcde3a24538beb0bcafd4','12983e50b6c036b03783004ade88ce830eeffcd24c0117fce8f693463ef574da')
FIXTURE=ROOT/'tools/test_product_onnx_operation_diagnostic_v1.py'
FIXTURE_PIN=('f6cbb61aa40b1e0e2388eac608cd3031f1e24cdf','dd1ed9550170e8a333e02ad8ac250fb160d64eb8eb4e639915a2a2b4a10865fc')
ADMISSION=ROOT/'tools/product_external_dispatch_admission_v1.py'
ADMISSION_PIN=('5e1a06f4e54b88321c65441c7e9a075f8e2bd187','525ef38efd062455b2fc01643f5292dd95ff7641c81ea6960a04313ba94ca263')
def pins(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest()
def load(p,pin):
    b=p.read_bytes();assert pins(b)==pin
    m=types.ModuleType('_fixed_'+p.stem);m.__file__=str(p);exec(compile(b,str(p),'exec',dont_inherit=True),m.__dict__);return m
V=load(ENTRY,ENTRY_PIN);A=load(ADMISSION,ADMISSION_PIN);F=load(FIXTURE,FIXTURE_PIN)
C=A.canonical;H=A.sha
def cli(args,raw=b'',entry=ENTRY):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*args],input=raw,cwd=entry.parent.parent,
        capture_output=True,timeout=360)
    if p.stderr:raise AssertionError('unexpected stderr')
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

class Tests(unittest.TestCase):
    def test_actual_managed_admission(self):
        import base64
        F.Tests.setUpClass();d=F.Tests.b
        proof=d['wheel_evidence']['complete_evidence']['joint_evidence']['proof']
        args=(*F.Tests.args,F.Tests.prepared['diagnostic_sha256'],H(C(proof['command'])))
        raw=C(d);rc,events=cli(['prepare-dispatch-admission',H(raw),*args],raw)
        self.assertEqual(rc,2);out,=events;self.assertEqual(out['status'],'BLOCKED')
        self.assertEqual(out['request']['command_sha256'],args[-1])
        self.assertEqual(set(out['g0_gates']),set(A.GATES))
        rp=out['request_sha256']
        envelope=dict(protected=dict(schema=1,domain=A.DOMAIN,audience=A.AUDIENCE,algorithm='Ed25519',
            issuer='unverified-fixture',key_id='unverified-key',issued_at=0,not_before=0,expires_at=300,
            request_sha256=rp),signature_b64=base64.b64encode(bytes(64)).decode('ascii'))
        b=dict(schema=1,scope=A.SCOPE,diagnostic_bundle=d,request=out['request'],envelope=envelope)
        raw=C(b);rc,events=cli(['external-dispatch-admission',H(raw),*args,rp],raw)
        self.assertEqual(rc,2);x,=events
        self.assertEqual(x['phase'],'pre-dispatch-denied')
        self.assertEqual(x['request'],out['request']);self.assertTrue(x['signature_structure_checked'])
        self.assertEqual(x['dispatch_state'],'not-dispatched')
        for k,v in A.FLAGS.items():self.assertIs(x[k],v,k)
        print('actual v10 managed prepare and admission; eight blocked G0 gates; no permit or target dispatch',flush=True)
    def test_inspect_and_closed_routes(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual((out['fixed_source_count'],out['fixed_source_bytes'],len(out['managed_routes'])),(185,3321079,25))
        self.assertEqual(out['managed_routes'],[*V.PRIOR_ROUTES,*V.ROUTES])
        for args in (['inspect','extra'],['prepare-dispatch-admission'],['external-dispatch-admission',*(['0'*64]*13)],
                     ['external-dispatch-admission','--db','arbitrary'],['arbitrary']):
            rc,events=cli(args);self.assertEqual(rc,2);x,=events
            self.assertEqual(x['status'],'REJECTED')
            for k,v in V.DENIAL.items():self.assertIs(x[k],v,k)
        with tempfile.TemporaryDirectory(prefix='lexigen-v10-source-swap-') as td:
            root=Path(td).resolve()
            for n in (V.NAME,*V.PINS):
                p=root/n;p.parent.mkdir(parents=True,exist_ok=True)
                with p.open('xb') as f:f.write((ROOT/n).read_bytes())
            with (root/V.A).open('ab') as f:f.write(b'\nraise RuntimeError("must not execute")\n')
            rc,events=cli(['inspect'],entry=root/V.NAME);self.assertEqual(rc,2)
            self.assertEqual(events[0]['status'],'REJECTED')
if __name__=='__main__':unittest.main(verbosity=2)

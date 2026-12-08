"""Actual v7 proof intake tests. Signature is deliberately unauthenticated."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).absolute().parent
ENTRY=ROOT/'product_external_operation_authorization_intake_v1.py'
M=types.ModuleType('_external_intake_test');M.__file__=str(ENTRY)
exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec'),M.__dict__)

def fixed_fixture():
    path=ROOT/'test_product_synthetic_service_witness_v2.py'
    raw=path.read_bytes()
    assert (hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),M.sha(raw))==(
        '998602c2dc44beb24a66a2bcf8884b699fbf3c74','2803dd3b39dbca6b3c0643e153567f2b424b837d15cc7b1d5b9bde044a39cd2f')
    fixture=types.ModuleType('_fixed_v7_test_fixture');fixture.__file__=str(path)
    exec(compile(raw,str(path),'exec'),fixture.__dict__)
    return fixture

def make_bundle(proof):
    pp=M.sha(M.canonical(proof));req=M.request(M.canonical(proof),pp)
    protected=dict(schema=1,domain=M.DOMAIN,audience=M.AUDIENCE,algorithm=M.ALGORITHM,
        issuer='fixture-issuer',key_id='fixture-key-1',issued_at=1800000000,
        not_before=1800000001,expires_at=1800000300,request_sha256=M.sha(M.canonical(req)))
    # Only opaque bytes, NOT a cryptographic signature or fake authentication.
    return dict(proof=proof,request=req,envelope=dict(protected=protected,signature_b64=base64.b64encode(bytes(64)).decode())),pp

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        f=fixed_fixture()
        with f.fixture_session() as s:
            proof=f.capture_without_dispatch(s)
            assert s.owner is None
        cls.bundle,cls.pp=make_bundle(proof)
    def args(self,b=None,pp=None):
        raw=M.canonical(self.bundle if b is None else b)
        return raw,M.sha(raw),self.pp if pp is None else pp
    def check(self,b=None,pp=None):
        return M.intake(*self.args(b,pp))
    def invoke(self,b=None,pp=None):
        raw,bp,expected=self.args(b,pp)
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),'--bundle-sha256',bp,
            '--expected-proof-sha256',expected],input=raw,capture_output=True,timeout=180)
        self.assertEqual(p.stderr,b'');return p.returncode,json.loads(p.stdout)
    def denied(self,out):
        for k,v in M.FLAGS.items():self.assertIs(out[k],v)
        self.assertEqual(out['missing_trust_reasons'],list(M.MISSING))
    def test_actual_witness_and_cli(self):
        out=self.check();self.denied(out)
        self.assertEqual(out['status'],'BLOCKED')
        self.assertTrue(out['synthetic_evidence_consistent'])
        self.assertFalse(out['signature_verification_attempted'])
        rc,cli=self.invoke();self.assertEqual(rc,2);self.assertEqual(out,cli)
    def test_signature_bytes_do_not_grant_authority(self):
        b=copy.deepcopy(self.bundle)
        b['envelope']['signature_b64']=base64.b64encode(bytes(range(64))).decode()
        b['envelope']['protected']['issuer']='different-untrusted-issuer'
        out=self.check(b);self.denied(out);self.assertEqual(out['status'],'BLOCKED')
    def test_protected_negatives(self):
        for k,v in [('schema',True),('domain','other'),('audience','other'),('algorithm','HS256'),
                    ('issuer','../key'),('key_id','https://invalid.example/key'),('issued_at',True),
                    ('not_before',1799999999),('expires_at',1800000301),('request_sha256','a'*64)]:
            b=copy.deepcopy(self.bundle);b['envelope']['protected'][k]=v
            with self.subTest(k=k),self.assertRaises(ValueError):self.check(b)
        for sig in ('',base64.b64encode(bytes(32)).decode(),self.bundle['envelope']['signature_b64']+'='):
            b=copy.deepcopy(self.bundle);b['envelope']['signature_b64']=sig
            with self.assertRaises(ValueError):self.check(b)
    def test_coherent_claim_repins(self):
        for k,v in [('operation','edit'),('expected_revision',True),('nonce','a'*64),('packet_sha256','b'*64),
                    ('approval_sha256','c'*64),('g0_manifest_sha256','d'*64),('command_sha256','e'*64),
                    ('v7_source_sha256','f'*64),('audience','wrong')]:
            b=copy.deepcopy(self.bundle);b['request'][k]=v
            b['envelope']['protected']['request_sha256']=M.sha(M.canonical(b['request']))
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,'exact request binding'):self.check(b)
        b=copy.deepcopy(self.bundle);b['envelope']['protected']['authority']=True
        with self.assertRaises(ValueError):self.check(b)
    def test_resealed_proof_still_recomputed(self):
        proof=copy.deepcopy(self.bundle['proof'])
        proof['command']['action_sha256']='a'*64
        b,pp=make_bundle(proof)
        with self.assertRaisesRegex(ValueError,'actual final command'):self.check(b,pp)
        rc,out=self.invoke(b,pp);self.assertEqual(rc,1);self.denied(out)
        proof=copy.deepcopy(self.bundle['proof'])
        proof['g0_manifest']['embedding']['missing_roots']=[]
        b,pp=make_bundle(proof)
        with self.assertRaises(ValueError):self.check(b,pp)
        with self.assertRaises(ValueError):self.check(b,self.pp)
    def test_source_and_input_pins(self):
        for damaged in M.PINS:
            with tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();(root/'tools').mkdir()
                for name in M.PINS:
                    (root/'tools'/name).write_bytes(M.capture(name) if name!=damaged else b'raise AssertionError("executed")')
                with patch.object(M,'ROOT',root),patch('builtins.compile',side_effect=AssertionError('compiled')) as comp:
                    with self.assertRaisesRegex(ValueError,'source pin'):M.load_witness()
                    comp.assert_not_called()
        raw,bp,pp=self.args()
        for bad in (raw+b' ',b'{"proof":{},"proof":{}}'):
            with self.assertRaises(ValueError):M.intake(bad,M.sha(bad),pp)
        with self.assertRaises(ValueError):M.intake(raw,'a'*64,pp)

if __name__=='__main__':unittest.main(verbosity=2)


"""Real complete operation and selected wheel claims; no archive or rights."""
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
def load(name,expected=None):
    p=ROOT/'tools'/name;raw=p.read_bytes()
    if expected is not None:assert hashlib.sha256(raw).hexdigest()==expected
    m=types.ModuleType('_test_'+p.stem);m.__file__=str(p)
    exec(compile(raw,str(p),'exec',dont_inherit=True),m.__dict__);return m
W=load('product_wheel_claim_subject_v1.py')
T=load('test_product_complete_external_request_v1.py','171b5a3c027df3f0d928201161b7d8c5027f1d25f2df6304909d3d316c7f3daa')
C=W.canonical;H=W.sha
def h(s):return H(s.encode())
def claims(projection,prior):
    wheels={}
    for name,r in projection['rows'].items():
        # One declared allow and one explicit deny, others unknown; neither
        # these labels nor the distinct digests assert actual evidence.
        evidence={k:dict(state='absent',sha256=None) for k in W.EVIDENCE_ROLES}
        purposes={k:dict(decision='unknown',receipt_sha256=None) for k in W.PURPOSES}
        if name=='numpy':
            evidence={k:dict(state='unverified-claim',sha256=h(name+' '+k)) for k in W.EVIDENCE_ROLES}
            purposes['execute']=dict(decision='allow',receipt_sha256=h(name+' execute claim'))
        if name=='torch':
            purposes['redistribute']=dict(decision='deny',receipt_sha256=h(name+' redistribution denial'))
        wheels[name]=dict(wheel_identity_sha256=H(C(r)),selected_roles=[role for role in W.ROLES if name in projection['roles'][role]],
            claimant='unverified-wheel-claimant',evidence=evidence,purposes=purposes)
    return dict(schema=1,scope=W.CLAIM_SCOPE,complete_request_sha256=prior,projection_sha256=H(C(projection)),
        producer='unverified-producer',wheels=wheels)
def envelope(pin):
    return dict(protected=dict(schema=1,domain=W.DOMAIN,audience=W.AUDIENCE,algorithm='Ed25519',issuer='fixture',
        key_id='unverified-key',issued_at=0,not_before=0,expires_at=300,request_sha256=pin),
        signature_b64=base64.b64encode(bytes(64)).decode('ascii'))

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rc,events=T.cli(['prepare-external-edit'],T.Q.T.SETUP.encode('utf8'))
        assert rc==2 and events[-1]['status']=='BLOCKED_REQUEST_PREPARED',events[-1]
        e=events[-1];assert e['target_fixture_bytes_unchanged'] and not e['target_mutation_dispatched']
        data,args=T.fixture(e);raw=C(data)
        prior=T.A.prepare(raw,H(raw),*args)
        _,mods=W.load();p=W.projection(data,mods[W.LEDGER])
        cls.p=p;cls.prior=prior['request_sha256']
        c=claims(p,cls.prior)
        cls.d=json.loads(C(dict(schema=1,scope=W.SCOPE,complete_evidence=data,wheel_claims=c)))
        cls.args=(*args,cls.prior,H(C(c)))
    def denial(self,out):
        self.assertEqual(out['status'],'BLOCKED');self.assertEqual(out['admission'],'DENIED')
        for k,v in W.FLAGS.items():self.assertIs(out[k],v,k)
        self.assertEqual(out['selected_role_counts'],{'generation':34,'embedding':25})
        self.assertEqual(out['selected_union_count'],35)
        for k in ('wheel_archive_notice_audit','wheel_execution_permission','wheel_redistribution_permission'):
            self.assertEqual(out[k],'0/35')
    def test_actual_api_cli_and_old_subject_rejection(self):
        raw=C(self.d);out=W.prepare(raw,H(raw),*self.args);self.denial(out)
        self.assertEqual(out['external_purpose_claim_counts'],{'execute':{'allow':1,'deny':0,'unknown':34},
            'redistribute':{'allow':0,'deny':1,'unknown':34}})
        self.assertEqual(set(out['unverified_evidence_commitment_counts'].values()),{1})
        self.assertEqual(out['operation'],'edit')
        b=dict(schema=1,scope=W.SCOPE,evidence=self.d,request=out['request'],envelope=envelope(out['request_sha256']))
        raw=C(b)
        names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
            'expected-joint-request-sha256','expected-measurement-sha256','expected-metadata-sha256',
            'expected-complete-request-sha256','expected-wheel-claims-sha256','expected-wheel-request-sha256')
        values=(H(raw),*self.args,out['request_sha256'])
        p=subprocess.run([sys.executable,'-I','-B','-S',W.__file__,'intake',*[z for k,v in zip(names,values) for z in ('--'+k,v)]],
            input=raw,cwd=ROOT,capture_output=True,timeout=300)
        self.assertEqual(p.returncode,2,p.stderr.decode('utf8','replace'));self.assertEqual(p.stderr,b'')
        checked=json.loads(p.stdout);self.denial(checked)
        self.assertEqual(checked['request'],out['request']);self.assertTrue(checked['signature_structure_checked'])
        b['envelope']['protected']['domain']=T.A.DOMAIN;raw=C(b)
        with self.assertRaisesRegex(ValueError,'protected binding'):W.intake(raw,H(raw),*self.args,out['request_sha256'])
        print('actual complete edit proof, 35 distinct wheels, 70 purpose claims, 0/35 actual permissions',flush=True)
    def test_semantic_claim_mutations(self):
        for kind in ('missing','role','identity','claimant','allow-no-evidence','crypto-alias','duplicate','verified','unknown-receipt','old-operation'):
            c=copy.deepcopy(self.d['wheel_claims']);w=c['wheels'];n=w['numpy']
            if kind=='missing':w.pop('numpy')
            elif kind=='role':n['selected_roles']=[]
            elif kind=='identity':n['wheel_identity_sha256']=h('wrong wheel')
            elif kind=='claimant':n['claimant']=c['producer'].upper()
            elif kind=='allow-no-evidence':n['evidence']['source_build_binding']=dict(state='absent',sha256=None)
            elif kind=='crypto-alias':n['evidence']['independent_crypto_receipt']['sha256']=self.p['rows']['numpy']['wheel_sha256']
            elif kind=='duplicate':n['evidence']['independent_crypto_receipt']['sha256']=n['evidence']['source_build_binding']['sha256']
            elif kind=='verified':n['evidence']['archive_notice_manifest']['state']='verified'
            elif kind=='unknown-receipt':n['purposes']['redistribute']['receipt_sha256']=h('receipt')
            else:c['complete_request_sha256']=h('other request')
            with self.subTest(kind=kind),self.assertRaises(ValueError):W.check_claims(c,self.prior,self.p)
    def test_valid_resealed_claim_requires_new_subject(self):
        raw=C(self.d);old=W.prepare(raw,H(raw),*self.args)
        d=copy.deepcopy(self.d);d['wheel_claims']['wheels']['numpy']['purposes']['execute']['receipt_sha256']=h('different unverified right')
        args=(*self.args[:-1],H(C(d['wheel_claims'])));raw=C(d);other=W.prepare(raw,H(raw),*args)
        self.denial(other);self.assertNotEqual(old['request_sha256'],other['request_sha256'])
        b=dict(schema=1,scope=W.SCOPE,evidence=d,request=old['request'],envelope=envelope(old['request_sha256']))
        raw=C(b)
        with self.assertRaisesRegex(ValueError,'recomputed wheel subject'):W.intake(raw,H(raw),*args,old['request_sha256'])
    def test_closed_schema_and_duplicate_json(self):
        d=copy.deepcopy(self.d);d['production_authorized']=True;raw=C(d)
        with self.assertRaises(ValueError):W.prepare(raw,H(raw),*self.args)
        raw=C(self.d)[:-1]+b',"schema":1}'
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):W.prepare(raw,H(raw),*self.args)
if __name__=='__main__':unittest.main(verbosity=2)

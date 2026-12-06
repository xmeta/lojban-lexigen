"""Actual fixed operation proof plus five asset/plan claims, denial only."""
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

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v7.py'
def load(name,pin=None):
    p=ROOT/'tools'/name;raw=p.read_bytes()
    if pin is not None:assert hashlib.sha256(raw).hexdigest()==pin
    m=types.ModuleType('_test_'+p.stem);m.__file__=str(p)
    exec(compile(raw,str(p),'exec',dont_inherit=True),m.__dict__);return m
A=load('product_complete_external_request_v1.py')
Q=load('test_product_external_quality_plan_claim_intake_v1.py','df7d171091078fc8a217e23e6274c8fd4b07c94c00b8ae4a799c5b564291e059')
S=load('test_product_external_sbom_runtime_claim_intake_v1.py','b010955251f154e0ea7c5c4bd80b72f0bd78c008f57ff9c9ca51a339233096e4')
C=A.canonical;H=A.sha

def cli(args,raw=b'',entry=ENTRY):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*args],input=raw,cwd=entry.parent.parent,capture_output=True,timeout=300)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

def fixture(e):
    proof=e['proof'];model,dictionary,dep=Q.T.asset_bundles(proof)
    joint=dict(schema=1,scope=Q.T.J.SCOPE,proof=proof,model=model,dictionary=dictionary,dependency=dep)
    pp=e['proof_sha256'];cp=H(C(dictionary['comparison']['pins']));sp=H(C(dictionary['product_selection']))
    raw=C(joint);j=Q.T.J.prepare(raw,H(raw),pp,cp,sp);jp=j['request_sha256']
    config=Q.Q.configuration(joint);measurement=Q.fixture(config);attachment=Q.Q.corpus_attachment(config,measurement['manifest'])
    mp=H(C(measurement));quality=dict(schema=1,scope=Q.Q.SCOPE,configuration=config,measurement=measurement,
        corpus_attachment=attachment,binding_sha256=Q.Q.binding(jp,mp,H(C(config)),H(C(attachment))))
    metadata=S.fixture(joint);np=H(C(metadata));sbom=dict(schema=1,scope=S.S.SCOPE,metadata=metadata,
        binding_sha256=S.S.binding(jp,*[H(C(metadata[k])) for k in ('selected_sbom','native','runtime')]))
    return json.loads(C(dict(schema=1,scope=A.SCOPE,joint_evidence=joint,quality=quality,sbom=sbom))), (pp,cp,sp,jp,mp,np)

def envelope(pin):
    return dict(protected=dict(schema=1,domain=A.DOMAIN,audience=A.AUDIENCE,algorithm='Ed25519',issuer='unverified-fixture',
        key_id='unverified-key',issued_at=0,not_before=0,expires_at=300,request_sha256=pin),
        signature_b64=base64.b64encode(bytes(64)).decode('ascii'))

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rc,events=cli(['prepare-external-edit'],Q.T.SETUP.encode('utf8'))
        assert rc==2 and events[-1]['status']=='BLOCKED_REQUEST_PREPARED',events[-1]
        e=events[-1];assert e['target_fixture_bytes_unchanged'] is True and e['target_mutation_dispatched'] is False
        cls.d,cls.args=fixture(e);raw=C(cls.d)
        cls.prepared=A.prepare(raw,H(raw),*cls.args)
        cls.bundle=dict(schema=1,scope=A.SCOPE,evidence=cls.d,request=cls.prepared['request'],
            envelope=envelope(cls.prepared['request_sha256']))
    def denial(self,out):
        self.assertEqual(out['status'],'BLOCKED');self.assertEqual(out['admission'],'DENIED')
        for k,v in A.FLAGS.items():self.assertIs(out[k],v,k)
    def submit(self,route,d,args=None):
        raw=C(d);return cli([route,H(raw),*(self.args if args is None else args)],raw)
    def test_actual_managed_prepare_intake_and_repeat_denial(self):
        out=self.prepared;self.denial(out);self.assertEqual(out['operation'],'edit')
        self.assertEqual(out['request']['joint_request']['expected_revision'],1)
        self.assertEqual(out['request']['measurement_bundle_sha256'],self.args[4])
        self.assertEqual(out['request']['metadata_bundle_sha256'],self.args[5])
        rc,events=self.submit('prepare-complete-external',self.d);self.assertEqual(rc,2);self.assertEqual(events,[out])
        args=(*self.args,out['request_sha256'])
        # Two consistent submissions are denied, NOT authenticated replay tracking.
        raw=C(self.bundle);first=A.intake(raw,H(raw),*args);self.denial(first)
        rc,events=self.submit('complete-external-authorization',self.bundle,args)
        self.assertEqual(rc,2);self.assertEqual(events,[first])
        self.assertTrue(first['signature_structure_checked']);self.assertEqual(first['phase'],'pre-dispatch-denied')
        print('actual edit proof; full quality/SBOM attachment subject; repeat claim denied before any target service dispatch',flush=True)
    def test_valid_resealed_attachments_cannot_reuse_subject(self):
        # Change one valid prospective native commitment and recompute every
        # affected metadata pin; the new valid subject differs from the old.
        bad=copy.deepcopy(self.d);m=bad['sbom']['metadata']
        row=next(x for x in m['native']['roles']['generation'].values() if x['state']=='unverified-claim')
        row['linkage_receipt_sha256']=H(b'another unverified native receipt')
        bad['sbom']['binding_sha256']=S.S.binding(self.args[3],*[H(C(m[k])) for k in ('selected_sbom','native','runtime')])
        args=(*self.args[:5],H(C(m)));raw=C(bad);other=A.prepare(raw,H(raw),*args)
        self.denial(other);self.assertNotEqual(other['request_sha256'],self.prepared['request_sha256'])
        bundle=dict(self.bundle,evidence=bad);raw=C(bundle)
        with self.assertRaisesRegex(ValueError,'recomputed complete subject'):
            A.intake(raw,H(raw),*args,self.prepared['request_sha256'])
        # A valid changed prospective query-order commitment also requires a new subject.
        bad=copy.deepcopy(self.d);q=bad['quality'];measurement=q['measurement']
        measurement['plan']['query_order_sha256']=H(b'other unverified query order')
        _,mods=Q.Q.load();Q.seal(measurement,mods[Q.Q.PLAN])
        mp=H(C(measurement));q['binding_sha256']=Q.Q.binding(self.args[3],mp,H(C(q['configuration'])),H(C(q['corpus_attachment'])))
        args=(*self.args[:4],mp,self.args[5]);raw=C(bad);other=A.prepare(raw,H(raw),*args)
        self.denial(other);self.assertNotEqual(other['request_sha256'],self.prepared['request_sha256'])
        bundle=dict(self.bundle,evidence=bad);raw=C(bundle)
        with self.assertRaisesRegex(ValueError,'recomputed complete subject'):
            A.intake(raw,H(raw),*args,self.prepared['request_sha256'])
    def test_wrong_domain_subject_and_schema(self):
        for field,value in [('domain',Q.T.J.DOMAIN),('audience',Q.T.J.AUDIENCE),('expires_at',301),('issued_at',True)]:
            d=copy.deepcopy(self.bundle);d['envelope']['protected'][field]=value;raw=C(d)
            with self.subTest(field=field),self.assertRaises(ValueError):
                A.intake(raw,H(raw),*self.args,self.prepared['request_sha256'])
        d=copy.deepcopy(self.bundle);d['request']['native_claims_sha256']='e'*64
        rp=H(C(d['request']));d['envelope']=envelope(rp);raw=C(d)
        with self.assertRaisesRegex(ValueError,'recomputed complete subject'):
            A.intake(raw,H(raw),*self.args,rp)
        for field in ('quality','sbom'):
            d=copy.deepcopy(self.d);d[field]['joint_evidence']=self.d['joint_evidence'];raw=C(d)
            with self.assertRaisesRegex(ValueError,'attachment census'):A.prepare(raw,H(raw),*self.args)
        raw=C(self.d)[:-1]+b',"schema":1}'
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):A.prepare(raw,H(raw),*self.args)
    def test_inspect_closed_routes_and_source_swap(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual(out['fixed_source_count'],175);self.assertEqual(len(out['managed_routes']),19)
        self.assertFalse(out['distribution_verified']);self.assertFalse(out['managed_legacy_dispatch_allowed'])
        for args in (['prepare-complete-external'],['complete-external-authorization',*(['0'*64]*8)],
            ['prepare-complete-external','--db','arbitrary'],['inspect','extra'],['arbitrary']):
            rc,events=cli(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        with tempfile.TemporaryDirectory(prefix='lexigen-v7-source-swap-') as td:
            root=Path(td).resolve();tools=root/'tools';tools.mkdir()
            for n in ('run_product_managed_entry_v7.py','run_product_managed_entry_v6.py'):
                (tools/n).write_bytes((ROOT/'tools'/n).read_bytes())
            n='product_complete_external_request_v1.py'
            (tools/n).write_bytes((ROOT/'tools'/n).read_bytes()+b'\nraise RuntimeError("must not execute")\n')
            rc,events=cli(['inspect'],entry=tools/ENTRY.name);self.assertEqual(rc,2)
            self.assertEqual(events[0]['status'],'REJECTED')

if __name__=='__main__':unittest.main(verbosity=2)

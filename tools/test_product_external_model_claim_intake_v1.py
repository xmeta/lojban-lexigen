"""Operation-bound external claims, with constructed unauthenticated labels."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest.mock import patch
import tempfile

ENTRY=Path(__file__).absolute().with_name('product_external_model_claim_intake_v1.py')
M=types.ModuleType('_external_model_intake_test');M.__file__=str(ENTRY)
exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec'),M.__dict__)

def seal(bundle,role):
    row=bundle['roles'][role]
    sp=M.sha(M.canonical(row['selection']))
    for c in row['claims'].values():c['selection_sha256']=sp
    row['binding']=M.binding(M.sha(M.canonical(bundle['g0_request'])),
        M.sha(M.canonical(bundle['g0_manifest'])),role,sp,
        {k:M.sha(M.canonical(v)) for k,v in row['claims'].items()})

def fixture():
    g,m=M.load()
    req=g.request('adopt','1'*64,'2'*64,'3'*64)
    raw=g.canonical(req);manifest=json.loads(g.build(raw,g.sha(raw)))
    d=dict(schema=1,scope=M.SCOPE,g0_request=req,g0_manifest=manifest,roles={})
    profiles=m.profiles()
    for role,profile in M.ROLES.items():
        p=profiles[profile]
        s=dict(schema=1,evidence_kind='external-claim',profile=profile,repository=p['repository'],
            revision=p['revision'],purpose=m.PURPOSE,producer='untrusted-producer',files=list(p['files'].values()),
            conversion_lineage={'status':'unknown'})
        claims={}
        for f in s['files']:
            for purpose in ('execute','redistribute'):
                claims[f['path']+'|'+purpose]=dict(schema=1,evidence_kind='external-claim',selection_sha256='',
                    profile=profile,repository=p['repository'],revision=p['revision'],producer=s['producer'],
                    claimant='untrusted-claimant',purpose=purpose,file=copy.deepcopy(f),
                    decision='allow' if purpose=='execute' else 'unknown')
        d['roles'][role]=dict(selection=s,claims=claims,binding={});seal(d,role)
    return d

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle=fixture()
        cls.rp=M.sha(M.canonical(cls.bundle['g0_request']))
        cls.mp=M.sha(M.canonical(cls.bundle['g0_manifest']))
    def args(self,d=None,rp=None,mp=None):
        b=M.canonical(self.bundle if d is None else d)
        return b,M.sha(b),self.rp if rp is None else rp,self.mp if mp is None else mp
    def check(self,d=None,rp=None,mp=None):
        return M.intake(*self.args(d,rp,mp))
    def flags(self,out):
        for k,v in M.FLAGS.items():self.assertIs(out[k],v)
    def invoke(self,d=None):
        b,bp,rp,mp=self.args(d)
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),'--bundle-sha256',bp,
            '--expected-request-sha256',rp,'--expected-manifest-sha256',mp],input=b,capture_output=True,timeout=120)
        self.assertEqual(p.stderr,b'');return p.returncode,json.loads(p.stdout)
    def test_actual_api_cli(self):
        out=self.check();self.flags(out);self.assertEqual(out['status'],'BLOCKED')
        self.assertTrue(out['external_claim_metadata_consistent'])
        for role,count in [('generation',34),('embedding',25)]:
            r=out['roles'][role]
            self.assertEqual(r['selected_wheel_metadata_count'],count)
            self.assertEqual(r['rights_claims'],2*r['file_references'])
            self.assertEqual(r['rights_claim_decision_counts']['execute']['allow'],r['file_references'])
        self.assertEqual(out['roles']['embedding']['missing_roots'],['onnxruntime'])
        self.assertFalse(out['roles']['embedding']['synthetic_dependency_metadata_complete'])
        rc,other=self.invoke();self.assertEqual(rc,2);self.assertEqual(other,out)
        print('actual claims: '+str({k:(r['file_references'],r['rights_claims'],r['selected_wheel_metadata_count']) for k,r in out['roles'].items()}),flush=True)
    def test_claim_labels_never_permissions(self):
        d=copy.deepcopy(self.bundle)
        for c in d['roles']['embedding']['claims'].values():
            c['decision']='deny' if c['purpose']=='execute' else 'allow'
        seal(d,'embedding');out=self.check(d);self.flags(out)
        r=out['roles']['embedding'];self.assertEqual(r['rights_claim_decision_counts']['execute']['deny'],r['file_references'])
        self.assertEqual(r['rights_claim_decision_counts']['redistribute']['allow'],r['file_references'])
    def test_resealed_wrong_content(self):
        for kind in ('file','selection','purpose','profile','claimant','claim_kind','extra_claim','missing_claim'):
            d=copy.deepcopy(self.bundle);row=d['roles']['generation'];s=row['selection'];claims=row['claims'];key=next(iter(claims))
            if kind=='file':claims[key]['file']['size']+=1
            elif kind=='selection':s['files'][0]['git_oid']='0'*40
            elif kind=='purpose':claims[key]['purpose']='redistribute' if claims[key]['purpose']=='execute' else 'execute'
            elif kind=='profile':s['profile']='qwen/1.7b'
            elif kind=='claimant':claims[key]['claimant']=s['producer']
            elif kind=='claim_kind':claims[key]['evidence_kind']='synthetic'
            elif kind=='extra_claim':claims['unknown|execute']=copy.deepcopy(claims[key])
            else:del claims[key]
            seal(d,'generation')
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.check(d)
    def test_operation_and_manifest(self):
        d=copy.deepcopy(self.bundle);d['roles']['embedding']['binding']['g0_request_sha256']='a'*64
        with self.assertRaisesRegex(ValueError,'operation claim attachment'):self.check(d)
        d=copy.deepcopy(self.bundle);d['g0_manifest']['embedding']['missing_roots']=[]
        for role in M.ROLES:seal(d,role)
        with self.assertRaises(ValueError):self.check(d)
        with self.assertRaisesRegex(ValueError,'exact recomputed manifest'):
            self.check(d,mp=M.sha(M.canonical(d['g0_manifest'])))
        d=copy.deepcopy(self.bundle);d['g0_request']['operation']='edit'
        for role in M.ROLES:seal(d,role)
        with self.assertRaises(ValueError):self.check(d,rp=M.sha(M.canonical(d['g0_request'])))
        rc,out=self.invoke(d);self.assertEqual(rc,1);self.flags(out)
    def test_strict_input_and_source_pins(self):
        raw,bp,rp,mp=self.args()
        for bad in (raw+b' ',b'{"scope":0,"scope":1}'):
            with self.assertRaises(ValueError):M.intake(bad,M.sha(bad),rp,mp)
        for damaged in M.PINS:
            with tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();(root/'tools').mkdir()
                for n in M.PINS:(root/'tools'/n).write_bytes(M.capture(n) if n!=damaged else b'raise AssertionError("executed")')
                with patch.object(M,'ROOT',root),patch('builtins.compile',side_effect=AssertionError('compiled')) as comp:
                    with self.assertRaisesRegex(ValueError,'source pin'):M.load()
                    comp.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)


"""Actual operation-bound dependency intake and coherently resealed negatives."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest.mock import patch
import tempfile

ENTRY=Path(__file__).absolute().with_name('product_external_dependency_claim_intake_v1.py')
M=types.ModuleType('_external_dependency_test');M.__file__=str(ENTRY)
exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec'),M.__dict__)

def seal(d,role):
    row=d['roles'][role]
    row['receipt']['target_sha256']=M.dependency_bytes(role,row['target'],row['receipt'])['target_sha256']
    row['binding']=M.binding(M.sha(M.canonical(d['g0_request'])),M.sha(M.canonical(d['g0_manifest'])),
        role,row['target'],row['receipt'])

def fixture():
    g,k=M.load();req=g.request('edit','1'*64,'2'*64,'3'*64)
    rb=g.canonical(req);manifest=json.loads(g.build(rb,g.sha(rb)))
    p,s=k.load();b,_=k.build()
    d=dict(schema=1,scope=M.SCOPE,g0_request=req,g0_manifest=manifest,roles={})
    for role,args in [('generation',g.generation(s,k.ENV)),('embedding',b)]:
        receipt=json.loads(args['receipt_bytes']);receipt['evidence_kind']='external-claim'
        d['roles'][role]=dict(target=json.loads(args['target_bytes']),receipt=receipt,binding={})
        seal(d,role)
    return d

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d=fixture();cls.rp=M.sha(M.canonical(cls.d['g0_request']));cls.mp=M.sha(M.canonical(cls.d['g0_manifest']))
    def args(self,d=None,rp=None,mp=None):
        raw=M.canonical(self.d if d is None else d)
        return raw,M.sha(raw),self.rp if rp is None else rp,self.mp if mp is None else mp
    def check(self,d=None,rp=None,mp=None):return M.intake(*self.args(d,rp,mp))
    def cli(self,d=None):
        raw,bp,rp,mp=self.args(d)
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),'--bundle-sha256',bp,
            '--expected-request-sha256',rp,'--expected-manifest-sha256',mp],input=raw,capture_output=True,timeout=120)
        self.assertEqual(p.stderr,b'');return p.returncode,json.loads(p.stdout)
    def denied(self,out):
        for k,v in M.FLAGS.items():self.assertIs(out[k],v)
    def test_actual_api_and_cli(self):
        out=self.check();self.denied(out);self.assertEqual(out['status'],'BLOCKED')
        q,b=out['roles']['generation'],out['roles']['embedding']
        self.assertEqual(q['selected_nodes'],34);self.assertEqual(b['selected_nodes'],25)
        self.assertEqual(b['missing_roots'],['onnxruntime']);self.assertEqual(b['unreachable'],[])
        self.assertTrue(b['psutil_selected']);self.assertTrue(b['unknown_onnx_transitive_closure'])
        self.assertFalse(b['bounded_fixed_metadata_complete'])
        self.assertTrue(q['bounded_fixed_metadata_complete'])
        rc,cli=self.cli();self.assertEqual(rc,2);self.assertEqual(cli,out)
        print('actual dependency claims:',{k:(r['selected_nodes'],r['marker_checks'],r['active_version_checks'],r['missing_roots']) for k,r in out['roles'].items()},flush=True)
    def test_resealed_wrong_semantics(self):
        for role in M.ROLES:
            for kind in ('target','edge','marker','version','identity','unsupported','kind','duplicate'):
                d=copy.deepcopy(self.d);row=d['roles'][role];r=row['receipt'];t=row['target']
                e=next(x for x in r['decisions'] if x['marker_decision']=='active')
                if kind=='target':t['environment']['python_full_version']='3.12.2'
                elif kind=='edge':e['child']='wrong'
                elif kind=='marker':e['marker_decision']='inactive';e['version_decision']='not-applicable'
                elif kind=='version':e['version_decision']='incompatible'
                elif kind=='identity':r['nodes'][0]['version']='99.9'
                elif kind=='unsupported':e['requirement']='example @ https://invalid.example/no'
                elif kind=='kind':r['evidence_kind']='synthetic'
                else:r['decisions'].append(copy.deepcopy(e))
                seal(d,role)
                with self.subTest(role=role,kind=kind),self.assertRaises(ValueError):self.check(d)
    def test_partial_root_and_unreachable_boundary(self):
        for kind in ('missing_psutil','invent_onnx','unreachable','reorder'):
            d=copy.deepcopy(self.d);r=d['roles']['embedding']['receipt']
            if kind=='missing_psutil':
                r['nodes']=[n for n in r['nodes'] if n['name']!='psutil']
                r['decisions']=[e for e in r['decisions'] if e['parent']!='psutil']
            elif kind=='invent_onnx':
                n=copy.deepcopy(r['nodes'][0]);n['name']='onnxruntime';r['nodes'].append(n)
            elif kind=='unreachable':
                q=d['roles']['generation']['receipt'];names={n['name'] for n in r['nodes']}
                n=next(n for n in q['nodes'] if n['name'] not in names);r['nodes'].append(copy.deepcopy(n))
                r['decisions'].extend(copy.deepcopy(e) for e in q['decisions'] if e['parent']==n['name'])
            else:r['nodes'].reverse()
            seal(d,'embedding')
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.check(d)
    def test_operation_and_manifest(self):
        d=copy.deepcopy(self.d);d['roles']['generation']['binding']['g0_request_sha256']='a'*64
        with self.assertRaisesRegex(ValueError,'operation attachment'):self.check(d)
        d=copy.deepcopy(self.d);d['g0_manifest']['embedding']['missing_roots']=[]
        for role in M.ROLES:seal(d,role)
        with self.assertRaises(ValueError):self.check(d)
        with self.assertRaisesRegex(ValueError,'exact recomputed manifest'):self.check(d,mp=M.sha(M.canonical(d['g0_manifest'])))
        d=copy.deepcopy(self.d);d['g0_request']['operation']='revoke'
        for role in M.ROLES:seal(d,role)
        with self.assertRaises(ValueError):self.check(d,rp=M.sha(M.canonical(d['g0_request'])))
        rc,out=self.cli(d);self.assertEqual(rc,1);self.denied(out)
    def test_canonical_and_source_pins(self):
        raw,bp,rp,mp=self.args()
        for bad in (raw+b' ',b'{"a":1,"a":2}'):
            with self.assertRaises(ValueError):M.intake(bad,M.sha(bad),rp,mp)
        for damaged in M.PINS:
            with tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();(root/'tools').mkdir()
                for n in M.PINS:(root/'tools'/n).write_bytes(M.capture(n) if n!=damaged else b'raise AssertionError("executed")')
                with patch.object(M,'ROOT',root),patch('builtins.compile',side_effect=AssertionError('compiled')) as comp:
                    with self.assertRaisesRegex(ValueError,'source pin'):M.load()
                    comp.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)


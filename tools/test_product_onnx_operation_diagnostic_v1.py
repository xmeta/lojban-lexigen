"""Actual fixed synthetic operation to candidate diagnostics, no authority."""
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
 'tools/product_onnx_operation_diagnostic_v1.py':('b07a57568a8d743e6f7c546001184afe28af5111','1835d5b60418ede169f9ae7045ba7d215112073dbd9d5e21b43f9a41f68951c5'),
 'tools/test_product_managed_entry_v8.py':('d86e950894977ebdc8b132c9afba1887eede0060','e3f6ba5b78d3b7f40ea14707d3c0b772e13222d3549023992f37b45d0b093683')}
def load(n):
    p=ROOT/n;b=p.read_bytes()
    assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())==PINS[n]
    m=types.ModuleType('_fixed_'+p.stem);m.__file__=str(p);exec(compile(b,str(p),'exec',dont_inherit=True),m.__dict__);return m
D=load('tools/product_onnx_operation_diagnostic_v1.py')
M=load('tools/test_product_managed_entry_v8.py');T=M.T;W=M.W
C=D.canonical;H=D.sha

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rc,events=M.cli(['prepare-external'],'美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n'.encode('utf8'))
        assert rc==2 and events[-1]['status']=='BLOCKED_REQUEST_PREPARED',events[-1]
        e=events[-1];assert all(e[k] is False for k in ('service_invoked','service_db_created','service_db_opened'))
        data,args=T.T.fixture(e);raw=C(data)
        prior=T.T.A.prepare(raw,H(raw),*args)
        _,mods=W.load();p=W.projection(data,mods[W.LEDGER]);claims=T.claims(p,prior['request_sha256'])
        cls.evidence=dict(schema=1,scope=W.SCOPE,complete_evidence=data,wheel_claims=claims)
        raw=C(cls.evidence);args=(*args,prior['request_sha256'],H(C(claims)))
        w=W.prepare(raw,H(raw),*args);cls.args=(*args,w['request_sha256'])
        cls.prepared=D.prepare(raw,H(raw),*cls.args)
        cls.b=dict(schema=1,scope=D.SCOPE,wheel_evidence=cls.evidence,diagnostic=cls.prepared['diagnostic'])
    def denial(self,x):
        self.assertEqual((x['status'],x['admission']),('BLOCKED','DENIED'))
        for k,v in D.FLAGS.items():self.assertIs(x[k],v,k)
        self.assertFalse(x['signature_structure_checked'])
    def test_actual_operation_and_graphs(self):
        x=self.prepared;self.denial(x);d=x['diagnostic'];g=d['graph']
        self.assertEqual((d['operation'],d['expected_revision']),('adopt',0))
        self.assertEqual(d['wheel_request_sha256'],self.args[-1]);self.assertEqual(g['missing_fixed_roots'],['onnxruntime'])
        self.assertEqual(g['known_embedding_nodes'],25);self.assertTrue(g['psutil_selected'])
        self.assertTrue(g['unknown_actual_closure']);self.assertEqual(g['unreachable_fixed_nodes'],[])
        self.assertEqual([(s['reachable_candidate_nodes'],s['active_declared_edges'],s['unresolved_active_declared_edges']) for s in g['scenarios']],[(28,29,0),(28,29,0)])
        self.assertNotEqual(g['scenarios'][0]['scenario_metadata_graph_sha256'],g['scenarios'][1]['scenario_metadata_graph_sha256'])
        raw=C(self.b);p=subprocess.run([sys.executable,'-I','-B','-S',D.__file__,'intake',H(raw),*self.args,x['diagnostic_sha256']],input=raw,cwd=ROOT,capture_output=True,timeout=300)
        self.assertEqual(p.returncode,2,p.stderr);self.assertEqual(p.stderr,b'')
        y=json.loads(p.stdout);self.denial(y);self.assertEqual(y['diagnostic'],d);self.assertEqual(y['phase'],'diagnostic-verified-denied')
        print('actual adopt wheel request bound to both unselected candidate graphs; CLI intake denied',flush=True)
    def test_resealed_semantic_mutations(self):
        for kind in ('operation','scenario','status'):
            b=copy.deepcopy(self.b);d=b['diagnostic']
            if kind=='operation':d['operation']='revoke'
            elif kind=='scenario':d['graph']['scenarios'][0]['scenario_metadata_graph_sha256']=d['graph']['scenarios'][1]['scenario_metadata_graph_sha256']
            else:d['status']='ACCEPTED';d['admission']='ALLOWED'
            raw=C(b)
            with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,'recomputed operation diagnostic'):
                D.intake(raw,H(raw),*self.args,H(C(d)))
    def test_closed_input(self):
        raw=C(self.b)[:-1]+b',"schema":1}'
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):D.intake(raw,H(raw),*self.args,self.prepared['diagnostic_sha256'])
        p=subprocess.run([sys.executable,'-I','-B','-S',D.__file__,'prepare','arbitrary.json'],capture_output=True,cwd=ROOT)
        self.assertEqual(p.returncode,1);x=json.loads(p.stdout);self.assertEqual(x['status'],'REJECTED')
        self.assertEqual(x['admission'],'DENIED')
        for k,v in D.FLAGS.items():self.assertIs(x[k],v,k)

if __name__=='__main__':unittest.main(verbosity=2)

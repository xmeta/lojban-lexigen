"""Actual fixed metadata graphs, negative cases and offline CLI denial."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/g0_onnx_candidate_declared_graph_v1.py'
raw=ENTRY.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='266f5edea1d003fa3bf08e94b0f6943c6c7752b3f7bf66a8e5b22544d44a440b'
g=types.ModuleType('_fixed_graph');g.__file__=str(ENTRY);exec(compile(raw,str(ENTRY),'exec',dont_inherit=True),g.__dict__)

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=g.capture(g.LEAF);cls.doc=json.loads(cls.raw)
        v=types.ModuleType('_fixed_direct');v.__file__=str(ROOT/g.DIRECT)
        exec(compile(g.capture(g.DIRECT),v.__file__,'exec',dont_inherit=True),v.__dict__);cls.v=v
        raw=v.capture(v.EVIDENCE);cls.direct=v.validate(evidence_bytes=raw,evidence_sha256=v.sha(raw))
        k=types.ModuleType('_fixed_known');k.__file__=str(ROOT/v.KNOWN);exec(compile(v.capture(v.KNOWN),k.__file__,'exec',dont_inherit=True),k.__dict__)
        p,cls.s=k.load();args=k.construct(cls.s);k.checked(p,args,args);cls.env=k.ENV;cls.prior=cls.s.base.parse(args['receipt_bytes'])
        cls.leaves={r['name']:g.leaf(r,v,cls.s,cls.env) for r in cls.doc['rows']}

    def test_actual_graphs(self):
        x=g.validate(leaf_bytes=self.raw,leaf_sha256=g.sha(self.raw))
        self.assertEqual(x['status'],'BLOCKED_UNSELECTED_DECLARED_GRAPH_ONLY')
        self.assertEqual(x['admission'],'DENIED');self.assertEqual(x['fixed_lock_count'],35)
        self.assertEqual(x['scenario_count'],2)
        for r,size in zip(x['scenarios'],[24130872,28150095]):
            self.assertEqual((r['reachable_candidate_nodes'],r['active_declared_edges'],r['total_declarations'],r['unresolved_active_declared_edges']),(28,29,345,0))
            self.assertEqual(r['additional_declared_wheel_bytes'],size)
        self.assertNotEqual(x['scenarios'][0]['scenario_metadata_graph_sha256'],x['scenarios'][1]['scenario_metadata_graph_sha256'])
        self.assertTrue(x['leaf_candidates'][0]['requires_python_constraint_absent'])
        for k,value in g.FLAGS.items():self.assertIs(x[k],value)

    def test_resealed_leaf_evidence_rejected(self):
        d=copy.deepcopy(self.doc);d['rows'][0]['requires_dist']=['new-dep'];b=g.canonical(d)
        with self.assertRaises(ValueError):g.validate(leaf_bytes=b,leaf_sha256=g.sha(b))
        with self.assertRaises(ValueError):g.validate(leaf_bytes=self.raw,leaf_sha256='1'*64)

    def test_leaf_mutations(self):
        for field,value in [('requires_dist',['new-dep']),('requires_python','>=3.99'),('metadata_base64','AAAA'),('wheel_sha256','1'*64),('execution_authorized',True),('metadata_url','https://example.invalid/payload')]:
            with self.subTest(field=field):
                d=copy.deepcopy(self.doc['rows'][0]);d[field]=value
                with self.assertRaises(ValueError):g.leaf(d,self.v,self.s,self.env)

    def test_graph_missing_and_incompatible_leaf(self):
        o=self.direct['candidates'][0];identity=self.v.CANDIDATES[o['version']]
        d=copy.deepcopy(self.leaves);d.pop('protobuf')
        with self.assertRaises(ValueError):g.graph(self.s,self.env,self.prior,o,d,identity)
        d=copy.deepcopy(self.leaves);d['protobuf']['version']='4.25.7'
        with self.assertRaises(ValueError):g.graph(self.s,self.env,self.prior,o,d,identity)
        o=copy.deepcopy(o);o['decisions'][0]['active']=False
        with self.assertRaises(ValueError):g.graph(self.s,self.env,self.prior,o,self.leaves,identity)

    def test_fixed_cli(self):
        for args,code,status in [([],2,'BLOCKED_UNSELECTED_DECLARED_GRAPH_ONLY'),(['arbitrary.json'],1,'REJECTED')]:
            p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),*args],capture_output=True,check=False)
            self.assertEqual(p.returncode,code,p.stderr);x=json.loads(p.stdout);self.assertEqual(x['status'],status)
            self.assertEqual(x['admission'],'DENIED')
            for k,value in g.FLAGS.items():self.assertIs(x[k],value)

if __name__=='__main__':unittest.main(verbosity=2)

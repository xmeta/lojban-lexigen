"""Actual prior partial validator over known-root synthetic metadata."""
import copy
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ENTRY=Path(__file__).with_name('g0_bekko_known_root_projection_v1.py')
M=types.ModuleType('_projection_test');M.__file__=str(ENTRY)
exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec'),M.__dict__)

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.args,cls.out=M.build()
    def check(self,args):
        with ExitStack() as stack:
            for owner,name in ((socket,'socket'),(subprocess,'Popen'),(sqlite3,'connect')):
                stack.enter_context(patch.object(owner,name,side_effect=AssertionError('operational access')))
            return M.validate(**args)
    def change(self,fn):
        a=dict(self.args);r=json.loads(a['receipt_bytes']);fn(r)
        a['receipt_bytes']=M.canonical(r);a['receipt_sha256']=M.sha(a['receipt_bytes'])
        return a
    def reject(self,fn):
        with self.assertRaises(ValueError):self.check(self.change(fn))
    def test_actual_partial(self):
        out=self.check(self.args)
        self.assertEqual(out,self.out)
        self.assertEqual(out['selected_nodes'],25)
        self.assertEqual(out['marker_checks'],339)
        self.assertEqual(out['active_version_checks'],25)
        self.assertEqual(out['inactive_version_not_evaluated'],314)
        self.assertEqual(out['missing_selected_roots'],['onnxruntime'])
        self.assertEqual(out['unreachable_supplied_nodes'],[])
        self.assertIn('psutil',out['reachable_supplied_nodes'])
        self.assertTrue(all(out[k] is False for k in M.FLAGS))
        self.assertTrue(out['bounded_marker_version_consistent'])
        self.assertEqual(M.build(),(self.args,self.out))
    def test_missing_psutil_even_if_prior_accepts(self):
        def omit(r):
            r['nodes']=[n for n in r['nodes'] if n['name']!='psutil']
            r['decisions']=[e for e in r['decisions'] if e['parent']!='psutil']
        a=self.change(omit)
        p,_=M.load()
        self.assertEqual(p.validate(**a)['missing_selected_roots'],['onnxruntime','psutil'])
        with self.assertRaisesRegex(ValueError,'not exact reconstructed'):self.check(a)
    def test_extra_unreachable_even_if_prior_accepts(self):
        p,s=M.load();nodes,meta,_=s.base.load_fixed()
        # mpmath is disconnected and has no active dependencies on this target.
        k='mpmath';m=meta[k]
        def add(r):
            r['nodes'].append(dict(name=k,**{f:m[f] for f in ('version','filename','wheel_sha256','metadata_sha256')},python_decision='compatible-external-claim'))
            for i,req in enumerate(m['requires_dist']):
                child,active,_,_=s.declaration(req,M.ENV)
                self.assertFalse(active)
                r['decisions'].append(dict(parent=k,index=i,requirement=req,child=child,marker_decision='inactive',version_decision='not-applicable'))
        a=self.change(add)
        self.assertEqual(p.validate(**a)['unreachable_supplied_nodes'],[k])
        with self.assertRaisesRegex(ValueError,'not exact reconstructed'):self.check(a)
    def test_edges_and_versions(self):
        self.reject(lambda r:r['decisions'].pop())
        self.reject(lambda r:r['decisions'].append(copy.deepcopy(r['decisions'][0])))
        self.reject(lambda r:next(e for e in r['decisions'] if e['marker_decision']=='active').update(marker_decision='inactive',version_decision='not-applicable'))
        self.reject(lambda r:next(e for e in r['decisions'] if e['marker_decision']=='inactive').update(marker_decision='active',version_decision='compatible-external-claim'))
        self.reject(lambda r:next(e for e in r['decisions'] if e['marker_decision']=='active').update(version_decision='verified'))
        self.reject(lambda r:r['nodes'][0].update(version='999'))
        self.reject(lambda r:r['decisions'][0].update(index=True))
    def test_authority_and_repin(self):
        for key,val in [('native_scope','verified'),('runtime_scope','verified'),('formal_g0_accepted',True),('schema',True),('evidence_kind','external-claim')]:
            self.reject(lambda r:r.update({key:val}))
        self.reject(lambda r:r['nodes'].reverse())
        a=dict(self.args,receipt_sha256='1'*64)
        with self.assertRaises(ValueError):self.check(a)
        t=json.loads(self.args['target_bytes']);t['environment']['python_full_version']='3.12.2';t['environment']['implementation_version']='3.12.2'
        tb=M.canonical(t)
        a=self.change(lambda r:r.update(target_sha256=M.sha(tb)));a.update(target_bytes=tb,target_sha256=M.sha(tb))
        with self.assertRaises(ValueError):self.check(a)
    def test_source_tamper_before_execution(self):
        for damaged in M.PINS:
            with tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();(root/'tools').mkdir()
                for name,pin in M.PINS.items():
                    raw=M.capture(name,pin)
                    (root/name).write_bytes(raw if name!=damaged else b'raise AssertionError("tampered source executed")\n')
                with patch.object(M,'ROOT',root),patch('builtins.compile',side_effect=AssertionError('compiled')) as comp:
                    with self.assertRaisesRegex(ValueError,'source pin'):M.load()
                    comp.assert_not_called()

if __name__=='__main__':unittest.main(verbosity=2)


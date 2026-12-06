"""Actual managed v9 operation diagnostic and source-only capsule boundary."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v9.py'
PINS={
 'tools/run_product_managed_entry_v9.py':('a617b316586c718d0636ea49af4fa873aede709b','d2614432ce70ff6e2b7f15be8239375cfa880832d59482c94f457cab37e05243'),
 'tools/test_product_onnx_operation_diagnostic_v1.py':('f6cbb61aa40b1e0e2388eac608cd3031f1e24cdf','dd1ed9550170e8a333e02ad8ac250fb160d64eb8eb4e639915a2a2b4a10865fc')}
def load(n):
    p=ROOT/n;b=p.read_bytes()
    assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())==PINS[n]
    m=types.ModuleType('_fixed_'+p.stem);m.__file__=str(p);exec(compile(b,str(p),'exec',dont_inherit=True),m.__dict__);return m
V=load('tools/run_product_managed_entry_v9.py')
F=load('tools/test_product_onnx_operation_diagnostic_v1.py')
C=F.C;H=F.H
def cli(args,raw=b'',entry=ENTRY):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*args],input=raw,cwd=entry.parent.parent,capture_output=True,timeout=360)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

class Tests(unittest.TestCase):
    def test_actual_managed_routes(self):
        # Reuse the prior fixture factory, not its test methods.
        F.Tests.setUpClass();e=F.Tests.evidence;args=F.Tests.args
        raw=C(e);rc,events=cli(['prepare-onnx-diagnostic',H(raw),*args],raw)
        self.assertEqual(rc,2);out,=events;self.assertEqual(out,F.Tests.prepared)
        raw=C(F.Tests.b);rc,events=cli(['verify-onnx-diagnostic',H(raw),*args,out['diagnostic_sha256']],raw)
        self.assertEqual(rc,2);x,=events;self.assertEqual(x,dict(out,phase='diagnostic-verified-denied'))
        self.assertEqual(x['admission'],'DENIED')
        for k,v in F.D.FLAGS.items():self.assertIs(x[k],v,k)
        print('actual managed v9 prepare/verify, both unselected graphs, no authority',flush=True)
    def test_inspect_closed_routes_and_source_swap(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual((out['fixed_source_count'],out['fixed_source_bytes'],len(out['managed_routes'])),(183,3298726,23))
        self.assertTrue(out['legacy_direct_execution_remains_reachable'])
        for k in ('distribution_verified','managed_legacy_dispatch_allowed','dispatched'):self.assertIs(out[k],False)
        for args in (['inspect','extra'],['prepare-onnx-diagnostic'],['verify-onnx-diagnostic',*(['0'*64]*11)],['prepare-onnx-diagnostic','--db','arbitrary'],['arbitrary']):
            rc,events=cli(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        # Modify a newly owned temporary copy only. The fixed graph evidence
        # must fail before any candidate diagnostics can execute.
        with tempfile.TemporaryDirectory(prefix='lexigen-v9-source-swap-') as td:
            root=Path(td).resolve()
            names=(V.NAME,*V.PINS)
            for n in names:
                p=root/n;p.parent.mkdir(parents=True,exist_ok=True)
                with p.open('xb') as f:f.write((ROOT/n).read_bytes())
            with (root/'docs/evidence/g0-onnx-missing-leaf-candidates-20261207.json').open('ab') as f:f.write(b' ')
            rc,events=cli(['inspect'],entry=root/V.NAME);self.assertEqual(rc,2)
            self.assertEqual(events[0]['status'],'REJECTED')
if __name__=='__main__':unittest.main(verbosity=2)

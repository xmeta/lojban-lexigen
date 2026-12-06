"""Actual managed v8 prospective claims and closed routes, no authority."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v8.py'
p=ROOT/'tools/test_product_wheel_claim_subject_v1.py';raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='24b3595645f21369f8d65f712dfef4f133346bb613b22e77fdbdc37baad627b0'
T=types.ModuleType('_fixed_wheel_test_helpers');T.__file__=str(p)
exec(compile(raw,str(p),'exec',dont_inherit=True),T.__dict__)
W=T.W;C=W.canonical;H=W.sha

def cli(args,raw=b'',entry=ENTRY):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*args],input=raw,cwd=entry.parent.parent,
        capture_output=True,timeout=360)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

class Tests(unittest.TestCase):
    def test_actual_adopt_managed_wheel_claim(self):
        rc,events=cli(['prepare-external'],'美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n'.encode('utf8'))
        self.assertEqual(rc,2);e=events[-1];self.assertEqual(e['status'],'BLOCKED_REQUEST_PREPARED',e)
        self.assertTrue(all(e[k] is False for k in ('service_invoked','service_db_created','service_db_opened')))
        data,args=T.T.fixture(e);raw=C(data)
        rc,events=cli(['prepare-complete-external',H(raw),*args],raw)
        self.assertEqual(rc,2);prior,=events;self.assertEqual(prior['status'],'BLOCKED',prior)
        self.assertEqual(prior['operation'],'adopt')
        _,mods=W.load();projection=W.projection(data,mods[W.LEDGER]);prior_pin=prior['request_sha256']
        claims=T.claims(projection,prior_pin);d=dict(schema=1,scope=W.SCOPE,complete_evidence=data,wheel_claims=claims)
        args=(*args,prior_pin,H(C(claims)));raw=C(d)
        rc,events=cli(['prepare-wheel-claims',H(raw),*args],raw)
        self.assertEqual(rc,2);out,=events;self.assertEqual(out['status'],'BLOCKED',out)
        self.assertEqual(out['selected_union_count'],35);self.assertEqual(out['operation'],'adopt')
        b=dict(schema=1,scope=W.SCOPE,evidence=d,request=out['request'],envelope=T.envelope(out['request_sha256']))
        raw=C(b);rc,events=cli(['wheel-claim-authorization',H(raw),*args,out['request_sha256']],raw)
        self.assertEqual(rc,2);checked,=events;self.assertEqual(checked['status'],'BLOCKED',checked)
        self.assertEqual(checked['request'],out['request']);self.assertEqual(checked['phase'],'pre-dispatch-denied')
        for k,v in W.FLAGS.items():self.assertIs(checked[k],v,k)
        print('actual managed adopt, complete request, 35-wheel prospective claims; all actual authorization denied',flush=True)
    def test_inspect_closed_routes_and_source_swap(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual(out['fixed_source_count'],177);self.assertEqual(len(out['managed_routes']),21)
        self.assertFalse(out['distribution_verified']);self.assertFalse(out['managed_legacy_dispatch_allowed'])
        for args in (['prepare-wheel-claims'],['wheel-claim-authorization',*(['0'*64]*10)],
            ['prepare-wheel-claims','--db','arbitrary'],['inspect','extra'],['arbitrary']):
            rc,events=cli(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        with tempfile.TemporaryDirectory(prefix='lexigen-v8-source-swap-') as td:
            root=Path(td).resolve();tools=root/'tools';tools.mkdir()
            for n in ('run_product_managed_entry_v8.py','run_product_managed_entry_v7.py'):
                (tools/n).write_bytes((ROOT/'tools'/n).read_bytes())
            n='product_wheel_claim_subject_v1.py'
            (tools/n).write_bytes((ROOT/'tools'/n).read_bytes()+b'\nraise RuntimeError("must not execute")\n')
            rc,events=cli(['inspect'],entry=tools/ENTRY.name);self.assertEqual(rc,2)
            self.assertEqual(events[0]['status'],'REJECTED')
if __name__=='__main__':unittest.main(verbosity=2)

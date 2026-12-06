"""Fixed model-claim route through managed v2 and unchanged v1 delegation."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v2.py'
def fixed(name,pin):
    p=ROOT/'tools'/name;raw=p.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==pin
    m=types.ModuleType('_test_'+p.stem);m.__file__=str(p)
    exec(compile(raw,str(p),'exec',dont_inherit=True),m.__dict__)
    return m
F=fixed('test_product_external_model_claim_intake_v1.py','b814eb194f441d3f7a6587d9b5f81ad0d9839fec38131ee487c145aa6d19d4cf')
M=F.M

def cli(args,raw=b''):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),*args],input=raw,capture_output=True,timeout=300)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

class Tests(unittest.TestCase):
    def test_actual_prepared_model_claim(self):
        # The G0 operation input comes from the actual managed v1 preparation
        # route, delegated by v2, not the test fixture's invented request.
        raw=('美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n').encode()
        rc,events=cli(['prepare-external'],raw);self.assertEqual(rc,2)
        prepared=[x for x in events if x.get('status')=='BLOCKED_REQUEST_PREPARED']
        self.assertEqual(len(prepared),1)
        p=prepared[0];self.assertFalse(p['service_invoked']);self.assertFalse(p['service_db_created'])
        d=F.fixture();d['g0_request']=p['proof']['g0_request'];d['g0_manifest']=p['proof']['g0_manifest']
        for role in M.ROLES:F.seal(d,role)
        rp=M.sha(M.canonical(d['g0_request']));mp=M.sha(M.canonical(d['g0_manifest']))
        def invoke(value):
            raw=M.canonical(value);return cli(['model-claim',M.sha(raw),rp,mp],raw)
        rc,events=invoke(d);self.assertEqual(rc,2);out,=events
        self.assertEqual(out['status'],'BLOCKED');self.assertTrue(out['external_claim_metadata_consistent'])
        for k,v in M.FLAGS.items():self.assertIs(out[k],v)
        self.assertEqual(out['g0_request_sha256'],rp);self.assertEqual(out['g0_manifest_sha256'],mp)
        self.assertEqual(out['operation'],'adopt')
        self.assertEqual([(out['roles'][k]['file_references'],out['roles'][k]['rights_claims'],out['roles'][k]['selected_wheel_metadata_count']) for k in M.ROLES],[(8,16,34),(2,4,25)])
        self.assertEqual(out['roles']['embedding']['missing_roots'],['onnxruntime'])
        bad=copy.deepcopy(d);row=bad['roles']['embedding'];key=next(iter(row['claims']))
        row['claims'][key]['file']['size']+=1;F.seal(bad,'embedding')
        rc,events=invoke(bad);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')

    def test_closed_route_and_delegation(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual(out['fixed_source_count'],165)
        self.assertEqual(len(out['managed_routes']),9);self.assertIn('model-claim',out['managed_routes'])
        self.assertFalse(out['distribution_verified']);self.assertFalse(out['managed_legacy_dispatch_allowed'])
        for args in (['model-claim','1'*64],['model-claim','1'*64,'2'*64,'3'*64,'--db','x'],
                     ['tools/run_product_v2_service.py'],['inspect','extra']):
            rc,events=cli(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        rc,events=cli(['review'],'美しい\n'.encode());self.assertEqual(rc,0)
        self.assertTrue(any(x.get('状態')=='既存語優先' and x.get('生成') is False for x in events))
        self.assertFalse(any(x.get('状態')=='合成操作完了' for x in events))
if __name__=='__main__':unittest.main(verbosity=2)

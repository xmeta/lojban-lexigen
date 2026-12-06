"""Actual v4 CLI route and operation witness; no actual dictionary payload."""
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
ENTRY=ROOT/'tools/run_product_managed_entry_v4.py'
FIXTURE=ROOT/'tools/test_product_external_dictionary_claim_intake_v1.py'
F=types.ModuleType('_dictionary_claim_fixture');F.__file__=str(FIXTURE)
exec(compile(FIXTURE.read_bytes(),str(FIXTURE),'exec',dont_inherit=True),F.__dict__)
SETUP='美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n合成改訂\n承認\n実行\n'
def cli(args,raw=b'',entry=ENTRY):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*args],input=raw,
        cwd=entry.parent.parent,capture_output=True,timeout=240)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]
def submit(d,expected=None):
    raw=F.C(d)
    return cli(['dictionary-product-claim',F.H(raw),*(F.pins(d) if expected is None else expected)],raw)

class Tests(unittest.TestCase):
    def test_actual_edit_witness_to_denied_dictionary_claim(self):
        rc,events=cli(['prepare-external-edit'],SETUP.encode('utf8'));self.assertEqual(rc,2)
        e=events[-1];self.assertEqual(e['status'],'BLOCKED_REQUEST_PREPARED',e)
        self.assertTrue(e['target_fixture_bytes_unchanged'])
        self.assertFalse(e['target_mutation_dispatched'])
        proof=e['proof'];d=F.fixture(proof['g0_request'],proof['g0_manifest'])
        rc,events=submit(d);self.assertEqual(rc,2);out,=events
        self.assertEqual(out['status'],'BLOCKED',out)
        self.assertEqual(out['operation'],'edit')
        self.assertEqual(out['g0_manifest_sha256'],e['request']['g0_manifest_sha256'])
        for k,v in F.M.FLAGS.items():self.assertIs(out[k],v,k)
        self.assertEqual((out['comparison_field_count'],out['retained_field_count'],out['comparison_only_field_count'],
            out['product_claim_count']),(13,4,9,8))
        bad=copy.deepcopy(d);bad['product_selection']['retained_fields'].append('notes')
        rc,events=submit(F.seal(bad));self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        bad=copy.deepcopy(d);bad['product_claims']['definition_id|product-local-import-use']['purpose']='product-redistribution'
        rc,events=submit(F.seal(bad));self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        print('actual edit witness; 13/4/9/8; target unchanged; product rights denied',flush=True)
    def test_inspect_and_closed_routes(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual(out['fixed_source_count'],167)
        self.assertEqual(len(out['managed_routes']),12)
        self.assertTrue({'dictionary-product-claim','prepare-external-edit','prepare-external-revoke','model-claim'}<=set(out['managed_routes']))
        self.assertFalse(out['distribution_verified']);self.assertFalse(out['managed_legacy_dispatch_allowed'])
        for args in (['dictionary-product-claim'],['dictionary-product-claim',*(['0'*64]*5)],
            ['prepare-external-edit','--db','x'],['inspect','extra'],['arbitrary']):
            rc,events=cli(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        rc,events=cli(['review'],'美しい\n'.encode());self.assertEqual(rc,0)
        self.assertTrue(any(x.get('状態')=='既存語優先' for x in events))
    def test_source_tamper_before_execution(self):
        with tempfile.TemporaryDirectory(prefix='lexigen-v4-test-source-') as td:
            root=Path(td).resolve();tools=root/'tools';tools.mkdir()
            for name in ('run_product_managed_entry_v4.py','run_product_managed_entry_v3.py'):
                (tools/name).write_bytes((ROOT/'tools'/name).read_bytes())
            n='product_external_dictionary_claim_intake_v1.py'
            (tools/n).write_bytes((ROOT/'tools'/n).read_bytes()+b'\nraise RuntimeError("must not execute")\n')
            rc,events=cli(['inspect'],entry=tools/ENTRY.name)
            self.assertEqual(rc,2);out,=events;self.assertEqual(out['status'],'REJECTED')
            self.assertFalse(out['product_import_authorized'])
if __name__=='__main__':unittest.main(verbosity=2)

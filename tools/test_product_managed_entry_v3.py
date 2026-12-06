"""Actual managed v3 routes, fixed capture and unchanged v2 delegation."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v3.py'
SETUP='美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n'
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):
    return json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def cli(args,raw=b'',entry=ENTRY):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*args],input=raw,
        cwd=entry.parent.parent,capture_output=True,timeout=240)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

class Tests(unittest.TestCase):
    def test_managed_edit_and_revoke(self):
        for action,lines in (('edit',SETUP+'合成改訂\n承認\n実行\n'),('revoke',SETUP+'承認\n実行\n')):
            with self.subTest(action=action):
                rc,events=cli(['prepare-external-'+action],lines.encode())
                self.assertEqual(rc,2)
                self.assertEqual(events[-1]['status'],'BLOCKED_REQUEST_PREPARED',events[-1])
                out=events[-1];self.assertEqual(out['request']['operation'],action)
                self.assertEqual(out['request']['expected_revision'],1)
                self.assertEqual(out['request_sha256'],sha(canonical(out['request'])))
                self.assertEqual(out['proof_sha256'],sha(canonical(out['proof'])))
                self.assertIs(out['synthetic_setup_committed'],True)
                self.assertIs(out['target_fixture_bytes_unchanged'],True)
                self.assertEqual((out['target_revision_before'],out['target_revision_after']),(1,1))
                for key in ('target_mutation_dispatched','target_service_invoked','production_authorized',
                    'execution_authorized','mutation_authorized','external_authorization_verified','formal_g0_accepted'):
                    self.assertIs(out[key],False,key)
    def test_inspect_closed_routes_and_delegation(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual(out['fixed_source_count'],166)
        self.assertEqual(len(out['managed_routes']),11)
        self.assertTrue({'prepare-external-edit','prepare-external-revoke','model-claim'}<=set(out['managed_routes']))
        self.assertFalse(out['distribution_verified']);self.assertFalse(out['managed_legacy_dispatch_allowed'])
        for args in (['prepare-external-edit','--db','x'],['prepare-external-revoke','extra'],['inspect','extra'],['arbitrary'],['model-claim']):
            rc,events=cli(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        rc,events=cli(['review'],'美しい\n'.encode())
        self.assertEqual(rc,0);self.assertTrue(any(x.get('状態')=='既存語優先' for x in events))
    def test_source_tamper_before_execution(self):
        with tempfile.TemporaryDirectory(prefix='lexigen-v3-test-source-') as td:
            root=Path(td).resolve();tools=root/'tools';tools.mkdir()
            for name in ('run_product_managed_entry_v3.py','run_product_managed_entry_v2.py'):
                (tools/name).write_bytes((ROOT/'tools'/name).read_bytes())
            name='product_external_request_prepare_v2.py'
            (tools/name).write_bytes((ROOT/'tools'/name).read_bytes()+b'\nraise RuntimeError("must not execute")\n')
            rc,events=cli(['prepare-external-edit'],SETUP.encode(),tools/ENTRY.name)
            self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
            self.assertEqual(len(events),1)
            self.assertIs(events[0]['target_mutation_dispatched'],False)
if __name__=='__main__':unittest.main(verbosity=2)

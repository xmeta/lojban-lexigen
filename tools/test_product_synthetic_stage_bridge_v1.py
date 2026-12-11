"""Actual fixed-child bridge tests; no real assets."""
import hashlib
import json
from pathlib import Path
import queue
import re
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ENTRY=Path(__file__).with_name('run_product_synthetic_stage_bridge_v1.py')
M=types.ModuleType('bridge');M.__file__=str(ENTRY)
raw=ENTRY.read_bytes()
if hashlib.sha256(raw).hexdigest()!='abde77315cb8e23f3bff331d8f9afd84a126867bcb97519de0f2c67b109846be':
    raise ValueError('test bridge source pin')
exec(compile(raw,str(ENTRY),'exec'),M.__dict__)
PREFIX=['美しい男性','除外 s0 s1','選択 melnau']

class Tests(unittest.TestCase):
    def invoke(self,lines,mode='review-adopt',extra=()):
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),mode,*extra],input=('\n'.join(lines)+'\n').encode(),capture_output=True,timeout=150)
        events=[json.loads(x) for x in p.stdout.splitlines()]
        self.assertEqual(p.stderr,b'')
        for e in events:
            for k,v in M.FLAGS.items():self.assertIs(e[k],v)
        self.assertIsNone(re.search(rb'\b[0-9a-f]{64}\b',p.stdout))
        return p.returncode,events
    def test_actual_two_queries(self):
        for prefix,word in [(PREFIX,'melnau'),(['論理の言語の集団','除外 s0 s1 s2 s3','選択 lojbangri'],'lojbangri')]:
            code,e=self.invoke(prefix+['承認','実行','終了'])
            self.assertEqual(code,0,e)
            self.assertEqual([x['状態'] for x in e],['検索待ち','既存候補レビュー','本番実行前検証','表示一致','同意待ち','承認準備済み','合成操作完了','操作選択','終了'])
            self.assertEqual(e[-3]['完全一致']['語'],word)
            self.assertEqual(e[-3]['完全一致']['語義'],prefix[0])
    def test_actual_existing_priority_and_unknown(self):
        for query,word in [('美しい','melbi'),('論理言語集団','lojbaugri')]:
            code,e=self.invoke([query]);self.assertEqual(code,0,e)
            self.assertEqual(e[-1]['状態'],'既存語優先');self.assertIs(e[-1]['生成'],False)
            self.assertEqual(e[-1]['候補'][0]['語'],word)
        code,e=self.invoke(['論理の言語の集団','既存 s0']);self.assertEqual(code,0,e)
        self.assertEqual(e[-1]['状態'],'既存語選択');self.assertIs(e[-1]['生成'],False)
        self.assertEqual(e[-1]['候補'][0]['候補ID'],'s0')
        code,e=self.invoke(['未知']);self.assertEqual(code,2,e)
        self.assertIn('未対応',[x['状態'] for x in e])
        self.assertNotIn('合成操作完了',[x['状態'] for x in e])
    def test_actual_lifecycle_and_readback(self):
        code,e=self.invoke(PREFIX+['承認','実行','履歴','検索 melnau',
             '編集 合成改訂一','承認','実行','編集 合成改訂二','承認','実行',
             '取消','承認','実行','検索 melnau','履歴','終了'])
        self.assertEqual(code,0,e)
        completed=[x for x in e if x['状態']=='合成操作完了']
        self.assertEqual([x['操作'] for x in completed],['adopt','edit','edit','revoke'])
        self.assertEqual([x['版'] for x in completed],[1,2,3,4])
        self.assertEqual([len(x['履歴']) for x in completed],[1,2,3,4])
        self.assertEqual(completed[2]['完全一致']['語義'],'合成改訂二')
        self.assertIsNone(completed[3]['完全一致'])
        lookups=[x['結果'] for x in e if x['状態']=='完全一致検索']
        self.assertEqual(lookups,[completed[0]['完全一致'],None])
        self.assertEqual([x['履歴'] for x in e if x['状態']=='履歴'],
                         [completed[0]['履歴'],completed[3]['履歴']])
        self.assertEqual(sum(x['状態']=='承認準備済み' for x in e),4)
    def test_actual_refusal_and_revoked_no_reuse(self):
        for tail,ops in [(['編集 改訂','承認','拒否'],['adopt']),
                         (['取消','承認','実行','編集 不許可'],['adopt','revoke'])]:
            code,e=self.invoke(PREFIX+['承認','実行']+tail)
            self.assertEqual(code,2,e)
            self.assertEqual([x['操作'] for x in e if x['状態']=='合成操作完了'],ops)
    def test_denial_inputs(self):
        for lines in (['美しい未知の男性'],['美しい男性','除外 s0'],['美しい男性','除外 s0 s0'],PREFIX[:2]+['選択 fake'],PREFIX+['実行'],PREFIX+['承認'],PREFIX+['承認','拒否'],PREFIX+['拒否']):
            with self.subTest(lines=lines):
                code,e=self.invoke(lines)
                self.assertEqual(code,2,e)
                self.assertNotIn('合成操作完了',[x['状態'] for x in e])
    def test_parity_order_and_types(self):
        for a,b in [([1,2],[2,1]),([True],[1]),([{'語':'a'}],[{'語':'b'}])]:
            with self.assertRaises(ValueError):M.parity({'候補':a},{'候補':b},('候補',))
    def test_recover(self):
        code,e=self.invoke(['{"db_path":"arbitrary"}'],mode='recover')
        self.assertEqual(code,2)
        self.assertIs(e[-1]['db_opened'],False)
        self.assertIs(e[-1]['new_db_created'],False)
        self.assertIs(e[-1]['custodian_loss_recovery_verified'],False)
    def test_fixed_routes_and_pins(self):
        for name in M.PINS:self.assertTrue(M.pin(name).is_file())
        with self.assertRaises(ValueError):M.Child(M.WORK,'recover')
        with patch.dict(M.PINS,{M.WORK:('0'*40,'0'*64)}):
            with self.assertRaises(ValueError):M.pin(M.WORK)
        with self.assertRaises(ValueError):M.run()
        for event in ('socket.connect','socket.getaddrinfo','sqlite3.connect','ctypes.dlopen','os.system','os.exec'):
            with self.assertRaises(PermissionError):M.offline(event,())

    def test_child_output_schema_and_forged_authority(self):
        c=object.__new__(M.Child);c.name=M.WORK;c.q=queue.Queue()
        flags={k:False for k in M.COMMON+M.EXTRA[M.WORK]};flags['gold_set_count']=0
        valid=dict(状態='同意待ち',**flags)
        c.q.put(M.canonical(valid));self.assertEqual(c.event('同意待ち'),valid)
        for raw in (M.canonical(dict(valid,production_authorized=True)),
                    M.canonical(dict(valid,gold_set_count=False)),
                    M.canonical(valid).replace(b'{',b'{"gold_set_count":0,',1),b''):
            c.q.put(raw)
            with self.assertRaises(ValueError):c.event('同意待ち')

    def test_actual_bootstrap_rejects_unverified_bytes(self):
        forged=b'raise AssertionError("unverified child executed")\n'
        p=subprocess.run([sys.executable,'-I','-B','-S','-c',M.BOOTSTRAP,
            str(ENTRY.parent/M.WORK),'synthetic-demo',str(len(forged)),*M.PINS[M.WORK]],
            input=forged,capture_output=True,timeout=15)
        self.assertEqual(p.returncode,2)
        self.assertEqual(p.stdout,b'');self.assertNotIn(b'unverified child executed',p.stderr)

    def test_actual_custodian_loss_at_bridge_recovery_entry(self):
        name='test_product_synthetic_custodian_loss_v5.py'
        raw=M.capture(name,M.LOSS_PIN)
        fixture=types.ModuleType('_fixed_bridge_loss_fixture')
        fixture.__file__=str(ENTRY.parent/name)
        exec(compile(raw,fixture.__file__,'exec',dont_inherit=True),fixture.__dict__)
        fixture.ENTRY=ENTRY
        fixture.Tests('test_actual_custodian_loss_and_denial_without_db_access').test_actual_custodian_loss_and_denial_without_db_access()

    def test_actual_tampered_entry_and_legacy_alias(self):
        with tempfile.TemporaryDirectory(prefix='bridge-public-test-') as td:
            root=Path(td)/'tools';root.mkdir()
            entry=root/ENTRY.name;entry.write_bytes(ENTRY.read_bytes())
            for name in M.PINS:
                (root/name).write_bytes((ENTRY.parent/name).read_bytes())
            (root/M.WORK).write_bytes(b'raise AssertionError("forged entry ran")\n')
            for path in (entry,root/'legacy.py'):
                if path!=entry:path.write_bytes(entry.read_bytes())
                p=subprocess.run([sys.executable,'-I','-B','-S',str(path),'review-adopt'],input=b'',capture_output=True,timeout=15)
                self.assertEqual(p.returncode,2)
                self.assertEqual(json.loads(p.stdout)['状態'],'拒否')
                self.assertEqual(p.stderr,b'')

if __name__=='__main__':unittest.main(verbosity=2)


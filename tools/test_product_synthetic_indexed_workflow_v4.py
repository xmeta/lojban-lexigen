"""Indexed v4 integration: actual FTS baseline, G0 denial and SQLite operations."""
import copy
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import __main__ as app

ENTRY=Path(app.__file__).resolve()
QUERY='美しい論理'
PREFIX=[QUERY,'除外 s0 s1 s2','選択 melylogji']


class Tests(unittest.TestCase):
    def invoke(self,lines,entry=ENTRY,options=('synthetic-demo',)):
        p=subprocess.run([sys.executable,'-I','-B','-S',str(entry),*options],
            input=('\n'.join(lines)+'\n').encode('utf8'),capture_output=True,timeout=240)
        out=p.stdout.decode('utf8')
        events=[json.loads(line) for line in out.splitlines()]
        self.assertFalse(re.search(r'\b[0-9a-f]{64}\b',out))
        for e in events:
            for k,v in app.FLAGS.items():
                self.assertIs(type(e[k]),type(v))
                self.assertEqual(e[k],v)
        self.assertNotIn(b'Traceback',p.stderr)
        return p,events

    def test_actual_indexed_lifecycle_expanded_census(self):
        p,e=self.invoke(PREFIX+['承認','実行','履歴','検索 melylogji','編集 合成定義の改訂','承認','実行',
            '取消','承認','実行','検索 melylogji','履歴','終了'])
        self.assertEqual(p.returncode,0,p.stderr);self.assertEqual(p.stderr,b'')
        review=next(x for x in e if x['状態']=='既存候補レビュー')
        self.assertEqual([x['語'] for x in review['候補']],['melbi','logji','lojbaugri'])
        self.assertEqual([x['状態'] for x in e].count('承認準備済み'),3)
        self.assertEqual([x['状態'] for x in e].count('合成実行指示確認'),3)
        rows=[x for x in e if x['状態']=='合成操作完了']
        self.assertEqual([x['操作'] for x in rows],['adopt','edit','revoke'])
        self.assertEqual([x['版'] for x in rows],[1,2,3])
        self.assertEqual(rows[1]['完全一致']['語義'],'合成定義の改訂')
        self.assertIsNone(rows[-1]['完全一致']);self.assertEqual(len(rows[-1]['履歴']),3)
        self.assertIsNone([x['結果'] for x in e if x['状態']=='完全一致検索'][-1])

    def test_old_dismissal_and_forged_consent_rejected(self):
        for lines in ([QUERY,'除外 s0 s1','選択 melylogji','承認','実行'],
                      [QUERY,'除外 s0 s1 s1'],PREFIX+['実行'],PREFIX+['承認','拒否'],
                      PREFIX+['{"approval":true}']):
            with self.subTest(lines=lines):
                p,e=self.invoke(lines)
                self.assertEqual(p.returncode,2,p.stderr)
                self.assertNotIn('合成操作完了',[x['状態'] for x in e])
        p,e=self.invoke([QUERY,'既存 s2'])
        self.assertEqual(p.returncode,0)
        self.assertEqual(e[-1]['候補'][0]['語'],'lojbaugri')

    def test_exact_and_unsupported_baselines(self):
        p,e=self.invoke(['論理言語集団','除外 s0 s1 s2 s3','承認','実行'])
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(e[-1]['状態'],'既存語優先')
        self.assertEqual(e[-1]['候補'][0]['語'],'lojbaugri')
        self.assertNotIn('生成候補レビュー',[x['状態'] for x in e])
        for query in ('melbinanmu','美しい未知の男性','melbi OR "nanmu"*'):
            p,e=self.invoke([query,'除外 s0 s1','承認','実行'])
            self.assertEqual(p.returncode,2,p.stderr)
            self.assertNotIn('生成候補レビュー',[x['状態'] for x in e])

    def test_baseline_census_and_provenance_repin(self):
        l=app.L
        b=app.INDEX.resolve(QUERY)
        old=l.search(QUERY)
        self.assertEqual(len(old['existing']),2);self.assertEqual(len(b['existing']),3)
        for changed in (old,dict(b,manifest_sha256='1'*64),dict(b,snapshot_sha256='2'*64),
                        dict(b,existing=b['existing'][:-1]),dict(b,existing=b['existing'][::-1]),
                        dict(b,provenance=b['provenance'][::-1]),
                        dict(b,dictionary_rights_verified=True),dict(b,production_authorized=0)):
            with self.subTest(changed=changed.keys()),self.assertRaises(ValueError):
                app.compose_receipt(changed,['s0','s1','s2'])
        for dismissed in (['s0','s1'],['s0','s1','s1'],['s0','s1','s9']):
            with self.assertRaises(ValueError):
                app.compose_receipt(b,dismissed)
        receipt=app.compose_receipt(b,['s0','s1','s2'])
        self.assertIs(receipt['historical_v2_receipt_authenticated'],False)
        self.assertIs(receipt['prior_v3_receipt_authenticated'],False)
        self.assertIs(receipt['dismissal']['adoption_eligible'],False)

    def test_packet_approval_and_operation_binding(self):
        l=app.L;tx=app.TX
        b=app.INDEX.resolve(QUERY);req=l.sha(l.canonical(b))
        receipt=app.compose_receipt(b,['s0','s1','s2'])
        c=receipt['candidates'][0]
        packet=app.make_packet(receipt,c,'adopt',None,QUERY,[])
        self.assertEqual(packet['indexed_baseline_sha256'],req)
        self.assertEqual(packet['snapshot_sha256'],b['snapshot_sha256'])
        self.assertEqual(packet['manifest_sha256'],b['manifest_sha256'])
        guard=app.Boundary(b)
        for field,val in [('indexed_baseline_sha256','1'*64),('snapshot_sha256','1'*64),
                          ('manifest_sha256','1'*64),('receipt_sha256','1'*64),
                          ('scope','public synthetic lexical operation v3; no production authority'),
                          ('expected_revision',1),('production_authorized',True)]:
            changed=dict(packet,**{field:val});a=app.Approval(changed)
            prepared=a.consent(a.raw,a.pin,'承認')
            self.assertTrue(a.execute(a.raw,a.pin,*prepared,'実行'))
            with patch.object(app.Boundary,'check') as no_admission:
                with self.assertRaises(ValueError):a.command(receipt,None,[],guard,req)
                no_admission.assert_not_called()
                with self.assertRaises(ValueError):a.command(receipt,None,[],guard,req)
        bad=dict(receipt,prior_v3_receipt_authenticated=0)
        with self.assertRaises(ValueError):app.make_packet(bad,c,'adopt',None,QUERY,[])
        a=app.Approval(packet)
        with self.assertRaises(ValueError):a.command(receipt,None,[],guard,req)
        prepared=a.consent(a.raw,a.pin,'承認')
        with self.assertRaises(ValueError):a.execute(a.raw,a.pin,prepared[0]+b' ',prepared[1],'実行')
        self.assertTrue(a.execute(a.raw,a.pin,*prepared,'実行'))
        raw,pin=a.command(receipt,None,[],guard,req)
        command=tx.command_check(raw,pin)
        self.assertEqual(command['packet_sha256'],a.pin)
        self.assertEqual(command['approval_sha256'],prepared[1])
        self.assertEqual(command['action'],'adopt')
        self.assertEqual(command['runtime_input_binding_sha256'],guard.check('adopt',req,a.pin,prepared[1]))

    def test_actual_g0_denial_and_fresh_index_check(self):
        l=app.L
        b=app.INDEX.resolve(QUERY);req=l.sha(l.canonical(b));guard=app.Boundary(b)
        resolve=guard.check('resolve',req);history=guard.check('history',req)
        self.assertTrue(app.TX.pin(resolve));self.assertNotEqual(resolve,history)
        with self.assertRaises(ValueError):guard.check('resolve','1'*64)
        with self.assertRaises(ValueError):guard.check('adopt',req)
        with self.assertRaises(ValueError):guard.check('history',req,'1'*64,'2'*64)
        fts=app.W.module('product_synthetic_fts_snapshot_v4')
        with fts.Snapshot(l,app.read_fixed('src/store.rs',app.STORE)) as damaged:
            damaged._db.execute('PRAGMA query_only=OFF')
            damaged._db.execute("UPDATE search_fts SET tokens='tampered' WHERE rowid=1")
            damaged._db.execute('PRAGMA query_only=ON')
            with patch.object(app,'INDEX',damaged):
                with self.assertRaises(ValueError):guard.check('resolve',req)

    def test_source_tamper_before_execution_and_recover(self):
        with tempfile.TemporaryDirectory(prefix='public-indexed-v4-test-') as temp:
            root=Path(temp);(root/'tools').mkdir();(root/'src').mkdir()
            entry=root/'tools'/ENTRY.name;shutil.copyfile(ENTRY,entry)
            for name in ('tools/run_product_v2_synthetic_workflow.py','tools/product_synthetic_lexicon_v3.py','src/morph.rs','src/store.rs'):
                shutil.copyfile(app.ROOT/name,root/name)
            (root/'tools/product_synthetic_fts_snapshot_v4.py').write_bytes(b'raise AssertionError("tampered FTS executed")\n')
            p,e=self.invoke([QUERY],entry=entry)
            self.assertEqual(p.returncode,2);self.assertNotIn(b'tampered FTS executed',p.stderr)
            self.assertEqual(e[-1]['状態'],'拒否')
        p,e=self.invoke(['{"db_path":"forged","capsule":"stale"}'],options=('recover',))
        self.assertEqual(p.returncode,2)
        self.assertEqual(e[-1]['状態'],'復旧拒否')
        self.assertIs(e[-1]['db_opened'],False);self.assertIs(e[-1]['new_db_created'],False)

    def test_actual_custodian_loss_at_new_recovery_entry(self):
        # Reuse exact established loss fixture, changing only its test target.
        # The prior test file remains unmodified; it receives no DB capability.
        raw=app.read_fixed('tools/test_product_synthetic_custodian_loss_v5.py',
            ('a453f4381404658d2080f771b924a166d07cccfa',
             'e16e2da52d4553f2931cbbe9c2cf9314d28e1869570bfdacebeecd2596bb071c'))
        fixture=types.ModuleType('_fixed_prior_loss_test')
        fixture.__file__=str(app.ROOT/'tools/test_product_synthetic_custodian_loss_v5.py')
        exec(compile(raw,fixture.__file__,'exec',dont_inherit=True),fixture.__dict__)
        fixture.ENTRY=ENTRY
        fixture.Tests('test_actual_custodian_loss_and_denial_without_db_access').test_actual_custodian_loss_and_denial_without_db_access()


if __name__=='__main__':
    unittest.main(verbosity=2)

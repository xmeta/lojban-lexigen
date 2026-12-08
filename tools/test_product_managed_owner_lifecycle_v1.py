"""Real v11 subprocess lifecycle and closed source/route boundary."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY='tools/run_product_managed_entry_v11.py'
PIN=('ea1df7b1c3e3f4197e620f4395628b3eb4393c03','fc68516e1e6c5a7af1f6f1f25f247cdd3643e18bd8bb5e95de5bbc61282c37e9')
SOURCES=('tools/run_product_managed_entry_v10.py','tools/run_product_synthetic_operation_boundary_v8.py',
         'tools/product_synthetic_owner_scoped_lease_v1.py')
def cli(args,lines=(),root=ROOT):
    path=root/ENTRY;b=path.read_bytes()
    assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())==PIN
    data=('\n'.join(lines)+'\n').encode('utf8') if lines else b''
    p=subprocess.run([sys.executable,'-I','-B','-S',str(path),*args],input=data,cwd=root,capture_output=True,timeout=420)
    if p.stderr:raise AssertionError('unexpected CLI stderr: '+p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

class Tests(unittest.TestCase):
    def test_actual_owner_scoped_lifecycle(self):
        lines=['美しい男性','除外 s0 s1','選択 melnau','承認','実行',
               '履歴','検索 melnau','編集 合成改訂','承認','実行',
               '履歴','検索 melnau','取消','承認','実行','履歴','検索 melnau','終了']
        rc,events=cli(['review'],lines)
        self.assertEqual(rc,0,events[-1]);self.assertEqual(events[-1]['合成完了件数'],3)
        for e in events:
            for k in ('production_authorized','execution_authorized','mutation_authorized','formal_g0_accepted',
                      'formal_gate','freeze','freeze_allowed','actual_dictionary_used','actual_model_used',
                      'redistribution_authorized','user_identity_authenticated','custodian_loss_recovery_verified'):
                self.assertIs(e[k],False,k)
            self.assertIs(type(e['gold_set_count']),int);self.assertEqual(e['gold_set_count'],0)
        g,=[e for e in events if e['状態']=='本番実行前検証']
        self.assertEqual((g['本番'],g['未受入G0'],g['不足固定依存'],g['既知埋め込み候補数']),('拒否',8,['onnxruntime'],25))
        self.assertLess(next(i for i,e in enumerate(events) if e['状態']=='既存候補レビュー'),
                        next(i for i,e in enumerate(events) if e['状態']=='表示一致'))
        done=[e for e in events if e['状態']=='合成操作完了']
        self.assertEqual([(e['操作'],e['版']) for e in done],[('adopt',1),('edit',2),('revoke',3)])
        expected=[{'版':1,'語':'melnau','語義':'美しい男性'},{'版':2,'語':'melnau','語義':'合成改訂'},None]
        for i,e in enumerate(done):
            self.assertIs(e['service_witness_verified'],True)
            self.assertIs(e['owner_scoped_lease_consumed'],True)
            self.assertEqual(e['G0事前判定'],'BLOCKED')
            self.assertEqual(e['完全一致'],expected[i]);self.assertEqual(len(e['履歴']),i+1)
        self.assertEqual([e['結果'] for e in events if e['状態']=='完全一致検索'],expected)
        self.assertEqual([e['履歴'] for e in events if e['状態']=='履歴'],[e['履歴'] for e in done])
        self.assertEqual([h['操作'] for h in done[-1]['履歴']],['採用','編集','取消'])
        print('actual managed v11 review: three owner leases and witnesses, six readbacks, revoke exact empty',flush=True)

    def test_closed_routes_and_denials(self):
        rc,events=cli(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual((out['fixed_source_count'],out['fixed_source_bytes'],len(out['managed_routes'])),(188,3369078,26))
        self.assertEqual(out['review_target'],SOURCES[1]);self.assertEqual(out['owner_lease_source'],SOURCES[2])
        self.assertIn('review-owner-scoped',out['managed_routes'])
        self.assertIs(out['legacy_direct_execution_remains_reachable'],True)
        for k in ('global_execution_enforcement','managed_legacy_dispatch_allowed','distribution_verified',
                  'external_authorization_verified','formal_g0_accepted','shared_db_multi_custodian_verified'):
            self.assertIs(out[k],False,k)
        for args in (['review','--db','arbitrary'],['review-owner-scoped','--trust','arbitrary'],
                     ['inspect','extra'],['recover','extra'],['arbitrary']):
            rc,events=cli(args);self.assertEqual(rc,2);e,=events
            self.assertEqual(e['status'],'REJECTED');self.assertEqual(e['admission'],'DENIED')
            self.assertIs(e['transaction_outcome_known'],False)
        rc,events=cli(['recover']);self.assertEqual(rc,2);e,=events
        self.assertEqual(e['状態'],'復旧拒否');self.assertIs(e['db_opened'],False);self.assertIs(e['new_db_created'],False)
        rc,events=cli(['review-owner-scoped'],['美しい男性','除外 s0 s1','選択 melnau','拒否'])
        self.assertEqual(rc,2);self.assertEqual(events[-1]['状態'],'拒否')
        self.assertEqual(events[-1]['合成完了件数'],0)
        self.assertFalse(any(e.get('owner_scoped_lease_consumed') for e in events))
        with tempfile.TemporaryDirectory(prefix='lexigen-owner-lease-source-swap-') as td:
            root=Path(td).resolve()
            for n in (ENTRY,*SOURCES):
                p=root/n;p.parent.mkdir(parents=True,exist_ok=True)
                with p.open('xb') as f:f.write((ROOT/n).read_bytes())
            with (root/SOURCES[2]).open('ab') as f:f.write(b'\nraise RuntimeError("must not execute")\n')
            rc,events=cli(['inspect'],root=root);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        print('actual v11 source-only inspect, closed routes, consent and lost-owner recovery denied',flush=True)

if __name__=='__main__':unittest.main(verbosity=2)

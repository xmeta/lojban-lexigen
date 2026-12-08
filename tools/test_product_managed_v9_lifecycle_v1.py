"""Actual v9 delegated product lifecycle; disposable synthetic DB only."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v9.py'
PIN=('6288b6997e23284d8b4297774130f28fa8521521','6ba97d9cfd93f34fb617282f0d348bff0671782b68dfd16a8b0ea7d223aba13d')
def cli(route,raw=b''):
    b=ENTRY.read_bytes()
    assert (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())==PIN
    p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),route],input=raw,cwd=ROOT,capture_output=True,timeout=360)
    if p.stderr:raise AssertionError('unexpected CLI stderr')
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]
class Tests(unittest.TestCase):
    def test_actual_delegated_lifecycle(self):
        lines=['美しい男性','除外 s0 s1','選択 melnau','承認','実行',
               '履歴','検索 melnau','編集 合成改訂','承認','実行',
               '履歴','検索 melnau','取消','承認','実行','履歴','検索 melnau','終了']
        rc,events=cli('review',('\n'.join(lines)+'\n').encode('utf8'))
        self.assertEqual(rc,0)
        self.assertEqual(events[-1]['状態'],'終了');self.assertEqual(events[-1]['合成完了件数'],3)
        for e in events:
            for k in ('production_authorized','execution_authorized','mutation_authorized','formal_g0_accepted',
                      'formal_gate','freeze','freeze_allowed','actual_dictionary_used','actual_model_used',
                      'redistribution_authorized','user_identity_authenticated','custodian_loss_recovery_verified'):
                self.assertIs(e[k],False,k)
            self.assertIs(type(e['gold_set_count']),int);self.assertEqual(e['gold_set_count'],0)
        g=[e for e in events if e['状態']=='本番実行前検証'];self.assertEqual(len(g),1)
        self.assertEqual((g[0]['本番'],g[0]['未受入G0'],g[0]['不足固定依存'],g[0]['既知埋め込み候補数']),('拒否',8,['onnxruntime'],25))
        self.assertLess(next(i for i,e in enumerate(events) if e['状態']=='既存候補レビュー'),
                        next(i for i,e in enumerate(events) if e['状態']=='表示一致'))
        done=[e for e in events if e['状態']=='合成操作完了'];self.assertEqual(len(done),3)
        self.assertEqual([(e['操作'],e['版']) for e in done],[('adopt',1),('edit',2),('revoke',3)])
        expected=[{'版':1,'語':'melnau','語義':'美しい男性'},{'版':2,'語':'melnau','語義':'合成改訂'},None]
        for i,e in enumerate(done):
            self.assertIs(e['service_witness_verified'],True);self.assertEqual(e['G0事前判定'],'BLOCKED')
            self.assertEqual(e['完全一致'],expected[i]);self.assertEqual(len(e['履歴']),i+1)
        self.assertEqual([e['結果'] for e in events if e['状態']=='完全一致検索'],expected)
        self.assertEqual([e['履歴'] for e in events if e['状態']=='履歴'],[e['履歴'] for e in done])
        self.assertEqual([h['操作'] for h in done[-1]['履歴']],['採用','編集','取消'])
        rc,events=cli('recover');self.assertEqual(rc,2);out,=events
        self.assertEqual(out['状態'],'復旧拒否');self.assertIs(out['db_opened'],False);self.assertIs(out['new_db_created'],False)
        print('managed v9 delegated actual adopt/edit/revoke, three service witnesses, six history/exact readbacks; recovery denied',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)

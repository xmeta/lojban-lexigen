"""Actual v6 independent process and synthetic transaction tests."""
import copy
from contextlib import ExitStack,contextmanager
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

ENTRY=Path(__file__).with_name('run_product_synthetic_operation_boundary_v6.py')
M=types.ModuleType('_operation_v6_test');M.__file__=str(ENTRY)
raw=ENTRY.read_bytes()
if hashlib.sha256(raw).hexdigest()!='6e1cecf1cc41ac288dc8c7a3ad760c5e6ee117992a60ee268fa2fbfd28434cae':
    raise ValueError('test entry source pin')
exec(compile(raw,str(ENTRY),'exec',dont_inherit=True),M.__dict__)
QUERY='美しい男性'
PREFIX=[QUERY,'除外 s0 s1','選択 melnau']

@contextmanager
def fixture_session():
    v,b,m=M.load()
    with ExitStack() as stack:
        M.setup(v,stack)
        s=stack.enter_context(M.Session(v,b,m,QUERY))
        stage,ids=M.stage_review(b,QUERY,['s0','s1'])
        s.review(stage,ids);s.select('melnau')
        yield s

def dispatch(s,operation='adopt',definition=QUERY):
    op=s.prepare(operation,definition)
    a=op.consent('承認')
    if not op.execute(a,'実行'):raise AssertionError('execute')
    return op.dispatch(json.loads(op.receipt),op.packet,json.loads(op.stage),a[0],op.review)

class Tests(unittest.TestCase):
    def test_actual_cli_lifecycle(self):
        lines=PREFIX+['承認','実行','検索 melnau','編集 合成改訂','承認','実行',
            '取消','承認','実行','検索 melnau','履歴','終了']
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),'review-adopt'],
            input=('\n'.join(lines)+'\n').encode(),capture_output=True,timeout=240)
        self.assertEqual(p.stderr,b'')
        events=[json.loads(x) for x in p.stdout.splitlines()]
        self.assertEqual(p.returncode,0,events)
        for e in events:
            for k,val in M.FLAGS.items():self.assertIs(e[k],val)
        done=[x for x in events if x['状態']=='合成操作完了']
        self.assertEqual([x['操作'] for x in done],['adopt','edit','revoke'])
        self.assertEqual([x['版'] for x in done],[1,2,3])
        self.assertEqual([x['G0事前判定'] for x in done],['BLOCKED']*3)
        self.assertEqual(done[1]['完全一致']['語義'],'合成改訂')
        self.assertIsNone(done[2]['完全一致'])
        self.assertEqual([x['結果'] for x in events if x['状態']=='完全一致検索'],[done[0]['完全一致'],None])
        self.assertEqual([x['履歴'] for x in events if x['状態']=='履歴'],[done[2]['履歴']])

    def test_actual_witness_and_resealed_negative_bundles(self):
        with fixture_session() as s:
            bundles=[];actual=M.witness
            def observe(bundle,*args):
                bundles.append(copy.deepcopy(bundle))
                return actual(bundle,*args)
            with patch.object(M,'witness',side_effect=observe):
                self.assertEqual(dispatch(s)['版'],1)
            self.assertEqual(len(bundles),1)
            good=bundles[0];cmd=good['command']
            pin=M.sha(s.v.TX.canonical(cmd))
            manifest=M.sha(s.m.canonical(good['g0_manifest']))
            self.assertEqual(s.history[0]['command_sha256'],pin)
            for key,change in (
                ('g0_manifest',lambda d:d['embedding'].update(missing_roots=[])),
                ('review',lambda d:d.update(resolve_prior_denial_sha256='1'*64)),
                ('packet',lambda d:d.update(expected_revision=1)),
                ('command',lambda d:d.update(runtime_input_binding_sha256='2'*64)),
                ('approval',lambda d:d.update(production_authorized=True)),
            ):
                with self.subTest(key=key):
                    bad=copy.deepcopy(good);change(bad[key])
                    with self.assertRaisesRegex(ValueError,'independent witness rejected'):
                        actual(bad,pin,'adopt',0,manifest)
            self.assertEqual(s.actual_state(),(s.history,s.current))

    def test_witness_rejection_precedes_service(self):
        with fixture_session() as s:
            actual=M.witness
            def corrupt(bundle,*args):
                bad=copy.deepcopy(bundle);bad['g0_manifest']['formal_g0_accepted']=True
                return actual(bad,*args)
            with patch.object(M,'witness',side_effect=corrupt):
                with self.assertRaisesRegex(ValueError,'independent witness rejected'):
                    dispatch(s)
            self.assertIsNone(s.owner);self.assertTrue(s.failed)
            self.assertEqual(s.history,[])

    def test_invalid_bundle_cli(self):
        w=ENTRY.with_name(M.WITNESS)
        for raw in (b'{}',b'{"scope":1,"scope":2}',b'{"scope":NaN}',b'x'*262145):
            with self.subTest(size=len(raw)):
                p=subprocess.run([sys.executable,'-I','-B','-S',str(w),'--bundle-sha256',M.sha(raw)],
                    input=raw,capture_output=True,timeout=30)
                self.assertEqual(p.returncode,2,p.stderr)
                self.assertEqual(json.loads(p.stdout),dict(scope=M.WITNESS_SCOPE,status='REJECTED',**M.WITNESS_FLAGS))

if __name__=='__main__':unittest.main(verbosity=2)

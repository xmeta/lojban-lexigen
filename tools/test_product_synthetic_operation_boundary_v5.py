"""Actual stage and v4 transaction boundary tests, public synthetic only."""
import copy
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack,contextmanager,closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ENTRY=Path(__file__).with_name('run_product_synthetic_operation_boundary_v5.py')
M=types.ModuleType('_operation_test');M.__file__=str(ENTRY)
raw=ENTRY.read_bytes()
if hashlib.sha256(raw).hexdigest()!='06c40ef92645f7a295ed7ad99941526ed77d2a2e3bc559ebd7926a5a4238c9ec':
    raise ValueError('test source pin')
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


def prepared(s,operation='adopt',definition=QUERY):
    op=s.prepare(operation,definition);a=op.consent('承認')
    if not op.execute(a,'実行'):raise AssertionError('execute')
    return op,a


def dispatch(op,a):
    return op.dispatch(json.loads(op.receipt),op.packet,json.loads(op.stage),a[0],op.review)


def owned_db(s):
    # Test-only: authenticate the actual owned fixture capsule and attach
    # only its service-created database. Never accept a path from the caller.
    c=s.restart;h=s.owner;v3=c._v3(h._sources)
    b=c._capsule(h._capsule,h._key,h._root_id,h._fixture_id)
    v3._parent(h._root,h._root_id)
    prior=v3._load(v3.PRIOR99,h._sources[v3.PRIOR99])
    tx=v3._load(v3.PRIOR98,h._sources[v3.PRIOR98])
    with patch('tempfile.tempdir',str(h._root)):
        owner,_=v3._attach(h._root,h._root_id,b['v3_capability'],bytes.fromhex(b['v3_secret']),tx,prior)
    return sqlite3.connect(owner._path.as_uri()+'?mode=rw',uri=True,isolation_level=None)

class Tests(unittest.TestCase):
    def invoke(self,lines,mode='review-adopt'):
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),mode],
            input=('\n'.join(lines)+'\n').encode(),capture_output=True,timeout=180)
        self.assertEqual(p.stderr,b'')
        events=[json.loads(x) for x in p.stdout.splitlines()]
        for e in events:
            for k,val in M.FLAGS.items():self.assertIs(e[k],val)
        self.assertIsNone(re.search(rb'\b[0-9a-f]{64}\b',p.stdout))
        return p.returncode,events
    def test_actual_cli(self):
        for query,ids,word in [('美しい男性','s0 s1','melnau'),('論理の言語の集団','s0 s1 s2 s3','lojbangri')]:
            rc,e=self.invoke([query,'除外 '+ids,'選択 '+word,'承認','実行','終了'])
            self.assertEqual(rc,0,e)
            self.assertEqual([x['状態'] for x in e],['検索待ち','本番実行前検証','既存候補レビュー','表示一致','同意待ち','承認準備済み','合成操作完了','操作選択','終了'])
            self.assertEqual(e[-3]['完全一致'],{'版':1,'語':word,'語義':query})
            self.assertEqual(e[-3]['G0事前判定'],'BLOCKED')
    def test_actual_existing_priority(self):
        for query,word in [('美しい','melbi'),('論理言語集団','lojbaugri')]:
            rc,e=self.invoke([query]);self.assertEqual(rc,0,e)
            self.assertEqual(e[-1]['状態'],'既存語優先')
            self.assertEqual(e[-1]['候補'][0]['語'],word)
            self.assertIs(e[-1]['生成'],False)
        rc,e=self.invoke(['論理の言語の集団','既存 s0']);self.assertEqual(rc,0,e)
        self.assertEqual(e[-1]['状態'],'既存語選択')
        rc,e=self.invoke(['未知']);self.assertEqual(rc,2,e)
        self.assertEqual(e[-1]['状態'],'未対応')
    def test_actual_cli_lifecycle(self):
        rc,e=self.invoke(PREFIX+['承認','実行','検索 melnau','編集 合成改訂','承認','実行',
              '取消','承認','実行','検索 melnau','履歴','終了'])
        self.assertEqual(rc,0,e)
        done=[x for x in e if x['状態']=='合成操作完了']
        self.assertEqual([x['操作'] for x in done],['adopt','edit','revoke'])
        self.assertEqual([x['版'] for x in done],[1,2,3])
        self.assertEqual([x['G0事前判定'] for x in done],['BLOCKED']*3)
        self.assertEqual(done[1]['完全一致']['語義'],'合成改訂')
        self.assertIsNone(done[2]['完全一致'])
        self.assertEqual([x['結果'] for x in e if x['状態']=='完全一致検索'],[done[0]['完全一致'],None])
        self.assertEqual([x['履歴'] for x in e if x['状態']=='履歴'],[done[2]['履歴']])
    def test_cli_denials(self):
        q=PREFIX
        for lines in (q+['実行'],q+['承認','拒否'],q+['拒否'],q[:1]+['除外 s0'],q[:2]+['選択 forged']):
            rc,e=self.invoke(lines);self.assertEqual(rc,2,e)
            self.assertNotIn('合成操作完了',[x['状態'] for x in e])
        rc,e=self.invoke(['forged'],mode='recover');self.assertEqual(rc,2)
        self.assertIs(e[-1]['db_opened'],False)
    def test_actual_evidence_and_forgery(self):
        with fixture_session() as s:
            v=s.v;baseline=json.loads(s.baseline);stage=json.loads(s.stage);ids=json.loads(s.dismissed)
            bad=copy.deepcopy(stage);bad['existing'].reverse()
            with self.assertRaises(ValueError):M.evidence(v,baseline,ids,bad)
            with self.assertRaises(ValueError):M.evidence(v,baseline,ids[:1],stage)
            bad=copy.deepcopy(baseline);bad['provenance'][0]['row_sha256']='1'*64
            with self.assertRaises(ValueError):M.evidence(v,bad,ids,stage)
        for kind in ('receipt','packet','stage','approval','review','candidate','dismissal'):
            with self.subTest(kind=kind),fixture_session() as session:
                op,a=prepared(session)
                r,p,s,ap,rev=json.loads(op.receipt),copy.deepcopy(op.packet),json.loads(op.stage),a[0],op.review
                if kind=='receipt':r['baseline']['query']='美しい論理'
                elif kind=='packet':p['operation']='edit'
                elif kind=='stage':s['generated'].reverse()
                elif kind=='approval':ap=ap+b' '
                elif kind=='review':
                    doc=json.loads(rev);doc['compose_g0_manifest_sha256']='2'*64;rev=M.canonical(doc)
                elif kind=='candidate':p['candidate']['word']='forged'
                else:r['dismissed']=['s0']
                with self.assertRaisesRegex(ValueError,'frozen operation evidence'):op.dispatch(r,p,s,ap,rev)
                self.assertIsNone(session.owner);self.assertTrue(session.failed)
                with self.assertRaisesRegex(ValueError,'consumed operation'):
                    dispatch(op,a)

    def test_actual_g0_commitment_in_service_commands(self):
        with fixture_session() as s:
            old=[];manifests=[];commands=[];v=s.v
            build=s.m.build;prior=v._command;apply=s.restart.FixtureCustodian.apply
            def record_manifest(raw,pin):
                out=build(raw,pin);manifests.append((json.loads(raw),M.sha(out)));return out
            def record_old(*args):
                out=prior(*args);old.append(v.TX.command_check(*out));return out
            def record_apply(owner,raw,pin,**kw):
                self.assertEqual(kw,{})
                commands.append(v.TX.command_check(raw,pin));return apply(owner,raw,pin)
            with patch.object(s.m,'build',side_effect=record_manifest),patch.object(v,'_command',side_effect=record_old), \
                 patch.object(s.restart.FixtureCustodian,'apply',new=record_apply):
                for i,(action,definition) in enumerate((('adopt',QUERY),('edit','合成改訂'),('revoke','合成改訂'))):
                    op,a=prepared(s,action,definition)
                    with self.assertRaisesRegex(ValueError,'operation state'):s.prepare(action,definition)
                    result=dispatch(op,a);self.assertEqual(result['版'],i+1)
                    req,manifest=manifests[-1];orig=old[-1];actual=commands[-1]
                    self.assertEqual(req,s.m.request(action,s.request,orig['packet_sha256'],orig['approval_sha256']))
                    expected=M.sha(M.canonical(dict(scope=M.SCOPE,v4_binding=orig['runtime_input_binding_sha256'],
                        review_sha256=M.sha(op.review),operation=action,g0_manifest_sha256=manifest,
                        packet_sha256=orig['packet_sha256'],approval_sha256=orig['approval_sha256'])))
                    self.assertEqual(actual['runtime_input_binding_sha256'],expected)
                    self.assertEqual(actual['action_sha256'],M.sha(M.canonical(dict(scope=M.SCOPE,action=action,
                        receipt_sha256=M.sha(op.receipt),runtime_binding=expected,prior_action_sha256=orig['action_sha256']))))
                    self.assertEqual(s.history[-1]['command_sha256'],M.sha(v.TX.canonical(actual)))
                    with self.assertRaisesRegex(ValueError,'consumed operation'):dispatch(op,a)
                self.assertIsNone(s.read('lookup'))
                self.assertEqual(len(s.read('history')),3)
                with self.assertRaisesRegex(ValueError,'operation transition'):s.prepare('adopt',QUERY)
            self.assertEqual(len({x['nonce'] for x in commands}),3)
            self.assertEqual(len({x['approval_sha256'] for x in commands}),3)

    def test_actual_precommit_crash_and_ack_loss_no_retry(self):
        for fault,committed in [('after_fts',False),('ack',True)]:
            with self.subTest(fault=fault),fixture_session() as s:
                op,a=prepared(s);calls=[];original=s.restart.FixtureCustodian.apply
                def lost(owner,raw,pin,**kw):
                    calls.append((raw,pin))
                    return original(owner,raw,pin,harness_ack_loss=True) if fault=='ack' else original(owner,raw,pin,fault=fault)
                with patch.object(s.restart.FixtureCustodian,'apply',new=lost),self.assertRaises(ValueError):dispatch(op,a)
                self.assertTrue(s.failed);self.assertEqual(len(calls),1)
                history,found=s.actual_state()  # test-only non-mutating observation after uncertainty
                self.assertEqual(len(history),int(committed));self.assertEqual(found is not None,committed)
                if committed:
                    self.assertEqual(history[-1]['command_sha256'],calls[0][1])
                    rejected=original(s.owner,*calls[0])
                    self.assertEqual(rejected['service']['status'],'rejected')
                    self.assertEqual(rejected['service']['reason'],'command_replayed')
                with self.assertRaisesRegex(ValueError,'closed or uncertain'):s.prepare('adopt',QUERY)
                with self.assertRaisesRegex(ValueError,'consumed operation'):dispatch(op,a)

    def test_actual_concurrent_duplicate_and_journal_tamper(self):
        with fixture_session() as s:
            op,a=prepared(s);original=s.restart.FixtureCustodian.apply
            def race(owner,raw,pin,**kw):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results=[f.result() for f in [pool.submit(original,owner,raw,pin) for _ in range(2)]]
                self.assertEqual(sorted(r['service']['status'] for r in results),['completed','rejected'])
                self.assertEqual(next(r for r in results if r['service']['status']=='rejected')['service']['reason'],'command_replayed')
                return next(r for r in results if r['service']['status']=='completed')
            with patch.object(s.restart.FixtureCustodian,'apply',new=race):self.assertEqual(dispatch(op,a)['版'],1)
            # Actual stale edit from a prior operation packet must be denied
            # after a legitimate edit; the service's opaque pins remain local.
            e,p=prepared(s,'edit','合成改訂');dispatch(e,p)
            with self.assertRaisesRegex(ValueError,'consumed operation'):dispatch(e,p)
            with closing(owned_db(s)) as db:
                db.execute('BEGIN IMMEDIATE')
                for table in ('approval_history','approval_evidence','search_fts','senses','synthetic_commands'):
                    db.execute('DELETE FROM '+table)
                db.execute('COMMIT')
            with self.assertRaises(ValueError):s.read('lookup')
            self.assertTrue(s.failed)

    def test_actual_fts_tamper_and_g0_source_swap(self):
        with fixture_session() as s:
            op,a=prepared(s)
            # Reject source recapture at dispatch before any DB exists.
            real=M.capture
            def changed(name):
                if name==M.G0:raise ValueError('source pin')
                return real(name)
            with patch.object(M,'capture',side_effect=changed),self.assertRaisesRegex(ValueError,'source pin'):dispatch(op,a)
            self.assertIsNone(s.owner)
        with fixture_session() as s:
            op,a=prepared(s);dispatch(op,a)
            with closing(owned_db(s)) as db:db.execute('DELETE FROM search_fts')
            with self.assertRaises(ValueError):s.read('lookup')
            self.assertTrue(s.failed)

    def test_actual_custodian_loss_new_entry(self):
        v,b,m=M.load()
        name='test_product_synthetic_custodian_loss_v5.py'
        raw=b.capture(name,b.LOSS_PIN)
        f=types.ModuleType('_fixed_v5_loss_test');f.__file__=str(ENTRY.parent/name)
        exec(compile(raw,f.__file__,'exec',dont_inherit=True),f.__dict__)
        f.ENTRY=ENTRY
        f.Tests('test_actual_custodian_loss_and_denial_without_db_access').test_actual_custodian_loss_and_denial_without_db_access()

    def test_fixed_sources_before_exec_and_offline(self):
        for damaged in M.PINS:
            with tempfile.TemporaryDirectory(prefix='v5-source-') as td:
                root=Path(td).resolve();(root/'tools').mkdir()
                for name in M.PINS:
                    (root/'tools'/name).write_bytes(M.capture(name) if name!=damaged else b'raise AssertionError("unverified")\n')
                with patch.object(M,'ROOT',root),patch('builtins.compile',side_effect=AssertionError('compiled')) as comp:
                    with self.assertRaisesRegex(ValueError,'source pin'):M.load()
                    comp.assert_not_called()
        with self.assertRaisesRegex(ValueError,'fixed CLI only'):M.run()
        v,b,m=M.load()
        with ExitStack() as stack:
            W=M.setup(v,stack)
            for event in ('socket.connect','socket.getaddrinfo','sqlite3.load_extension','os.system','os.exec','os.posix_spawn'):
                with self.assertRaises(PermissionError):W.offline(event,())
if __name__=='__main__':unittest.main(verbosity=2)


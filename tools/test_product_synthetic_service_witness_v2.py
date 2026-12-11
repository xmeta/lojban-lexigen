"""Actual v7 service-internal witness and transaction-state binding tests."""
import copy
from contextlib import ExitStack,contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ENTRY=Path(__file__).with_name('run_product_synthetic_operation_boundary_v7.py')
M=types.ModuleType('_operation_v7_test');M.__file__=str(ENTRY)
raw=ENTRY.read_bytes()
if hashlib.sha256(raw).hexdigest()!='90f78447315801eaecf78465c91cce0e82d6bb1c6deb5f91adc459d505592de9':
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
    op=s.prepare(operation,definition);a=op.consent('承認')
    if not op.execute(a,'実行'):raise AssertionError('execute')
    return op.dispatch(json.loads(op.receipt),op.packet,json.loads(op.stage),a[0],op.review)

def capture_without_dispatch(s,operation='adopt',definition=QUERY):
    # Trusted test observation only: stop before the parent witness and before
    # any service call for this operation. No new production callback.
    captured=[]
    def stop(bundle,*args):
        captured.append(copy.deepcopy(bundle));raise ValueError('test_stop')
    with patch.object(M,'witness',side_effect=stop):
        try:dispatch(s,operation,definition)
        except ValueError as e:
            if str(e)!='test_stop':raise
        else:raise AssertionError('operation not stopped')
    if len(captured)!=1:raise AssertionError('proof observation')
    return captured[0]

def apply_bundle(owner,proof,**kw):
    raw=M.canonical(proof);command=M.canonical(proof['command'])
    return owner.apply(command,M.sha(command),raw,M.sha(raw),**kw)

def file_identity(path):
    st=path.lstat()
    assert stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not(getattr(st,'st_file_attributes',0)&0x400)
    assert path.resolve(strict=True)==path and 0<st.st_size<=16*2**20
    return [st.st_dev,st.st_ino],st.st_mtime_ns,M.sha(path.read_bytes())

def loss_child():
    # Create and commit through the actual v7 route, then lose this test-only
    # owner process. Transfer observations only, never a key or capability.
    with fixture_session() as s:
        assert dispatch(s)['service_witness_verified'] is True
        assert len(s.history)==1 and s.current['revision']==1
        h=s.owner;c=s.restart;v3=c._v3(h._sources)
        body=c._capsule(h._capsule,h._key,h._root_id,h._fixture_id)
        cap=body['v3_capability'];db=h._root/cap['sandbox_name']/'synthetic.sqlite';marker=h._root/v3.MARKER
        observation=dict(pid=os.getpid(),root_name=h._root.name,sandbox_name=cap['sandbox_name'],
            root_id=h._root_id,db=file_identity(db),marker=file_identity(marker),prefix=body['prefix'])
        sys.stdout.buffer.write(M.canonical(observation)+b'\n');sys.stdout.buffer.flush();os._exit(77)

def forge_history(s,proof):
    """Coherently reseal all inputs around a false but structurally valid history."""
    v=s.v;d=copy.deepcopy(proof)
    d['history'][0]['authorization_sha256']='a'*64
    p=d['packet'];r=d['receipt'];c=p['candidate']
    p=v.make_packet(r,c,p['operation'],d['current'],p['new_definition'],d['history'],nonce=p['nonce'])
    d['packet']=p;approval=v.Approval(p)
    prepared=approval.consent(approval.raw,approval.pin,'承認')
    assert approval.execute(approval.raw,approval.pin,*prepared,'実行')
    ar=prepared[0];ap=M.sha(ar);pp=approval.pin;action=p['operation']
    d['approval']=json.loads(ar);d['review']['packet_sha256']=pp
    oldraw,oldpin=approval.command(r,d['current'],d['history'],s.guard,s.request)
    command=v.TX.command_check(oldraw,oldpin)
    g0,req,manifest=M.preflight(s.m,action,s.request,pp,ap,proof=True)
    d['g0_request']=req;d['g0_manifest']=manifest
    command['runtime_input_binding_sha256']=M.sha(M.canonical(dict(scope=M.SCOPE,
        v4_binding=command['runtime_input_binding_sha256'],review_sha256=M.sha(M.canonical(d['review'])),
        operation=action,g0_manifest_sha256=g0,packet_sha256=pp,approval_sha256=ap)))
    command['action_sha256']=M.sha(M.canonical(dict(scope=M.SCOPE,action=action,
        receipt_sha256=M.sha(M.canonical(r)),runtime_binding=command['runtime_input_binding_sha256'],
        prior_action_sha256=command['action_sha256'])))
    d['command']=command
    return d

class Tests(unittest.TestCase):
    def test_actual_cli_lifecycle(self):
        lines=PREFIX+['承認','実行','編集 合成改訂','承認','実行','取消','承認','実行','検索 melnau','履歴','終了']
        p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),'review-adopt'],
            input=('\n'.join(lines)+'\n').encode(),capture_output=True,timeout=300)
        self.assertEqual(p.stderr,b'')
        es=[json.loads(x) for x in p.stdout.splitlines()]
        self.assertEqual(p.returncode,0,es)
        for e in es:
            for k,val in M.FLAGS.items():self.assertIs(e[k],val)
        done=[x for x in es if x['状態']=='合成操作完了']
        self.assertEqual([x['操作'] for x in done],['adopt','edit','revoke'])
        self.assertEqual([x['版'] for x in done],[1,2,3])
        self.assertTrue(all(x['service_witness_verified'] is True for x in done))
        self.assertTrue(all(x['G0事前判定']=='BLOCKED' for x in done))
        self.assertIsNone(done[-1]['完全一致'])
        self.assertEqual([x['結果'] for x in es if x['状態']=='完全一致検索'],[None])
        self.assertEqual([x['履歴'] for x in es if x['状態']=='履歴'],[done[-1]['履歴']])

    def test_direct_owner_rejects_resealed_proof_and_coherent_false_history(self):
        with fixture_session() as s:
            self.assertTrue(dispatch(s)['service_witness_verified'])
            old=s.actual_state();good=capture_without_dispatch(s,'edit','合成改訂')
            self.assertTrue(s.failed)
            raw=M.canonical(good['command'])
            with self.assertRaises(TypeError):s.owner.apply(raw,M.sha(raw))
            bad=copy.deepcopy(good);bad['g0_manifest']['embedding']['missing_roots']=[]
            out=apply_bundle(s.owner,bad)
            self.assertEqual(out['status'],'completed');self.assertEqual(out['service']['status'],'rejected')
            self.assertEqual(s.actual_state(),old)
            forged=forge_history(s,good)
            c=forged['command'];cp=M.sha(M.canonical(c));gp=M.sha(M.canonical(forged['g0_manifest']))
            # The independent metadata witness accepts the fully coherent
            # synthetic claim; it cannot authenticate actual history origin.
            self.assertEqual(M.witness(forged,cp,'edit',1,gp),M.sha(M.canonical(forged)))
            out=apply_bundle(s.owner,forged)
            self.assertEqual(out['status'],'completed')
            self.assertEqual(out['service']['status'],'rejected')
            self.assertEqual(out['service']['reason'],'service_witness_live_state')
            self.assertEqual(s.actual_state(),old)

    def test_actual_service_faults_and_ack_loss(self):
        with fixture_session() as s:
            proof=capture_without_dispatch(s);self.assertIsNone(s.owner)
            c=proof['command'];sense=c['sense_id'];word=c['word']
            with s.verified_owner() as owner:
                r=apply_bundle(owner,proof,fault='after_fts')
                self.assertEqual(r['service']['status'],'service_lost')
                self.assertIs(r['service']['transaction_outcome_known'],False)
                self.assertEqual(owner.history(sense)['service']['result'],[])
                self.assertIsNone(owner.lookup(word)['service']['result'])
            with s.verified_owner() as owner:
                r=apply_bundle(owner,proof,harness_ack_loss=True)
                self.assertEqual(r['status'],'harness_lost')
                self.assertIs(r['transaction_outcome_known'],False)
                h=owner.history(sense)['service']['result']
                self.assertEqual(len(h),1);self.assertEqual(h[0]['command_sha256'],M.sha(M.canonical(c)))
                self.assertEqual(owner.lookup(word)['service']['result']['revision'],1)
                r=apply_bundle(owner,proof)
                self.assertEqual(r['service']['status'],'rejected')
                self.assertEqual(r['service']['reason'],'service_witness_live_state')
                self.assertEqual(owner.history(sense)['service']['result'],h)

    def test_actual_v7_custodian_loss_denies_recovery(self):
        with tempfile.TemporaryDirectory(prefix='public-loss-v7-') as td:
            parent=Path(td).resolve();env=dict(os.environ,TMP=str(parent),TEMP=str(parent),TMPDIR=str(parent))
            p=subprocess.run([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'--loss-child'],
                cwd=parent,env=env,capture_output=True,timeout=180)
            self.assertEqual(p.returncode,77,p.stderr);self.assertEqual(p.stderr,b'');o=json.loads(p.stdout)
            self.assertNotEqual(o['pid'],os.getpid());self.assertEqual(len(o['prefix']),1)
            self.assertRegex(o['root_name'],r'^lexigen-durable-fixture-v3-[a-z0-9_]{8}$')
            self.assertRegex(o['sandbox_name'],r'^lexigen-public-synthetic-v2-[a-z0-9_]{8}$')
            root=parent/o['root_name'];sandbox=root/o['sandbox_name'];db=sandbox/'synthetic.sqlite';marker=root/'synthetic-recovery-v3.json'
            def snapshot():
                for path in (parent,root,sandbox):
                    st=path.lstat();self.assertTrue(stat.S_ISDIR(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400))
                    self.assertEqual(path.resolve(strict=True),path)
                st=root.lstat();self.assertEqual([st.st_dev,st.st_ino],o['root_id'])
                self.assertEqual({x.name for x in root.iterdir()},{sandbox.name,marker.name})
                self.assertEqual({x.name for x in sandbox.iterdir()},{db.name})
                return file_identity(db),file_identity(marker)
            before=snapshot();self.assertEqual(M.canonical(before),M.canonical([o['db'],o['marker']]))
            self.assertEqual(db.read_bytes()[:16],b'SQLite format 3\0')
            for raw in (M.canonical(o),M.canonical(dict(o,custodian_key='1'*64,mac='2'*64,db_path=str(db))),b'{"schema":1,"schema":2}',b''):
                q=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),'recover'],input=raw,
                    cwd=parent,env=env,capture_output=True,timeout=15)
                self.assertEqual(q.returncode,2,q.stderr);self.assertEqual(q.stderr,b'');value=json.loads(q.stdout)
                self.assertEqual(value['状態'],'復旧拒否')
                for k in ('db_opened','new_db_created','custodian_loss_recovery_verified','production_authorized','execution_authorized','user_identity_authenticated','formal_g0_accepted'):
                    self.assertIs(value[k],False)
                self.assertIsNone(re.search(rb'\b[0-9a-f]{64}\b',q.stdout));self.assertEqual(snapshot(),before)

if __name__=='__main__':
    if not(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):raise RuntimeError('use python -I -B -S')
    if sys.argv[1:]==['--loss-child']:loss_child()
    else:unittest.main(verbosity=2)

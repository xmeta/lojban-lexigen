"""Actual managed route, G0 asset intake and v7 service tests (public synthetic only)."""
import copy
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/run_product_managed_entry_v1.py'
def module(name,expected):
    path=ROOT/'tools'/name;raw=path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==expected
    m=types.ModuleType('_test_'+path.stem);m.__file__=str(path)
    exec(compile(raw,str(path),'exec',dont_inherit=True),m.__dict__)
    return m
M=types.ModuleType('_managed_test');M.__file__=str(ENTRY)
exec(compile(ENTRY.read_bytes(),str(ENTRY),'exec',dont_inherit=True),M.__dict__)
A=module('product_g0_asset_intake_v1.py',M.ASSET_PIN[1])
E=module('test_product_external_operation_authorization_intake_v1.py','05e2331afeb60d939e0122c930a0669e64911fadc9b7786db2f1b1f6a6c16206')
G=A.load()
QUERY='美しい男性'
PREFIX=[QUERY,'除外 s0 s1','選択 melnau']
def managed(args,raw=b''):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),*args],input=raw,capture_output=True,timeout=300)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rc,events=managed(['prepare-external'],('\n'.join(PREFIX+['承認','実行'])+'\n').encode())
        if rc!=2:raise AssertionError('external preparation exit')
        prepared=[x for x in events if x.get('status')=='BLOCKED_REQUEST_PREPARED']
        if len(prepared)!=1:raise AssertionError('actual external preparation missing: '+str([x.get('status',x.get('状態')) for x in events]))
        cls.prepared=prepared[0];proof=cls.prepared['proof']
        cls.external,cls.proof_pin=E.make_bundle(proof)
        cls.request=proof['g0_request'];cls.request_pin=A.sha(A.canonical(cls.request))
        cls.asset=dict(schema=1,scope=A.SCOPE,request=cls.request,manifest=proof['g0_manifest'],
            claims={r:dict(state='absent',artifact_metadata_sha256=None,source_identity_sha256=None,
                execute_claim_sha256=None,redistribute_claim_sha256=None) for r in A.ROLES})
    def test_managed_actual_lifecycle(self):
        lines=PREFIX+['承認','実行','検索 melnau','編集 合成改訂','承認','実行','取消','承認','実行','検索 melnau','履歴','終了']
        rc,events=managed(['review'],('\n'.join(lines)+'\n').encode())
        self.assertEqual(rc,0,events)
        done=[x for x in events if x['状態']=='合成操作完了']
        self.assertEqual([x['操作'] for x in done],['adopt','edit','revoke'])
        self.assertEqual([x['版'] for x in done],[1,2,3])
        self.assertTrue(all(x['service_witness_verified'] is True and x['production_authorized'] is False for x in done))
        self.assertEqual(done[1]['完全一致']['語義'],'合成改訂')
        self.assertIsNone(done[2]['完全一致'])
        self.assertEqual([x['結果'] for x in events if x['状態']=='完全一致検索'],[done[0]['完全一致'],None])
        self.assertEqual([x['履歴'] for x in events if x['状態']=='履歴'],[done[-1]['履歴']])
    def test_external_denial_actual_cli(self):
        self.assertEqual(self.prepared['proof_sha256'],self.proof_pin)
        self.assertEqual(self.prepared['request'],self.external['request'])
        self.assertEqual(self.prepared['request_sha256'],E.M.sha(E.M.canonical(self.external['request'])))
        for k in ('service_invoked','service_db_created','service_db_opened','production_authorized','external_authorization_verified'):
            self.assertIs(self.prepared[k],False)
        raw=E.M.canonical(self.external);pin=E.M.sha(raw)
        rc,events=managed(['external-authorization',pin,self.proof_pin],raw)
        self.assertEqual(rc,2);out,=events
        self.assertEqual(out['status'],'BLOCKED')
        self.assertEqual(out['operation'],'adopt')
        self.assertTrue(out['synthetic_evidence_consistent'])
        self.assertEqual(out['missing_trust_reasons'],list(E.M.MISSING))
        for k,v in E.M.FLAGS.items():self.assertIs(out[k],v)
        # An identical replay is still denied; this is not an authenticated
        # replay ledger, nor a claim that the caller's clock is trusted.
        rc,repeated=managed(['external-authorization',pin,self.proof_pin],raw)
        self.assertEqual(rc,2);self.assertEqual(repeated,[out])
        self.assertIs(out['replay_prevention_verified'],False)
        self.assertIs(out['validity_at_current_time_verified'],False)
        bad=copy.deepcopy(self.external);bad['request']['operation']='revoke'
        bad['envelope']['protected']['request_sha256']=E.M.sha(E.M.canonical(bad['request']))
        raw=E.M.canonical(bad)
        rc,events=managed(['external-authorization',E.M.sha(raw),self.proof_pin],raw)
        self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        self.assertFalse(events[0]['service_invoked'])
    def test_asset_actual_cli_and_claims(self):
        raw=A.canonical(self.asset)
        rc,events=managed(['asset-intake',A.sha(raw),self.request_pin],raw)
        self.assertEqual(rc,2);out,=events
        self.assertEqual(out['status'],'BLOCKED')
        self.assertEqual(out['operation'],'adopt')
        self.assertEqual(len(out['gates']),8)
        self.assertEqual(set(out['roles']),set(A.ROLES))
        self.assertEqual(out['dependency']['missing_fixed_roots'],['onnxruntime'])
        self.assertEqual(out['dependency']['unreachable_supplied_nodes'],[])
        self.assertTrue(out['dependency']['psutil_reachable'])
        for k,v in A.FLAGS.items():self.assertIs(out[k],v)
        d=copy.deepcopy(self.asset)
        d['claims']['dictionary']=dict(state='unverified-claim',artifact_metadata_sha256='1'*64,
            source_identity_sha256='2'*64,execute_claim_sha256='3'*64,redistribute_claim_sha256='4'*64)
        b=A.canonical(d);out=A.intake(b,A.sha(b),self.request_pin)
        self.assertEqual(out['roles']['dictionary']['state'],'unverified-claim')
        self.assertFalse(out['roles']['dictionary']['authenticated'])
    def test_asset_resealed_negatives(self):
        for change in (lambda d:d['manifest']['embedding'].update(missing_roots=[]),
                lambda d:d['claims']['dictionary'].update(state='verified'),
                lambda d:d['claims']['quality'].update(execute_authorized=True),
                lambda d:d['request'].update(operation='edit'),
                lambda d:d['claims'].pop('onnxruntime'),
                lambda d:d['claims'].update(unknown_root={}),
                lambda d:d['manifest'].update(formal_g0_accepted=True)):
            d=copy.deepcopy(self.asset);change(d);raw=A.canonical(d)
            with self.assertRaises(ValueError):A.intake(raw,A.sha(raw),self.request_pin)
        for raw in (b'{"schema":1,"schema":2}',b'{"schema":NaN}',b'x'*262145):
            with self.assertRaises(ValueError):A.intake(raw,A.sha(raw),self.request_pin)
    def test_route_and_capsule_boundary(self):
        rc,events=managed(['inspect']);self.assertEqual(rc,0);out,=events
        self.assertEqual(out['fixed_source_count'],164);self.assertEqual(out['actual_payload_count'],0)
        self.assertTrue(out['legacy_direct_execution_remains_reachable'])
        self.assertFalse(out['managed_legacy_dispatch_allowed'])
        for args in (['review','--db','other.sqlite'],['tools/run_product_v2_service.py'],['src/main.rs'],
                     ['external-authorization','1'*64],['review','--callback','x']):
            rc,events=managed(args);self.assertEqual(rc,2);self.assertEqual(events[0]['status'],'REJECTED')
        rc,events=managed(['recover'],b'{"db_path":"other.sqlite"}')
        self.assertEqual(rc,2);self.assertEqual(events[0]['状態'],'復旧拒否')
        self.assertFalse(events[0]['db_opened'])
        sources=M.capture_all()
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();M.materialize(root,sources)
            (root/'extra.py').write_bytes(b'raise RuntimeError()')
            with self.assertRaisesRegex(ValueError,'extra capsule file'):M.check_capsule(root,sources)
            (root/'extra.py').unlink()
            (root/M.ENTRY).write_bytes(b'raise RuntimeError()')
            with self.assertRaisesRegex(ValueError,'source pin'):M.check_capsule(root,sources)

if __name__=='__main__':unittest.main(verbosity=2)

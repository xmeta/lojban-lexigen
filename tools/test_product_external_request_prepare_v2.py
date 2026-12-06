"""Exercise actual synthetic setup and denial-only edit/revoke preparation."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).absolute().parents[1]
ENTRY=ROOT/'tools/product_external_request_prepare_v2.py'
AUTH=ROOT/'tools/product_external_operation_authorization_intake_v1.py'
PREFIX='美しい男性\n除外 s0 s1\n選択 melnau\n'
SETUP=PREFIX+'承認\n実行\n'
def canonical(doc):
    return json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def cli(path,args,raw):
    p=subprocess.run([sys.executable,'-I','-B','-S',str(path),*args],input=raw,
        cwd=ROOT,capture_output=True,timeout=240)
    if p.stderr:raise AssertionError(p.stderr.decode('utf8','replace'))
    return p.returncode,[json.loads(x) for x in p.stdout.splitlines()]
def prepare(action,lines):
    return cli(ENTRY,[action],lines.encode('utf8'))
def intake(value,expected):
    raw=canonical(value)
    return cli(AUTH,['--bundle-sha256',sha(raw),'--expected-proof-sha256',expected],raw)

class Tests(unittest.TestCase):
    def assert_denied(self,out):
        for k in ('production_authorized','execution_authorized','mutation_authorized',
                'external_authorization_verified','formal_g0_accepted','formal_gate','freeze','freeze_allowed'):
            self.assertIs(out[k],False,k)
        self.assertEqual(out['gold_set_count'],0)
    def check(self,action,lines):
        rc,events=prepare(action,lines);self.assertEqual(rc,2)
        self.assertEqual([x['status'] for x in events if x.get('status')=='SYNTHETIC_SETUP_COMMITTED'],['SYNTHETIC_SETUP_COMMITTED'])
        out=events[-1];self.assertEqual(out['status'],'BLOCKED_REQUEST_PREPARED',events[-1])
        self.assert_denied(out)
        for k in ('target_service_invoked','target_mutation_dispatched'):self.assertIs(out[k],False)
        self.assertIs(out['synthetic_setup_committed'],True)
        self.assertIs(out['target_fixture_bytes_unchanged'],True)
        self.assertEqual((out['target_revision_before'],out['target_revision_after']),(1,1))
        req=out['request'];proof=out['proof']
        self.assertEqual(req['operation'],action);self.assertEqual(req['expected_revision'],1)
        self.assertEqual(proof['packet']['operation'],action)
        self.assertEqual(len(proof['history']),1);self.assertEqual(proof['history'][0]['action'],'approved')
        self.assertEqual(proof['current']['revision'],1)
        self.assertEqual(proof['command']['action'],action)
        self.assertEqual(req['proof_sha256'],sha(canonical(proof)))
        self.assertEqual(out['proof_sha256'],req['proof_sha256'])
        self.assertEqual(out['request_sha256'],sha(canonical(req)))
        self.assertEqual(req['command_sha256'],sha(canonical(proof['command'])))
        self.assertEqual(req['g0_manifest_sha256'],sha(canonical(proof['g0_manifest'])))
        self.assertEqual(proof['g0_manifest']['status'],'BLOCKED')
        env=dict(protected=dict(schema=1,domain=req['domain'],audience=req['audience'],algorithm='Ed25519',
            issuer='unverified-test',key_id='unverified-test',issued_at=0,not_before=0,expires_at=300,
            request_sha256=out['request_sha256']),signature_b64=base64.b64encode(bytes(64)).decode('ascii'))
        bundle=dict(proof=proof,request=req,envelope=env)
        rc,events=intake(bundle,out['proof_sha256']);self.assertEqual(rc,2)
        result,=events;self.assertEqual(result['status'],'BLOCKED')
        self.assert_denied(result);self.assertIs(result['signature_authenticated'],False)
        self.assertEqual(result['operation'],action);self.assertEqual(result['expected_revision'],1)
        self.assertIs(result['service_invoked'],False)
        bad=copy.deepcopy(bundle);bad['request']['operation']='revoke' if action=='edit' else 'edit'
        bad['envelope']['protected']['request_sha256']=sha(canonical(bad['request']))
        rc,events=intake(bad,out['proof_sha256']);self.assertEqual(rc,1)
        self.assertEqual(events[0]['status'],'REJECTED')
        print('actual target',action,'setup=1 target=1 bytes unchanged; external intake blocked',flush=True)
    def test_edit(self):
        self.check('edit',SETUP+'合成改訂\n承認\n実行\n')
    def test_revoke(self):
        self.check('revoke',SETUP+'承認\n実行\n')
    def test_explicit_denials(self):
        rc,events=prepare('edit',PREFIX+'拒否\n')
        self.assertEqual(rc,2);self.assertFalse(any(x.get('status')=='SYNTHETIC_SETUP_COMMITTED' for x in events))
        self.assertEqual(events[-1]['status'],'REJECTED');self.assertFalse(events[-1]['synthetic_setup_committed'])
        rc,events=prepare('revoke',SETUP+'拒否\n')
        self.assertEqual(rc,2);self.assertTrue(any(x.get('status')=='SYNTHETIC_SETUP_COMMITTED' for x in events))
        self.assertEqual(events[-1]['status'],'REJECTED');self.assertTrue(events[-1]['synthetic_setup_committed'])
        self.assertFalse(any(x.get('status')=='BLOCKED_REQUEST_PREPARED' for x in events))
        self.assert_denied(events[-1])
    def test_route_scope(self):
        for args in ([],['adopt'],['edit','--db','x'],['revoke','extra']):
            rc,events=cli(ENTRY,args,b'');self.assertEqual(rc,2)
            self.assertEqual(events[0]['status'],'REJECTED')
            self.assertFalse(events[0]['synthetic_setup_commit_confirmed'])
if __name__=='__main__':unittest.main(verbosity=2)

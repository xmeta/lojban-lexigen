"""Adopt/revoke complete subject; observable no file DB/target service launch."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT=Path(__file__).absolute().parents[1]
p=ROOT/'tools/test_product_complete_external_request_v1.py'
raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='171b5a3c027df3f0d928201161b7d8c5027f1d25f2df6304909d3d316c7f3daa'
T=types.ModuleType('_fixed_complete_test_helpers');T.__file__=str(p)
exec(compile(raw,str(p),'exec',dont_inherit=True),T.__dict__)
C=T.C;H=T.H
PROBE=r'''
import json,pathlib,sys,types,socket
p=pathlib.Path(sys.argv[1]);m=types.ModuleType('_complete_audit');m.__file__=str(p)
exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__)
connects=[];children=[]
def guard(event,args):
    if event=='sqlite3.connect':
        connects.append(args[0])
        if args[0]!=':memory:':raise PermissionError('test forbids file SQLite')
    if event=='subprocess.Popen':
        argv=str(args[1])
        if 'run_product_synthetic_readonly_stage_v3.py' not in argv:
            raise PermissionError('test forbids non-stage child')
        children.append('fixed-stage')
sys.addaudithook(guard)
out=m.intake(sys.stdin.buffer.read(),*sys.argv[2:],cli=True)
assert out['status']=='BLOCKED' and out['admission']=='DENIED'
assert all(out[k] is v for k,v in m.FLAGS.items())
assert len(connects)==3 and all(x==':memory:' for x in connects),connects
assert len(children)==3,children
try:
    with socket.socket():pass
except PermissionError as e:
    assert 'offline' in str(e)
else:
    raise AssertionError('socket creation not denied by fixed witness audit')
print(json.dumps(dict(result=out,only_memory_connections=len(connects),fixed_stage_children=len(children),socket_creation_denied=True)))
'''
class Tests(unittest.TestCase):
    def test_adopt_revoke_complete_denial_and_actual_audit(self):
        setup='美しい男性\n除外 s0 s1\n選択 melnau\n承認\n実行\n'
        for action,route,lines,revision in (('adopt','prepare-external',setup,0),
                ('revoke','prepare-external-revoke',setup+'承認\n実行\n',1)):
            with self.subTest(action=action):
                rc,events=T.cli([route],lines.encode('utf8'));self.assertEqual(rc,2)
                e=events[-1];self.assertEqual(e['status'],'BLOCKED_REQUEST_PREPARED',e)
                if action=='adopt':
                    self.assertTrue(all(e[k] is False for k in ('service_invoked','service_db_created','service_db_opened')))
                else:
                    self.assertTrue(e['synthetic_setup_committed']);self.assertTrue(e['target_fixture_bytes_unchanged'])
                    self.assertFalse(e['target_mutation_dispatched'])
                d,args=T.fixture(e);raw=C(d)
                out=T.A.prepare(raw,H(raw),*args);self.assertEqual(out['status'],'BLOCKED')
                req=out['request'];joint=req['joint_request']
                self.assertEqual((joint['operation'],joint['expected_revision']),(action,revision))
                self.assertEqual(joint['nonce'],e['proof']['packet']['nonce'])
                bundle=dict(schema=1,scope=T.A.SCOPE,evidence=d,request=req,envelope=T.envelope(out['request_sha256']))
                raw=C(bundle)
                p=subprocess.run([sys.executable,'-I','-B','-S','-c',PROBE,T.A.__file__,H(raw),*args,out['request_sha256']],
                    input=raw,cwd=ROOT,capture_output=True,timeout=240)
                self.assertEqual(p.returncode,0,p.stderr.decode('utf8','replace'));self.assertEqual(p.stderr,b'')
                observed=json.loads(p.stdout)
                self.assertEqual(observed['only_memory_connections'],3);self.assertEqual(observed['fixed_stage_children'],3)
                self.assertIs(observed['socket_creation_denied'],True)
                r=observed['result'];self.assertEqual(r['request'],req);self.assertEqual(r['phase'],'pre-dispatch-denied')
                for k,v in T.A.FLAGS.items():self.assertIs(r[k],v,k)
                print(action+': exact complete request, only 3 in-memory index connections and 3 fixed stage children; socket denied; no target dispatch',flush=True)
if __name__=='__main__':unittest.main(verbosity=2)

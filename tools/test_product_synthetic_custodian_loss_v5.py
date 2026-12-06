"""Actual custodian process loss: denial, not a recovery capability.

Only our fresh public synthetic fixture is created and observed. The parent
retains nonsecret observations, never the custodian key or v3 capability.
No SQLite connection after custodian exit, no caller path, no production claim.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

TOOLS=Path(__file__).resolve().parent
ENTRY=TOOLS/'run_product_synthetic_lexical_v3.py'
V4=TOOLS/'product_synthetic_custodian_restart_probe_v4.py'
PIN=('610079cdfe5615028eeef4d7ca75c2307a52a5b3','ded6a133313ed959ca6ce0fcd6f9223b96059a5a8c6cdb21cbcbc76fa5bd0de3')
CHILD=r'''
import hashlib,json,os,sys,types
from pathlib import Path
path=Path(sys.argv[1]);raw=path.read_bytes()
assert (hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==('610079cdfe5615028eeef4d7ca75c2307a52a5b3','ded6a133313ed959ca6ce0fcd6f9223b96059a5a8c6cdb21cbcbc76fa5bd0de3')
c=types.ModuleType('_fixed_loss_v4');c.__file__=str(path)
exec(compile(raw,str(path),'exec',dont_inherit=True),c.__dict__)
h=c.FixtureCustodian().__enter__();v3=c._v3(h._sources);tx=v3._load(v3.PRIOR98,h._sources[v3.PRIOR98])
pin=lambda k:c.sha(('fixed-custodian-loss-v5:'+k).encode())
command=dict(schema=1,scope=tx.COMMAND_SCOPE,evidence_kind='synthetic',sense_id='fixture-loss-v5',action='adopt',expected_revision=0,
    word='melnau',definition='public synthetic custodian loss',expected_current_definition=None,
    nonce=pin('nonce'),approval_sha256=pin('approval'),packet_sha256=pin('packet'),action_sha256=pin('action'),
    runtime_input_binding_sha256=pin('runtime'),selected_candidate_sha256=pin('candidate'),
    candidate_sha256=tx.candidate_digest('melnau','public synthetic custodian loss'))
data=c.canonical(command);out=h.apply(data,c.sha(data))
assert out['status']==out['service']['status']=='completed' and out['service']['result']['revision']==1
assert out['service']['result']['synthetic_transaction_committed'] is True
lookup=h.lookup('melnau');assert lookup['service']['result']['revision']==1
b=c._capsule(h._capsule,h._key,h._root_id,h._fixture_id);cap=b['v3_capability'];db=h._root/cap['sandbox_name']/'synthetic.sqlite';marker=h._root/v3.MARKER
# Do not transfer a usable capsule, secret, key or recovery authority.
observation=dict(scope='nonsecret observation only',custodian_pid=os.getpid(),root_name=h._root.name,
    sandbox_name=cap['sandbox_name'],root_id=h._root_id,db_id=cap['db_id'],marker_id=cap['marker_id'],
    generation=b['generation'],prefix=b['prefix'],db_sha256=c.sha(db.read_bytes()),marker_sha256=c.sha(marker.read_bytes()))
sys.stdout.buffer.write(c.canonical(observation)+b'\n');sys.stdout.buffer.flush();os._exit(77)
'''


def file_identity(path):
    s=path.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and not(getattr(s,'st_file_attributes',0)&0x400)
    assert path.resolve(strict=True)==path and 0<s.st_size<=16*2**20
    return [s.st_dev,s.st_ino],s.st_mtime_ns,hashlib.sha256(path.read_bytes()).hexdigest()


def directory_identity(path):
    s=path.lstat();assert stat.S_ISDIR(s.st_mode) and not(getattr(s,'st_file_attributes',0)&0x400) and path.resolve(strict=True)==path
    return [s.st_dev,s.st_ino]


class Tests(unittest.TestCase):
    def test_actual_custodian_loss_and_denial_without_db_access(self):
        raw=V4.read_bytes();self.assertEqual((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest()),PIN)
        with tempfile.TemporaryDirectory(prefix='public-loss-v5-') as td:
            parent=Path(td).resolve();identity=directory_identity(parent)
            env=dict(os.environ,TMP=str(parent),TEMP=str(parent),TMPDIR=str(parent))
            p=subprocess.run([sys.executable,'-I','-B','-S','-c',CHILD,str(V4)],cwd=parent,env=env,capture_output=True,timeout=90)
            self.assertEqual(p.returncode,77,p.stderr);self.assertEqual(p.stderr,b'');o=json.loads(p.stdout)
            self.assertEqual(set(o),{'scope','custodian_pid','root_name','sandbox_name','root_id','db_id','marker_id','generation','prefix','db_sha256','marker_sha256'})
            self.assertNotEqual(o['custodian_pid'],os.getpid());self.assertEqual(len(o['prefix']),1);self.assertEqual(o['generation'],2)
            self.assertRegex(o['root_name'],r'^lexigen-durable-fixture-v3-[a-z0-9_]{8}$');self.assertRegex(o['sandbox_name'],r'^lexigen-public-synthetic-v2-[a-z0-9_]{8}$')
            root=parent/o['root_name'];sandbox=root/o['sandbox_name'];db=sandbox/'synthetic.sqlite';marker=root/'synthetic-recovery-v3.json'
            def snapshot():
                self.assertEqual(directory_identity(parent),identity);self.assertEqual(directory_identity(root),o['root_id']);directory_identity(sandbox)
                self.assertEqual({x.name for x in parent.iterdir()},{root.name});self.assertEqual({x.name for x in root.iterdir()},{sandbox.name,marker.name});self.assertEqual({x.name for x in sandbox.iterdir()},{db.name})
                return file_identity(db),file_identity(marker)
            before=snapshot();self.assertEqual(before[0][0],o['db_id']);self.assertEqual(before[1][0],o['marker_id']);self.assertEqual(before[0][2],o['db_sha256']);self.assertEqual(before[1][2],o['marker_sha256'])
            self.assertEqual(db.read_bytes()[:16],b'SQLite format 3\0')
            def denied(data,options=('recover',)):
                q=subprocess.run([sys.executable,'-I','-B','-S',str(ENTRY),*options],input=data,cwd=parent,env=env,capture_output=True,timeout=15)
                self.assertEqual(q.returncode,2,q.stderr)
                if options==('recover',):
                    value=json.loads(q.stdout);self.assertEqual(value['状態'],'復旧拒否')
                    for k in ('db_opened','new_db_created','custodian_loss_recovery_verified','production_authorized','execution_authorized','user_identity_authenticated','formal_g0_accepted'):
                        self.assertIs(value[k],False)
                    self.assertFalse(re.search(rb'\b[0-9a-f]{64}\b',q.stdout))
            # No authentic live owner remains. Every purported recovery is
            # denied, including the exact observed prefix and coherent fakes.
            for doc in (o,dict(o,generation=1),dict(o,prefix=[]),dict(o,revoked=True),dict(o,custodian_key='1'*64,mac='2'*64),{'capsule':o,'db_path':str(db)}):
                denied(json.dumps(doc).encode());self.assertEqual(snapshot(),before)
            denied(b'{"schema":1,"schema":2}');denied(b'');denied(b'',('recover','--db-path',str(db)));self.assertEqual(snapshot(),before)
            # Replace only this owned synthetic DB with an identical byte copy;
            # an identity mismatch does not become authority to reattach it.
            copy=sandbox/'owned-replacement.tmp';copy.write_bytes(db.read_bytes());os.replace(copy,db)
            replaced=snapshot();self.assertNotEqual(replaced[0][0],before[0][0]);self.assertEqual(replaced[0][2],before[0][2])
            denied(json.dumps(o).encode());self.assertEqual(snapshot(),replaced)
            # Tamper only the owned marker: denial still performs no repair.
            marker.write_bytes(marker.read_bytes()+b' ');tampered=snapshot();self.assertNotEqual(tampered[1][2],before[1][2])
            denied(json.dumps(o).encode());self.assertEqual(snapshot(),tampered)


if __name__=='__main__':
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):raise RuntimeError('use python -I -B -S')
    unittest.main()

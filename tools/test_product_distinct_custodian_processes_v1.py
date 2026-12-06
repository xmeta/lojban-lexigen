"""Two live, separate public synthetic custodians; no shared-DB authority.

Only test-created children and their own fixture roots are involved. The exact
foreign *synthetic* capsule travels only over the private test pipes. No key,
capsule, capability, path or raw protocol is printed in the test report.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from concurrent.futures import ThreadPoolExecutor

TOOLS=Path(__file__).absolute().parent
V4='product_synthetic_custodian_restart_probe_v4.py'
PINS={
 V4:('610079cdfe5615028eeef4d7ca75c2307a52a5b3','ded6a133313ed959ca6ce0fcd6f9223b96059a5a8c6cdb21cbcbc76fa5bd0de3'),
 'product_synthetic_durable_restart_probe_v3.py':('c59c401abb4592886fb8229bf2886f6badd96162','309aebf3638ae010b6d92dcc065744aaa70999d575d68ca02d752be9fdea0490'),
 'product_synthetic_recovery_probe_v2.py':('dd0a8029d604411457901eeac98a666ae724a714','14fb06c4d081137a622f01c8f89a462c8bebd38da30024e18e0e3c8cf363e80f'),
 'product_synthetic_transaction_v2.py':('cae6d54e822d07426e1c0f2cee98ccdf06263717','722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856')}
LIMIT=65536
def require(ok,why):
    if not ok:raise ValueError(why)
def load():
    raw={}
    for n,pin in PINS.items():
        p=TOOLS/n
        for q in (*reversed(p.parents),p):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
        st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p and 0<st.st_size<=LIMIT,'source type')
        b=p.read_bytes()
        require((hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())==pin,'source pin')
        raw[n]=b
    c=types.ModuleType('_fixed_distinct_custodian_v4');c.__file__=str(TOOLS/V4)
    exec(compile(raw[V4],c.__file__,'exec',dont_inherit=True),c.__dict__)
    require(c.PINS=={n:p for n,p in PINS.items() if n!=V4},'inherited source pin')
    return c
C=load()
def send(pipe,obj):
    b=C.canonical(obj);require(0<len(b)<LIMIT,'pipe size');pipe.write(b+b'\n');pipe.flush()
def receive(pipe):
    b=pipe.readline(LIMIT+1);require(0<len(b)<=LIMIT and b.endswith(b'\n'),'pipe message')
    try:return C.parse(b[:-1])
    except Exception:raise ValueError('private protocol rejected') from None
def snapshot(h):
    body=C._capsule(h._capsule,h._key,h._root_id,h._fixture_id)
    v3=C._v3(h._sources);cap=body['v3_capability'];root=h._root
    sandbox=root/cap['sandbox_name'];db=sandbox/'synthetic.sqlite';marker=root/v3.MARKER
    require({p.name for p in root.iterdir()}=={sandbox.name,marker.name}
        and {p.name for p in sandbox.iterdir()}=={db.name},'fixture census')
    return (C.sha(db.read_bytes()),C.sha(marker.read_bytes()))
def command(h,label):
    v3=C._v3(h._sources);tx=v3._load(v3.PRIOR98,h._sources[v3.PRIOR98])
    definition='public synthetic independent custodian '+label
    pin=lambda k:C.sha(('distinct-custodian:'+label+':'+k).encode())
    d=dict(schema=1,scope=tx.COMMAND_SCOPE,evidence_kind='synthetic',sense_id='fixture-'+label,action='adopt',
        expected_revision=0,word='melnau',definition=definition,expected_current_definition=None,
        nonce=pin('nonce'),approval_sha256=pin('approval'),packet_sha256=pin('packet'),action_sha256=pin('action'),
        runtime_input_binding_sha256=pin('runtime'),selected_candidate_sha256=pin('candidate'),
        candidate_sha256=tx.candidate_digest('melnau',definition))
    b=C.canonical(d);return b,C.sha(b)
def child(label):
    require(stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode)
        and stat.S_ISFIFO(os.fstat(sys.stdout.fileno()).st_mode),'private pipes')
    root=Path.cwd().resolve(strict=True)
    require(root.name==label and root==Path(tempfile.gettempdir()).resolve(strict=True),'owned child root')
    with C.FixtureCustodian() as h:
        result=h.apply(*command(h,label))
        require(result['status']==result['service']['status']=='completed'
            and result['service']['result']['revision']==1,'own adoption')
        before=snapshot(h);launches=h._launch_count;current=C.sha(C.canonical(h._capsule))
        # Ephemeral synthetic capsule only; not the custodian signing key.
        send(sys.stdout.buffer,dict(phase='ready',pid=os.getpid(),parent_pid=os.getppid(),root_id=h._root_id,
            fixture_id=h._fixture_id,db_sha256=before[0],marker_sha256=before[1],capsule=h._capsule))
        request=receive(sys.stdin.buffer)
        require(set(request)=={'foreign_capsule'} and type(request['foreign_capsule']) is dict,'foreign fixture protocol')
        foreign=request['foreign_capsule']
        require(foreign.get('fixture_id')!=h._fixture_id and foreign.get('root_id')!=h._root_id,'foreign identity')
        try:
            r=h._request('lookup',{'word':'melnau'},None,False,capsule=foreign)
            h._launch(r)
        except ValueError as exc:
            require(str(exc)=='capsule_mac','foreign capsule refusal')
        else:raise ValueError('foreign capsule accepted')
        require(h._launch_count==launches and C.sha(C.canonical(h._capsule))==current
            and snapshot(h)==before,'foreign refusal changed owned fixture')
        # Hold both custodians alive through the peer's rejection and the
        # parent's synchronization barrier, then use each real owner again.
        send(sys.stdout.buffer,dict(phase='denied',pid=os.getpid(),foreign_denied=True,service_launch_unchanged=True,
            fixture_bytes_unchanged=True))
        require(receive(sys.stdin.buffer)=={'continue':True},'continue protocol')
        r=h.lookup('melnau')
        require(r['status']==r['service']['status']=='completed' and r['service']['result']['revision']==1
            and snapshot(h)==before and h._launch_count==launches+1,'owner continuation')
        send(sys.stdout.buffer,dict(phase='done',pid=os.getpid(),own_lookup_revision=1,
            owner_continued=True,fixture_bytes_unchanged=True))

class Tests(unittest.TestCase):
    def test_two_live_os_custodians_reject_foreign_capsules(self):
        with tempfile.TemporaryDirectory(prefix='lexigen-dual-owned-') as td:
            parent=Path(td).resolve(strict=True);ps=[]
            try:
                for label in ('a','b'):
                    root=parent/label;root.mkdir()
                    env=dict(os.environ,TMP=str(root),TEMP=str(root),TMPDIR=str(root))
                    p=subprocess.Popen([sys.executable,'-I','-B','-S',str(Path(__file__).absolute()),'--child-'+label],
                        cwd=root,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                    ps.append(p)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    def both():
                        pending=[pool.submit(receive,p.stdout) for p in ps]
                        try:return [f.result(timeout=60) for f in pending]
                        except BaseException:
                            for p in ps:
                                if p.poll() is None:p.kill()
                            raise
                    ready=both()
                    require(all(p.poll() is None for p in ps),'both owners live')
                    require(all(x['phase']=='ready' and x['pid']==p.pid and x['parent_pid']==os.getpid() for x,p in zip(ready,ps)),'owner ready')
                    require(ps[0].pid!=ps[1].pid and ready[0]['root_id']!=ready[1]['root_id']
                        and ready[0]['fixture_id']!=ready[1]['fixture_id'],'distinct live custodians')
                    for p,x in zip(ps,reversed(ready)):send(p.stdin,{'foreign_capsule':x['capsule']})
                    # Do not log capsule bytes even on a failed assertion.
                    ready.clear()
                    denied=both()
                    require(all(p.poll() is None for p in ps),'both owners survived refusal')
                    for x,p in zip(denied,ps):
                        self.assertEqual(x,dict(phase='denied',pid=p.pid,foreign_denied=True,service_launch_unchanged=True,fixture_bytes_unchanged=True))
                    for p in ps:send(p.stdin,{'continue':True})
                    done=both()
                    for x,p in zip(done,ps):
                        self.assertEqual(x,dict(phase='done',pid=p.pid,own_lookup_revision=1,owner_continued=True,fixture_bytes_unchanged=True))
                        _,err=p.communicate(timeout=60)
                        require(p.returncode==0 and not err,'owned child exit')
                require(all(not any((parent/l).iterdir()) for l in ('a','b')),'owned fixture cleanup')
            finally:
                for p in ps:
                    if p.poll() is None:p.kill();p.wait(timeout=15)
            print('two distinct live OS custodian processes: actual foreign synthetic capsules rejected before service launch; both fixture DB/marker bytes unchanged; both owners continue',flush=True)
if __name__=='__main__':
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated test')
    if sys.argv[1:] in (['--child-a'],['--child-b']):
        try:child(sys.argv[1][-1])
        except Exception:raise SystemExit(2) from None
    elif not sys.argv[1:]:unittest.main(verbosity=2)
    else:raise ValueError('closed test arguments')

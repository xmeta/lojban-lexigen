"""Distinct OS-process SQLite contention, only a freshly owned synthetic v2 DB.

The child accepts no path argument. A private pipe conveys the owner's
fresh sandbox marker and identities, and cwd is the owner's sandbox.
No authentication or hostile same-user protection is claimed.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT=Path(__file__).absolute().parent
PINS={
 'product_synthetic_transaction_v2.py':('cae6d54e822d07426e1c0f2cee98ccdf06263717','722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856'),
 'test_product_synthetic_transaction_v2.py':('dd78bf171cfdeab8274fece5e91520e5b74fa623','7ddcd852e573d36266bdf9835115ac5cbd0e1ffba3d345b98103e23529b82e9f'),
}
def load():
    raw={}
    for n,pin in PINS.items():
        path=ROOT/n
        for q in (*reversed(path.parents),path):
            st=q.lstat()
            if stat.S_ISLNK(st.st_mode) or getattr(st,'st_file_attributes',0)&0x400:raise ValueError('source link')
        st=path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or path.resolve()!=path or not 0<st.st_size<=65536:raise ValueError('source type')
        b=path.read_bytes()
        if (hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())!=pin:raise ValueError('source pin')
        raw[n]=b
    n='product_synthetic_transaction_v2.py'
    tx=types.ModuleType('product_synthetic_transaction_v2');tx.__file__=str(ROOT/n)
    exec(compile(raw[n],tx.__file__,'exec'),tx.__dict__)
    sys.modules[n[:-3]]=tx
    n='test_product_synthetic_transaction_v2.py'
    f=types.ModuleType('_fixed_v2_fixture');f.__file__=str(ROOT/n)
    exec(compile(raw[n],f.__file__,'exec'),f.__dict__)
    return tx,f
TX,F=load()

def require(ok,reason):
    if not ok:raise ValueError(reason)

def child():
    require(stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode),'private input pipe')
    raw=sys.stdin.buffer.readline(4097)
    require(0<len(raw)<=4096 and raw.endswith(b'\n'),'marker size')
    m=json.loads(raw,object_pairs_hook=TX.unique,parse_constant=TX.reject)
    require(raw==TX.canonical(m)+b'\n' and set(m)=={'parent_pid','root_id','db_id','sandbox_id','db_sha256'},'marker schema')
    require(type(m['parent_pid']) is int and m['parent_pid']==os.getppid() and TX.pin(m['sandbox_id']) and TX.pin(m['db_sha256']),'marker binding')
    root=Path.cwd().absolute()
    require(root.resolve(strict=True)==root and root.parent==Path(tempfile.gettempdir()).resolve(strict=True)
        and re.fullmatch(r'lexigen-public-synthetic-v2-[a-z0-9_]{8}',root.name) is not None,'sandbox cwd')
    for q in (*reversed(root.parents),root):
        TX.regular(q,True)
    if os.name!='nt':require(stat.S_IMODE(root.stat().st_mode)&0o077==0,'sandbox permissions')
    path=root/'synthetic.sqlite'
    def check():
        require(list(TX.regular(root,True))==m['root_id'] and list(TX.regular(path))==m['db_id']
            and path.resolve(strict=True)==path and {q.name for q in root.iterdir()}=={'synthetic.sqlite'},'sandbox identity')
    check()
    require(TX.sha(path.read_bytes())==m['db_sha256'],'database byte pin')
    db=sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=1.5)
    try:
        check()
        require(db.execute('PRAGMA application_id').fetchone()==(TX.APPLICATION_ID,)
            and db.execute('PRAGMA user_version').fetchone()==(TX.SCHEMA_VERSION,)
            and db.execute('SELECT id,scope FROM synthetic_sandbox').fetchall()==[(m['sandbox_id'],TX.COMMAND_SCOPE)],'database marker')
        db.execute('BEGIN IMMEDIATE')
        print(json.dumps(dict(status='locked',pid=os.getpid(),parent_pid=os.getppid())),flush=True)
        require(sys.stdin.buffer.readline(16)==b'release\n','release protocol')
        db.execute('ROLLBACK')
        print(json.dumps(dict(status='released',pid=os.getpid())),flush=True)
    finally:
        if db.in_transaction:db.rollback()
        db.close()

def snapshot(s):
    s._checked()
    with s._db() as db:
        tables=('synthetic_sandbox','synthetic_commands','approval_history','senses','approval_evidence','search_fts')
        return {t:db.execute('SELECT * FROM '+t+' ORDER BY rowid').fetchall() for t in tables}

class Tests(unittest.TestCase):
    def test_os_process_write_lock(self):
        with TX.Sandbox() as s:
            initial=F.fixture_command(definition='initialfixture')
            s.connect().apply(*F.sealed(s,initial))
            cmd=F.fixture_command('edit',1,definition='editedfixture',old='initialfixture',label='oslock')
            args=F.sealed(s,cmd)
            before=snapshot(s);before_bytes=s._path.read_bytes()
            marker=dict(parent_pid=os.getpid(),root_id=list(s._root_id),db_id=list(s._file_id),
                sandbox_id=s._id,db_sha256=TX.sha(before_bytes))
            with subprocess.Popen([sys.executable,'-I','-B','-S',str(Path(__file__).resolve()),'--lock-child'],
                cwd=s._root,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(TX.canonical(marker)+b'\n');proc.stdin.flush()
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        future=pool.submit(proc.stdout.readline)
                        try:line=future.result(timeout=15)
                        except TimeoutError:
                            proc.kill();raise
                    ready=json.loads(line)
                    self.assertEqual(ready,dict(status='locked',pid=proc.pid,parent_pid=os.getpid()))
                    self.assertNotEqual(proc.pid,os.getpid())
                    t=time.monotonic()
                    with self.assertRaisesRegex(ValueError,'^sqlite_contention_retry$'):
                        s.connect().apply(*args)
                    elapsed=time.monotonic()-t
                    self.assertIsNone(proc.poll())
                    self.assertEqual(snapshot(s),before)
                    self.assertEqual(s._path.read_bytes(),before_bytes)
                    self.assertEqual({p.name for p in s._root.iterdir()},{'synthetic.sqlite'})
                    proc.stdin.write(b'release\n');proc.stdin.flush()
                    out,err=proc.communicate(timeout=15)
                    self.assertEqual(proc.returncode,0,err);self.assertEqual(err,b'')
                    self.assertEqual(json.loads(out),dict(status='released',pid=proc.pid))
                finally:
                    # Only this test-created child, never an existing process.
                    if proc.poll() is None:
                        proc.kill();proc.wait(timeout=15)
            self.assertEqual(snapshot(s),before)
            self.assertEqual(s._path.read_bytes(),before_bytes)
            result=s.connect().apply(*args)
            self.assertTrue(result['synthetic_transaction_committed'])
            self.assertEqual(result['revision'],2)
            self.assertEqual(result['command_sha256'],TX.sha(args[0]))
            self.assertTrue(all(result[k] is False for k in TX.FLAGS))
            committed=snapshot(s);committed_bytes=s._path.read_bytes()
            self.assertEqual([len(v) for v in committed.values()],[1,2,2,1,1,1])
            self.assertEqual(committed['approval_history'][:1],before['approval_history'])
            with s._db() as db:
                self.assertEqual(db.execute('SELECT tokens FROM search_fts').fetchall(),[('melnau editedfixture',)])
                self.assertEqual(db.execute('SELECT count(*) FROM search_fts WHERE search_fts MATCH ?',('initialfixture',)).fetchone(),(0,))
                self.assertEqual(db.execute('SELECT count(*) FROM search_fts WHERE search_fts MATCH ?',('editedfixture',)).fetchone(),(1,))
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(),[('ok',)])
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
            with self.assertRaisesRegex(ValueError,'^command_replayed$'):s.connect().apply(*args)
            self.assertEqual(snapshot(s),committed);self.assertEqual(s._path.read_bytes(),committed_bytes)
            print('distinct OS child held BEGIN IMMEDIATE; sqlite_contention_retry after %.3fs; byte-identical DB and journal absent; release -> one commit revision2; replay denied; integrity ok'%elapsed,flush=True)

if __name__=='__main__':
    if not(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):raise RuntimeError('use python -I -B -S')
    if sys.argv[1:]==['--lock-child']:child()
    elif not sys.argv[1:]:unittest.main(verbosity=2)
    else:raise ValueError('no path arguments')


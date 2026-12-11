"""Private synthetic owner-local proof handoff; never external authorization.

The existing v2 service independently recomputes the witness and checks live
state in BEGIN IMMEDIATE. This layer closes the local handoff gap by retaining
the exact approved proof in one live owner and issuing one consumable,
generation-bound ticket. No caller DB path, owner injection, trust callback,
production route, or recovery of a lost owner. Old direct sources remain.
"""
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='tools/product_synthetic_owner_scoped_lease_v1.py'
SERVICE='tools/product_synthetic_service_witness_v2.py'
PINS={SERVICE:('78abf44d2452ea8a86249f166575d3daab84cc2c',
    '5e0de8b18c58f43570bf315ac0cddacd0ba331eb73d1c0dc4b1d3a05761d9bb6')}
SCOPE='private owner-local synthetic witness lease v1; no authority'
LIMIT=262144
TICKET_LIMIT=8192
FLAGS=dict(production_authorized=False,execution_authorized=False,
    external_authorization_verified=False,external_identity_authenticated=False,
    independent_trust_root_verified=False,formal_g0_accepted=False,
    custodian_loss_recovery_verified=False,shared_db_multi_custodian_verified=False)

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def sha(b):return hashlib.sha256(b).hexdigest()
def capture(name):
    require(name in PINS,'source census');p=ROOT/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p and 0<st.st_size<=65536,'source type')
    identity=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink,getattr(x,'st_file_attributes',0))
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(identity(st)==identity(a)==identity(b)==identity(z) and st.st_ctime_ns==z.st_ctime_ns
        and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw

def load():
    raw=capture(SERVICE);m=types.ModuleType('_fixed_owner_scoped_service');m.__file__=str(ROOT/SERVICE)
    exec(compile(raw,m.__file__,'exec',dont_inherit=True),m.__dict__)
    require(m.ROOT==ROOT and m.NAME==Path(SERVICE).name and m.PROOF_CAP==LIMIT,'service origin')
    return raw,m

VERIFY_BOOT=r'''
import hashlib,sys
path,size,blob,pin,expected=sys.argv[1:]
size=int(size)
if not(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and 0<size<=65536):raise SystemExit(91)
source=sys.stdin.buffer.read(size)
if len(source)!=size or (hashlib.sha1(b'blob '+str(size).encode()+b'\0'+source).hexdigest(),hashlib.sha256(source).hexdigest())!=(blob,pin):raise SystemExit(91)
sys.argv=[path,'--bundle-sha256',expected]
globals()['__file__']=path
exec(compile(source,path,'exec',dont_inherit=True),globals())
'''

class ScopedCustodian:
    """New private API for one disposable fixture, with no owner injection.

    Issuance is deliberately local and synthetic. A proof is not a principal:
    a separate trusted local caller may independently issue its own proof.
    Tickets cannot transfer between owners, or survive owner loss or generation
    changes. Unknown outcomes are reconciled with reads, not automatic retry.
    """
    def __init__(self):
        self._source,self._service=load()
        self._h,self._v3,self._w,self._fixed=self._service.load()
        self._owner=self._service.custodian_class(self._source,PINS[SERVICE])()
        self._issued=set();self._pending=None;self._used=False

    def __enter__(self):
        require(not self._used,'scoped owner reentry');self._used=True
        self._owner.__enter__();return self

    def __exit__(self,*exc):
        with self._owner._lock:
            self._pending=None;self._issued.clear()
            self._owner.__exit__(*exc)

    def _capsule(self):
        o=self._owner;o._active()
        require(capture(SERVICE)==self._source,'scoped source changed')
        for n,p in self._service.PINS.items():
            require(self._service.capture(n,p)==self._fixed[n],'scoped inherited source changed')
        return self._h._capsule(o._capsule,o._key,o._root_id,o._fixture_id)

    def _read(self,op,value):
        o=self._owner
        with o._lock:
            self._capsule()
            r=(o.history(value) if op=='history' else o.lookup(value))
            self._capsule()
            return self._checked_service(r)['result']

    def _checked_service(self,out):
        require(out['status']=='completed' and 'capsule' not in out
            and all(out[k] is v for k,v in self._h.FLAGS.items()),'owner outcome')
        result=out['service']
        require(result['status']=='completed' and all(result[k] is v for k,v in self._v3.FLAGS.items())
            and type(result['service_pid']) is int and result['service_pid']!=out['harness_pid'],
            'service outcome')
        return result

    def history(self,sense_id):return self._read('history',sense_id)
    def lookup(self,word):return self._read('lookup',word)

    def issue(self,proof_bytes,proof_sha256,command_sha256):
        o=self._owner;h=self._h;w=self._w
        with o._lock:
            self._capsule()
            require(self._pending is None and len(self._issued)<32,'outstanding or exhausted lease')
            require(type(proof_bytes) is bytes and 0<len(proof_bytes)<=LIMIT and h.pin(proof_sha256)
                and sha(proof_bytes)==proof_sha256 and h.pin(command_sha256),'proof pin')
            require(proof_sha256 not in self._issued,'proof already issued')
            proof=w.parse(proof_bytes,proof_sha256)
            command=canonical(proof['command'])
            require(0<len(command)<=16384 and sha(command)==command_sha256,'command pin')
            c=proof['command'];source=self._fixed[self._service.WITNESS]
            p=subprocess.run([sys.executable,'-I','-B','-S','-c',VERIFY_BOOT,
                str(ROOT/'tools'/self._service.WITNESS),str(len(source)),*self._service.PINS[self._service.WITNESS],proof_sha256],
                input=source+proof_bytes,cwd=ROOT,capture_output=True,timeout=120)
            expected=dict(scope=w.SCOPE,status='CONSISTENT_SYNTHETIC_ONLY',bundle_sha256=proof_sha256,
                command_sha256=command_sha256,operation=c['action'],expected_revision=c['expected_revision'],
                g0_manifest_sha256=sha(canonical(proof['g0_manifest'])),**w.FLAGS)
            require(p.returncode==0 and not p.stderr and p.stdout in (canonical(expected)+b'\n',canonical(expected)+b'\r\n'),
                'actual witness rejected')
            # Read the actual owned fixture before issuing the local lease.
            # The actual v2 service repeats the live-state check under its write
            # transaction, so these reads are not treated as a lock or permit.
            history=self.history(c['sense_id']);current=self.lookup(c['word'])
            require(canonical(history)==canonical(proof['history']) and canonical(current)==canonical(proof['current']),
                'lease live state mismatch')
            cap=self._capsule()
            body=dict(schema=1,scope=SCOPE,fixture_id=o._fixture_id,root_id=o._root_id,
                generation=cap['generation'],capsule_sha256=sha(canonical(o._capsule)),
                prefix_sha256=sha(canonical(cap['prefix'])),lease_id=secrets.token_hex(32),
                proof_sha256=proof_sha256,command_sha256=command_sha256,operation=c['action'],
                expected_revision=c['expected_revision'],nonce=c['nonce'])
            ticket=canonical(h.sign(body,o._key))
            require(len(ticket)<=TICKET_LIMIT,'lease size')
            self._issued.add(proof_sha256)
            self._pending=(ticket,proof_bytes,proof_sha256,command,command_sha256)
            return ticket

    def discard(self):
        """Invalidate the outstanding lease; its proof cannot be reissued."""
        with self._owner._lock:
            self._capsule();self._pending=None

    def apply(self,ticket,*,fault=None,harness_ack_loss=False):
        o=self._owner;h=self._h
        with o._lock:
            cap=self._capsule()
            require(type(ticket) is bytes and 0<len(ticket)<=TICKET_LIMIT,'lease bytes')
            doc=h.parse(ticket);body=h.unsigned(doc,o._key,'owner lease mac')
            require(self._pending is not None and ticket==self._pending[0],'lease absent or consumed')
            _,proof,proof_pin,command,command_pin=self._pending
            require(body['fixture_id']==o._fixture_id and body['root_id']==o._root_id
                and body['generation']==cap['generation'] and body['capsule_sha256']==sha(canonical(o._capsule))
                and body['prefix_sha256']==sha(canonical(cap['prefix']))
                and body['proof_sha256']==proof_pin and body['command_sha256']==command_pin,'stale owner lease')
            require(fault is None or (type(fault) is str and fault in self._v3.CRASH_CODES),'service fault')
            require(type(harness_ack_loss) is bool and not(fault and harness_ack_loss),'harness fault')
            # Consume before launch, including uncertain outcome. No automatic
            # repeat, raw command API or permit can bypass this new API.
            self._pending=None
            out=o.apply(command,command_pin,proof,proof_pin,fault=fault,harness_ack_loss=harness_ack_loss)
            self._capsule()
            require('capsule' not in out and all(out[k] is v for k,v in h.FLAGS.items()),'owner outcome')
            if out['status']=='completed' and out['service']['status']=='completed':
                result=self._checked_service(out)
                require(result['service_witness_verified'] is True and result['witness_bundle_sha256']==proof_pin
                    and result['witness_command_sha256']==command_pin,'lease witness response')
            elif out['status']=='harness_lost':
                require(harness_ack_loss and out['harness_exit_code']==h.HARNESS_ACK_LOSS
                    and out['transaction_outcome_known'] is False,'unknown harness outcome')
            elif out['status']=='completed' and out['service']['status']=='service_lost':
                result=out['service']
                require(fault is not None and result['fault']==fault and result['service_exit_code']==self._v3.CRASH_CODES[fault]
                    and result['transaction_outcome_known'] is False
                    and all(result[k] is v for k,v in self._v3.FLAGS.items()),'unknown service outcome')
            else:
                require(out['status']=='rejected' or (out['status']=='completed' and out['service']['status']=='rejected'
                    and all(out['service'][k] is v for k,v in self._v3.FLAGS.items())),'unexpected lease outcome')
            return dict(scope=SCOPE,lease_consumed=True,command_sha256=command_pin,proof_sha256=proof_pin,
                result=out,**FLAGS)

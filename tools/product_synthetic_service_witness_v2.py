"""Fixed synthetic apply service with internal proof and live state validation.

Reuse the frozen v4 custodian for create/read and its capsule protocol. Only
apply uses a new fixed harness/service child; the actual v2 transaction and
v3 journal/capability checks remain unchanged. No external identity, production
authorization, arbitrary DB path, or same-user hostile process protection.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='product_synthetic_service_witness_v2.py'
V4='product_synthetic_custodian_restart_probe_v4.py'
V3='product_synthetic_durable_restart_probe_v3.py'
TX='product_synthetic_transaction_v2.py'
REC='product_synthetic_recovery_probe_v2.py'
WITNESS='product_synthetic_operation_witness_v1.py'
PINS={
 V4:('610079cdfe5615028eeef4d7ca75c2307a52a5b3','ded6a133313ed959ca6ce0fcd6f9223b96059a5a8c6cdb21cbcbc76fa5bd0de3'),
 V3:('c59c401abb4592886fb8229bf2886f6badd96162','309aebf3638ae010b6d92dcc065744aaa70999d575d68ca02d752be9fdea0490'),
 TX:('cae6d54e822d07426e1c0f2cee98ccdf06263717','722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856'),
 REC:('dd0a8029d604411457901eeac98a666ae724a714','14fb06c4d081137a622f01c8f89a462c8bebd38da30024e18e0e3c8cf363e80f'),
 WITNESS:('f733be74aacb37a4c4726775fa384c1bc3c981d1','39e20bc6e51d928b4c2a5b96485988150ed6523ac1e081251394dc5b89a390e0'),
}
REQUEST_CAP=1048576
PROOF_CAP=262144
ERRORS=(ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,subprocess.SubprocessError)

def require(ok,reason):
    if not ok:raise ValueError(reason)

def sha(raw):return hashlib.sha256(raw).hexdigest()
def pins(raw):return (hashlib.sha1(b'blob '+str(len(raw)).encode('ascii')+b'\0'+raw).hexdigest(),sha(raw))
def canonical(doc):return json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')

def capture(name,expected):
    require(name in PINS or name==NAME,'source_census')
    path=ROOT/'tools'/name
    for part in (*reversed(path.parents),path):
        st=part.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source_link')
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and path.resolve()==path and 0<st.st_size<=65536,'source_type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink,getattr(x,'st_file_attributes',0))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=path.lstat()
    require(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns
            and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source_changed')
    require(pins(raw)==expected,'source_pin')
    return raw

def load():
    sources={name:capture(name,pin) for name,pin in PINS.items()}
    def module(name,tag):
        m=types.ModuleType(tag);m.__file__=str(ROOT/'tools'/name)
        exec(compile(sources[name],m.__file__,'exec',dont_inherit=True),m.__dict__)
        return m
    h=module(V4,'_fixed_witness_custodian_v4')
    require(h.PINS=={n:PINS[n] for n in (V3,TX,REC)},'custodian_pins')
    v3=h._v3({n:sources[n] for n in h.PINS})
    require(v3.PINS=={n:PINS[n] for n in (TX,REC)},'service_pins')
    w=module(WITNESS,'_fixed_internal_witness_v1')
    require(w.ROOT==ROOT and w.LIMIT==PROOF_CAP,'witness_root')
    return h,v3,w,sources

BOOT=r'''
import hashlib,sys
path,role,size,blob,pin=sys.argv[1:]
size=int(size)
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and 0<size<=65536):
    raise SystemExit(91)
raw=sys.stdin.buffer.read(size)
if len(raw)!=size or (hashlib.sha1(b'blob '+str(size).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())!=(blob,pin):
    raise SystemExit(91)
g={'__name__':'_fixed_synthetic_witness_service_v2','__file__':path,'_BOOT_PIN':(blob,pin)}
exec(compile(raw,path,'exec',dont_inherit=True),g)
raise SystemExit(g['_main'](role))
'''

def spawn(role,source,expected,raw,root,timeout):
    require(role in ('harness','service') and pins(source)==expected and len(raw)<=REQUEST_CAP,'launch_scope')
    require(capture(NAME,expected)==source,'launch_source')
    return subprocess.run([sys.executable,'-I','-B','-S','-c',BOOT,str(ROOT/'tools'/NAME),role,
        str(len(source)),*expected],cwd=root,input=source+raw,capture_output=True,timeout=timeout,check=False)

def proof_payload(h,payload):
    require(type(payload) is dict and set(payload)=={'command','command_sha256','bundle','bundle_sha256'},'proof_payload')
    cb=h.decode(payload['command'],16384);cp=payload['command_sha256']
    rb=h.decode(payload['bundle'],PROOF_CAP);rp=payload['bundle_sha256']
    require(h.pin(cp) and sha(cb)==cp and h.pin(rp) and sha(rb)==rp,'proof_pin')
    return cb,cp,rb,rp

def service_child(h,v3,w,fixed,raw):
    envelope=dict(service_pid=os.getpid(),service_instance=secrets.token_hex(16),**v3.FLAGS)
    try:
        request=v3.parse(raw)
        require(v3._pin(request.get('harness_secret')),'harness_secret')
        secret=bytes.fromhex(request['harness_secret'])
        r=v3._unsigned(request,secret,'request_mac')
        require(set(r)=={'schema','scope','parent_pid','root_id','harness_secret','sources','operation',
            'capability','prefix','payload','fault'} and type(r['schema']) is int and r['schema']==1
            and r['scope']==v3.SCOPE and r['operation']=='apply' and type(r['parent_pid']) is int
            and r['parent_pid']==os.getppid(),'service_scope')
        root=Path.cwd().resolve(strict=True);v3._parent(root,r['root_id'])
        require(type(r['sources']) is dict and set(r['sources'])==set(v3.PINS),'service_source_census')
        sources={n:v3._decode(x,v3.SOURCE_CAP) for n,x in r['sources'].items()}
        require(all(sources[n]==fixed[n] for n in v3.PINS),'service_source_pin')
        tx=v3._load(TX,sources[TX]);prior=v3._load(REC,sources[REC])
        v3._checkpoint_ok(r['prefix'],tx)
        cb,cp,rb,rp=proof_payload(h,r['payload'])
        command=tx.command_check(cb,cp);fault=r['fault']
        require(fault is None or (type(fault) is str and fault in v3.CRASH_CODES),'service_fault')
        # This executes within the same child that will perform the actual
        # transaction, before attaching/opening the operation service DB.
        verified=w.verify(rb,rp,cli=True);proof=w.parse(rb,rp)
        expected=dict(scope=w.SCOPE,status='CONSISTENT_SYNTHETIC_ONLY',bundle_sha256=rp,
            command_sha256=cp,operation=command['action'],expected_revision=command['expected_revision'],
            g0_manifest_sha256=sha(canonical(proof['g0_manifest'])),**w.FLAGS)
        require(canonical(verified)==canonical(expected) and canonical(proof['command'])==cb,'service_witness_binding')
        for n,p in PINS.items():capture(n,p)
        owner,schema_sha=v3._attach(root,r['root_id'],r['capability'],secret,tx,prior)
        observed=None;prechecked=False;base_census=tx._census
        def checked_census(db):
            nonlocal observed,prechecked
            count,observed=v3._journal(db,tx,owner,schema_sha,r['prefix'],base_census)
            if not prechecked:
                # Frozen v2 calls _census after BEGIN IMMEDIATE, before mutation.
                h0,f0=tx._state(db,command['sense_id'])
                require(canonical(h0)==canonical(proof['history']) and canonical(f0)==canonical(proof['current']),
                        'service_witness_live_state')
                prechecked=True
            return count
        tx._census=checked_census
        ab,ap=owner.permit(cb,cp)
        if fault in ('after_history','after_fts'):
            def checkpoint(label):
                if label==fault:os._exit(v3.CRASH_CODES[fault])
            tx._checkpoint=checkpoint
        result=owner.connect().apply(cb,cp,ab,ap)
        if fault=='after_commit':os._exit(v3.CRASH_CODES[fault])
        require(prechecked and observed is not None,'service_precondition_missing')
        return dict(envelope,status='completed',result=result,observed_prefix=observed,
                    service_witness_verified=True,witness_bundle_sha256=rp,witness_command_sha256=cp),0
    except ERRORS as e:
        reason=str(e) if type(e) is ValueError and re.fullmatch('[a-zA-Z0-9_]{1,100}',str(e)) else 'service_rejected'
        return dict(envelope,status='rejected',reason=reason),2

def apply_service(h,v3,sources,root,root_id,secret,cap,prefix,payload,fault,source,expected):
    request=v3._signed(dict(schema=1,scope=v3.SCOPE,parent_pid=os.getpid(),root_id=root_id,
        harness_secret=secret.hex(),sources={n:h.encode(sources[n]) for n in v3.PINS},operation='apply',
        capability=cap,prefix=prefix,payload=payload,fault=fault),secret)
    p=spawn('service',source,expected,canonical(request),root,120)
    require(len(p.stdout)<=v3.RESPONSE_CAP and not p.stderr,'service_output')
    if p.returncode in v3.CRASH_CODES.values():
        require(not p.stdout and v3.CRASH_CODES.get(fault)==p.returncode,'unexpected_service_exit')
        return dict(status='service_lost',fault=fault,service_exit_code=p.returncode,transaction_outcome_known=False,**v3.FLAGS)
    require(p.returncode in (0,2) and p.stdout.endswith(b'\n'),'service_exit')
    out=v3.parse(p.stdout[:-1])
    require(type(out['service_pid']) is int and out['service_pid']!=os.getpid()
        and type(out['service_instance']) is str and re.fullmatch('[0-9a-f]{32}',out['service_instance'])
        and all(out[k] is val for k,val in v3.FLAGS.items())
        and out['status']==('completed' if p.returncode==0 else 'rejected'),'service_response')
    if p.returncode==0:
        require(out['service_witness_verified'] is True and out['witness_bundle_sha256']==payload['bundle_sha256']
            and out['witness_command_sha256']==payload['command_sha256'],'service_witness_response')
        observed=out['observed_prefix'];h._prefix(observed)
        require(observed[:len(prefix)]==prefix,'service_checkpoint_regression')
    return out

def harness_child(h,v3,fixed,raw,source,expected):
    envelope=dict(harness_pid=os.getpid(),harness_instance=secrets.token_hex(16),**h.FLAGS)
    try:
        request=h.parse(raw)
        require(h.pin(request.get('custodian_key')),'custodian_key')
        key=bytes.fromhex(request['custodian_key']);r=h.unsigned(request,key,'request_mac')
        require(set(r)=={'schema','scope','parent_pid','root_id','fixture_id','custodian_key','sources',
            'capsule','expected_generation','expected_capsule_sha256','operation','payload','fault','harness_ack_loss'}
            and type(r['schema']) is int and r['schema']==1 and r['scope']==h.SCOPE
            and type(r['parent_pid']) is int and r['parent_pid']==os.getppid()
            and h.identity(r['root_id']) and h.pin(r['fixture_id']) and r['operation']=='apply','harness_scope')
        require(type(r['sources']) is dict and set(r['sources'])==set(h.PINS),'harness_source_census')
        sources={n:h.decode(x,h.SOURCE_CAP) for n,x in r['sources'].items()}
        require(all(sources[n]==fixed[n] for n in h.PINS),'harness_source_pin')
        root=Path.cwd().resolve(strict=True);v3._parent(root,r['root_id'])
        body=h._capsule(r['capsule'],key,r['root_id'],r['fixture_id'])
        require(type(r['expected_generation']) is int and body['generation']==r['expected_generation']
            and h.pin(r['expected_capsule_sha256']) and sha(canonical(r['capsule']))==r['expected_capsule_sha256'],'stale_capsule')
        proof_payload(h,r['payload']);fault=r['fault']
        require(fault is None or (type(fault) is str and fault in v3.CRASH_CODES),'service_fault')
        require(type(r['harness_ack_loss']) is bool and not(fault and r['harness_ack_loss']),'harness_fault')
        out=apply_service(h,v3,sources,root,r['root_id'],bytes.fromhex(body['v3_secret']),
            body['v3_capability'],body['prefix'],r['payload'],fault,source,expected)
        if r['harness_ack_loss']:
            require(out['status']=='completed','harness_fault_requires_commit');os._exit(h.HARNESS_ACK_LOSS)
        if out['status']=='completed':body['prefix']=out['observed_prefix']
        body['generation']+=1
        return dict(envelope,status='completed',service=out,capsule=h.sign(body,key)),0
    except ERRORS as e:
        reason=str(e) if type(e) is ValueError and re.fullmatch('[a-zA-Z0-9_]{1,100}',str(e)) else 'harness_rejected'
        return dict(envelope,status='rejected',reason=reason),2

def _main(role):
    require(__name__=='_fixed_synthetic_witness_service_v2' and role in ('harness','service'),'fixed_child')
    require(stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode),'private_pipe_required')
    source=capture(NAME,_BOOT_PIN);h,v3,w,fixed=load()
    raw=sys.stdin.buffer.read(REQUEST_CAP+1);require(0<len(raw)<=REQUEST_CAP,'request_size')
    if role=='harness':out,code=harness_child(h,v3,fixed,raw,source,_BOOT_PIN)
    else:out,code=service_child(h,v3,w,fixed,raw)
    sys.stdout.buffer.write(canonical(out)+b'\n')
    return code

def custodian_class(source,expected):
    require(pins(source)==expected and capture(NAME,expected)==source,'owner_source')
    h,v3,w,fixed=load()
    class WitnessCustodian(h.FixtureCustodian):
        """No caller-owned path; only apply uses the new internal proof service."""
        def apply(self,command_bytes,command_sha256,bundle_bytes,bundle_sha256,*,fault=None,harness_ack_loss=False):
            require(type(command_bytes) is bytes and 0<len(command_bytes)<=16384 and h.pin(command_sha256)
                and sha(command_bytes)==command_sha256 and type(bundle_bytes) is bytes
                and 0<len(bundle_bytes)<=PROOF_CAP and h.pin(bundle_sha256) and sha(bundle_bytes)==bundle_sha256,'proof_pin')
            require(fault is None or fault in v3.CRASH_CODES,'service_fault')
            require(type(harness_ack_loss) is bool and not(fault and harness_ack_loss),'harness_fault')
            return self._attempt('apply',dict(command=h.encode(command_bytes),command_sha256=command_sha256,
                bundle=h.encode(bundle_bytes),bundle_sha256=bundle_sha256),fault,harness_ack_loss)
        def _launch(self,request):
            self._active()
            body=h.unsigned(request,self._key,'request_mac')
            if body['operation']!='apply':return super()._launch(request)
            old=h._capsule(self._capsule,self._key,self._root_id,self._fixture_id)
            supplied=h._capsule(body['capsule'],self._key,self._root_id,self._fixture_id)
            require(old['generation']<1024 and supplied==old and body['expected_generation']==old['generation']
                and body['expected_capsule_sha256']==sha(canonical(self._capsule)),'stale_capsule')
            self._capsule=h.sign(dict(old,generation=old['generation']+1),self._key)
            v3._parent(self._root,self._root_id)
            require(self._source==fixed[V4] and all(self._sources[n]==fixed[n] for n in h.PINS),'captured_source_changed')
            for n,pin in PINS.items():require(capture(n,pin)==fixed[n],'captured_source_changed')
            self._launch_count+=1
            p=spawn('harness',source,expected,canonical(request),self._root,145)
            require(len(p.stdout)<=h.RESPONSE_CAP and not p.stderr,'harness_output')
            if p.returncode==h.HARNESS_ACK_LOSS:
                require(request['harness_ack_loss'] is True and not p.stdout,'unexpected_harness_exit')
                return dict(status='harness_lost',harness_exit_code=p.returncode,transaction_outcome_known=False,**h.FLAGS)
            require(p.returncode in (0,2) and p.stdout.endswith(b'\n'),'harness_exit')
            out=h.parse(p.stdout[:-1])
            require(type(out['harness_pid']) is int and out['harness_pid']!=os.getpid()
                and type(out['harness_instance']) is str and re.fullmatch('[0-9a-f]{32}',out['harness_instance'])
                and all(out[k] is val for k,val in h.FLAGS.items())
                and out['status']==('completed' if p.returncode==0 else 'rejected'),'harness_response')
            if out['status']=='completed' and out['service']['status']=='completed':
                require(out['service']['service_pid']!=out['harness_pid'] and out['service']['service_witness_verified'] is True
                    and out['service']['witness_bundle_sha256']==body['payload']['bundle_sha256']
                    and out['service']['witness_command_sha256']==body['payload']['command_sha256'],'owner_witness_response')
            return out
    return WitnessCustodian

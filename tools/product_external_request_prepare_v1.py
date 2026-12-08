"""Interactive fixed synthetic external-authorization request preparation.

No custodian, service DB, external signing or execution. Reuse exact v7
definitions without invoking its run() or Operation.dispatch(). Prepare a
single adopt request, then export canonical evidence to stdout and close.
"""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='product_external_request_prepare_v1.py'
V7='run_product_synthetic_operation_boundary_v7.py'
AUTH='product_external_operation_authorization_intake_v1.py'
PINS={
 V7:('4e5216949e2963766faf9def3befa5bf054b3703','bd867ddb6c2858a39087d6b944d6957d38f2f179be05d167568ee5d3ac15c358'),
 AUTH:('68e0120f5c11aa33cfb6f44e494247c2ace5a21a','2558b1c8fc577be668eabf34bf5d35484613d5b0cbfbace4449338a66c37ac35')}
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 user_identity_authenticated=False,external_authorization_verified=False,
 service_invoked=False,service_db_created=False,service_db_opened=False,
 formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)

def require(ok,why):
    if not ok:raise ValueError(why)
def capture(name):
    require(name in PINS,'source census')
    p=ROOT/'tools'/name
    for q in (*reversed(p.parents),p):
        s=q.lstat();require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,'st_file_attributes',0)&0x400),'source link')
    s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p and 0<s.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(s)==ident(a)==ident(b)==ident(z) and s.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==s.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS};out=[]
    for n in PINS:
        m=types.ModuleType('_fixed_prepare_'+n[:-3]);m.__file__=str(ROOT/'tools'/n)
        exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT,'source root');out.append(m)
    return out
def emit(status,**kw):
    print(json.dumps(dict(status=status,**kw,**FLAGS),sort_keys=True,ensure_ascii=False,allow_nan=False),flush=True)

def prepare(M,A,s,op,approval):
    v=s.v;s.active()
    require(s.pending is op and not op.used and s.owner is None and s.history==[] and s.current is None,
        'external preparation only')
    require(op.approval.state=='execution_requested' and op.approval.approval==approval
        and op.packet['operation']=='adopt' and op.packet['expected_revision']==0,'approved preparation')
    op.used=True
    for n in M.PINS:M.capture(n)
    baseline=json.loads(s.baseline);dismissed=json.loads(s.dismissed)
    stage,_=M.stage_review(s.b,baseline['query'],dismissed)
    receipt=M.evidence(v,baseline,dismissed,stage)
    require(M.canonical(stage)==op.stage and M.canonical(receipt)==op.receipt,'stage changed')
    h,f=s.unchanged();packet=op.packet
    raw,pin=op.approval.command(receipt,f,h,s.guard,s.request)
    c=v.TX.command_check(raw,pin);action=packet['operation']
    gp,gr,gm=M.preflight(s.m,action,s.request,c['packet_sha256'],c['approval_sha256'],proof=True)
    c['runtime_input_binding_sha256']=M.sha(M.canonical(dict(scope=M.SCOPE,v4_binding=c['runtime_input_binding_sha256'],
        review_sha256=M.sha(op.review),operation=action,g0_manifest_sha256=gp,
        packet_sha256=c['packet_sha256'],approval_sha256=c['approval_sha256'])))
    c['action_sha256']=M.sha(M.canonical(dict(scope=M.SCOPE,action=action,receipt_sha256=M.sha(op.receipt),
        runtime_binding=c['runtime_input_binding_sha256'],prior_action_sha256=c['action_sha256'])))
    raw=v.TX.canonical(c);pin=v.TX.sha(raw);v.TX.command_check(raw,pin)
    proof=dict(scope=M.WITNESS_SCOPE,receipt=receipt,stage=stage,packet=packet,approval=json.loads(approval),
        review=json.loads(op.review),history=h,current=f,g0_request=gr,g0_manifest=gm,command=c)
    pp=M.witness(proof,pin,action,0,gp)
    request=A.request(A.canonical(proof),pp)
    require(request['command_sha256']==pin and request['g0_manifest_sha256']==gp and s.owner is None,'request binding')
    for n in PINS:capture(n)
    for n in M.PINS:M.capture(n)
    return proof,pp,request

def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and sys.argv[1:]==[] and Path(os.path.abspath(sys.argv[0]))==ROOT/'tools'/NAME,'fixed CLI')
        sys.stdout.reconfigure(encoding='utf8',errors='strict')
        M,A=load();v,b,m=M.load()
        with ExitStack() as stack:
            W=M.setup(v,stack);sys.addaudithook(W.offline)
            emit('QUERY_REQUIRED',message='固定公開合成語彙。外部認可要求の準備のみ。実行しません。')
            query=b.line();require(len(query)<=160,'query length')
            with M.Session(v,b,m,query) as s:
                end=M.initial_review(s)
                if end is not None:return 2
                op=s.prepare('adopt',query);emit('CONSENT_REQUIRED',operation='adopt',packet=op.packet)
                a=op.consent(b.line())
                if a is None:emit('REJECTED');return 2
                emit('REQUEST_PREPARATION_REQUIRED',message='承認済み合成証拠の準備。実行意思確認は「実行」。DB変更なし。')
                if not op.execute(a,b.line()):emit('REJECTED');return 2
                proof,pin,req=prepare(M,A,s,op,a[0])
                emit('BLOCKED_REQUEST_PREPARED',proof=proof,proof_sha256=pin,request=req,
                    request_sha256=A.sha(A.canonical(req)),missing_trust_reasons=list(A.MISSING))
                return 2
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError):
        emit('REJECTED');return 2

if __name__=='__main__':raise SystemExit(main())

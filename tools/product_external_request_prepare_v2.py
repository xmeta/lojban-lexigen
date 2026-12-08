"""Prepare a denied external edit/revoke request from an actual owned fixture.

One explicitly consented synthetic adoption initializes the disposable DB.
No target mutation dispatch, external trust, arbitrary DB path, recovery or
production operation. This private fixed CLI exports commitments only.
"""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import stat
import subprocess
import sys
import tempfile
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='product_external_request_prepare_v2.py'
PRIOR='product_external_request_prepare_v1.py'
PIN=('3200476e936c331392b2e61511e07b2c4ccad1ea','fc06228c37d283c6fda7fb5c4d6658c9dabfedb58c32c7effee00e84fe64dfd1')
SCOPE='owned synthetic edit/revoke external request preparation v2; denied'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    user_identity_authenticated=False,external_authorization_verified=False,
    target_service_invoked=False,target_mutation_dispatched=False,
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)

def require(ok,why):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_nlink)
def plain(path,directory=False):
    require(path.is_absolute() and path.resolve(strict=True)==path,'path scope')
    for q in (*reversed(path.parents),path):
        st=q.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'path link')
        require(stat.S_ISDIR(st.st_mode) if q!=path or directory else stat.S_ISREG(st.st_mode) and st.st_nlink==1,'path type')
    return st
def read(path,limit):
    st=plain(path);require(0<st.st_size<=limit,'file size')
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(limit+1);b=os.fstat(f.fileno())
    end=plain(path)
    require(identity(st)==identity(a)==identity(b)==identity(end) and st.st_ctime_ns==end.st_ctime_ns
        and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'file changed')
    return raw,st
def capture():
    raw,_=read(ROOT/'tools'/PRIOR,65536)
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PIN,'prior pin')
    return raw
def load():
    raw=capture();p=types.ModuleType('_fixed_external_prepare_v1')
    p.__file__=str(ROOT/'tools'/PRIOR)
    exec(compile(raw,p.__file__,'exec',dont_inherit=True),p.__dict__)
    require(p.ROOT==ROOT and p.NAME==PRIOR,'prior root')
    M,A=p.load()
    return raw,p,M,A

def snapshot(s):
    """Only the internally created, currently owned fixture; no path parameter."""
    owner=s.owner
    require(type(owner) is s.verified_owner and owner._temp is not None,'owned fixture')
    root=owner._root
    require(root==Path(owner._temp.name).resolve(strict=True) and root.parent==Path(tempfile.gettempdir()).resolve(strict=True)
        and re.fullmatch(r'lexigen-durable-fixture-v3-[a-z0-9_]{8}',root.name),'fixture parent')
    st=plain(root,True);require([st.st_dev,st.st_ino]==owner._root_id,'fixture identity')
    marker=root/'synthetic-recovery-v3.json'
    children=[x for x in root.iterdir() if x!=marker]
    require(len(children)==1 and re.fullmatch(r'lexigen-public-synthetic-v2-[a-z0-9_]{8}',children[0].name),'fixture census')
    sub=children[0];plain(sub,True)
    db=sub/'synthetic.sqlite'
    require(set(sub.iterdir())=={db},'fixture file census')
    return tuple((sha(raw),identity(st),st.st_ctime_ns) for raw,st in (read(marker,65536),read(db,2**20)))

def prepare(raw,P,M,A,s,op,approval):
    s.active();v=s.v
    require(s.pending is op and not op.used and type(s.owner) is s.verified_owner
        and len(s.history)==1 and s.history[0]['action']=='approved' and s.current is not None,'owned revision one')
    require(op.approval.state=='execution_requested' and op.approval.approval==approval
        and op.packet['operation'] in ('edit','revoke') and op.packet['expected_revision']==1,'target consent')
    op.used=True
    with s.owner._lock:
        require(M.canonical(s.history)==op.history and M.canonical(s.current)==op.current,'stale target revision')
        before=snapshot(s)
        for n in M.PINS:M.capture(n)
        baseline=json.loads(s.baseline);dismissed=json.loads(s.dismissed)
        stage,_=M.stage_review(s.b,baseline['query'],dismissed)
        receipt=M.evidence(v,baseline,dismissed,stage)
        require(M.canonical(stage)==op.stage and M.canonical(receipt)==op.receipt,'stage changed')
        h,f=s.unchanged();packet=op.packet
        command_raw,command_pin=op.approval.command(receipt,f,h,s.guard,s.request)
        c=v.TX.command_check(command_raw,command_pin);action=packet['operation']
        require(c['action']==action and c['expected_revision']==len(h)==1
            and c['word']==packet['candidate']['word'] and c['sense_id']==packet['sense_id']
            and c['nonce']==packet['nonce'] and c['selected_candidate_sha256']==M.sha(s.candidate)
            and c['packet_sha256']==op.approval.pin and c['approval_sha256']==v.TX.sha(approval),'command binding')
        gp,gr,gm=M.preflight(s.m,action,s.request,c['packet_sha256'],c['approval_sha256'],proof=True)
        c['runtime_input_binding_sha256']=M.sha(M.canonical(dict(scope=M.SCOPE,v4_binding=c['runtime_input_binding_sha256'],
            review_sha256=M.sha(op.review),operation=action,g0_manifest_sha256=gp,
            packet_sha256=c['packet_sha256'],approval_sha256=c['approval_sha256'])))
        c['action_sha256']=M.sha(M.canonical(dict(scope=M.SCOPE,action=action,receipt_sha256=M.sha(op.receipt),
            runtime_binding=c['runtime_input_binding_sha256'],prior_action_sha256=c['action_sha256'])))
        command_raw=v.TX.canonical(c);command_pin=v.TX.sha(command_raw);v.TX.command_check(command_raw,command_pin)
        require(M.canonical(v.checked_baseline(baseline))==s.baseline,'baseline changed')
        proof=dict(scope=M.WITNESS_SCOPE,receipt=receipt,stage=stage,packet=packet,approval=json.loads(approval),
            review=json.loads(op.review),history=h,current=f,g0_request=gr,g0_manifest=gm,command=c)
        pp=M.witness(proof,command_pin,action,1,gp)
        request=A.request(A.canonical(proof),pp)
        require(request['command_sha256']==command_pin and request['g0_manifest_sha256']==gp
            and request['operation']==action and request['expected_revision']==1,'request binding')
        require(s.unchanged()==(h,f) and snapshot(s)==before,'target fixture changed')
        for n in P.PINS:P.capture(n)
        for n in M.PINS:M.capture(n)
        require(capture()==raw,'prior changed')
    return proof,pp,request

def emit(status,**kw):
    print(json.dumps(dict(scope=SCOPE,status=status,**kw,**FLAGS),sort_keys=True,ensure_ascii=False,allow_nan=False),flush=True)

def main():
    setup_committed=False
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==ROOT/'tools'/NAME and sys.argv[1:] in (['edit'],['revoke']),'fixed CLI')
        action=sys.argv[1];plain(ROOT/'tools'/NAME)
        sys.stdout.reconfigure(encoding='utf8',errors='strict')
        raw,P,M,A=load();v,b,m=M.load()
        with ExitStack() as stack:
            W=M.setup(v,stack);sys.addaudithook(W.offline)
            emit('QUERY_REQUIRED',message='固定合成語彙。最初の採用だけ専用一時DBに実行し、編集・取消は認可要求準備のみ。')
            query=b.line();require(len(query)<=160,'query limit')
            with M.Session(v,b,m,query) as s:
                if M.initial_review(s) is not None:return 2
                setup=s.prepare('adopt',query);emit('SETUP_CONSENT_REQUIRED',packet=setup.packet)
                a=setup.consent(b.line())
                if a is None:emit('REJECTED',synthetic_setup_committed=False);return 2
                emit('SETUP_EXECUTION_REQUIRED',message='専用合成DBの採用だけ「実行」。')
                if not setup.execute(a,b.line()):emit('REJECTED',synthetic_setup_committed=False);return 2
                result=setup.dispatch(json.loads(s.receipt),setup.packet,json.loads(s.stage),a[0],setup.review)
                require(result['版']==1 and result['service_witness_verified'] is True,'setup result')
                setup_committed=True
                emit('SYNTHETIC_SETUP_COMMITTED',revision=1,synthetic_setup_committed=True)
                if action=='edit':
                    emit('DEFINITION_REQUIRED');definition=v.L.text(b.line(),512)
                else:definition=s.current['definition']
                op=s.prepare(action,definition)
                emit('TARGET_CONSENT_REQUIRED',packet=op.packet)
                a=op.consent(b.line())
                if a is None:emit('REJECTED',synthetic_setup_committed=True);return 2
                emit('TARGET_PREPARATION_REQUIRED',message='対象操作の認可要求準備だけ「実行」。DB更新なし。')
                if not op.execute(a,b.line()):emit('REJECTED',synthetic_setup_committed=True);return 2
                proof,pin,request=prepare(raw,P,M,A,s,op,a[0])
                output=dict(proof=proof,proof_sha256=pin,request=request,request_sha256=A.sha(A.canonical(request)),
                    missing_trust_reasons=list(A.MISSING),synthetic_setup_committed=True,synthetic_setup_revision=1,
                    target_revision_before=1,target_revision_after=1,target_fixture_bytes_unchanged=True)
            emit('BLOCKED_REQUEST_PREPARED',**output)
            return 2
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,
            RecursionError,queue.Empty,subprocess.SubprocessError):
        emit('REJECTED',synthetic_setup_commit_confirmed=setup_committed,setup_outcome_known=False)
        return 2

if __name__=='__main__':raise SystemExit(main())

"""Versioned v8 synthetic boundary with owner-scoped one-use witness handoff.

Read-only stage display parity, private versioned indexed core, separate
consent/execute and one owned disposable service lifetime. No historical
receipt authentication, external identity, production or persistent recovery.
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import types
import queue
import subprocess

ROOT=Path(__file__).absolute().parents[1]
NAME='run_product_synthetic_operation_boundary_v8.py'
V7='run_product_synthetic_operation_boundary_v7.py'
LEASE='product_synthetic_owner_scoped_lease_v1.py'
V6='run_product_synthetic_operation_boundary_v6.py'
SERVICE='product_synthetic_service_witness_v2.py'
V5='run_product_synthetic_operation_boundary_v5.py'
WITNESS='product_synthetic_operation_witness_v1.py'
WITNESS_SCOPE='v5 synthetic operation evidence recomputation v1; no authority'
WITNESS_FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 user_identity_authenticated=False,live_service_state_authenticated=False,independent_pin_origin_verified=False,
 service_db_opened=False,service_db_created=False,formal_g0_accepted=False,formal_gate=False,
 freeze=False,freeze_allowed=False,gold_set_count=0)
V4='run_product_synthetic_indexed_workflow_v4.py'
BRIDGE='run_product_synthetic_stage_bridge_v1.py'
CORE='product_synthetic_indexed_core_v5.py'
G0='product_g0_input_preflight_v3.py'
STAGE='run_product_synthetic_readonly_stage_v3.py'
PINS={
 V7:('609dcca73509fd4cc89993a2976d67ec900749d9','90f78447315801eaecf78465c91cce0e82d6bb1c6deb5f91adc459d505592de9'),
 LEASE:('3cba1c0f3bd58679739bfc4441d644a50575fe26','f908d226b1d8201ef2e76074378856c8bea758b6b860d167e540bdf2bbc40a86'),
 V6:('886ec96663e42a51beb9fa01b04024c97e1abe70','6e1cecf1cc41ac288dc8c7a3ad760c5e6ee117992a60ee268fa2fbfd28434cae'),
 SERVICE:('78abf44d2452ea8a86249f166575d3daab84cc2c','5e0de8b18c58f43570bf315ac0cddacd0ba331eb73d1c0dc4b1d3a05761d9bb6'),
 V5:('f43ff4e52df034b720af6481320001fc8e875cfb','ad0ee4652427c8350e56ef22af7f8804ece0f677e74b9ee598f83f1ef91e5f1d'),
 WITNESS:('f733be74aacb37a4c4726775fa384c1bc3c981d1','39e20bc6e51d928b4c2a5b96485988150ed6523ac1e081251394dc5b89a390e0'),
 V4:('2a862781bf4998c3558d792a8b6cbcd0b26ab666','fa7dd4a2e15449c405bc8febc9a84effbc98fd564b4e57a195f624f1ec933c3d'),
 BRIDGE:('694c3437a958abbc4991908d824e7464d2e5c14d','abde77315cb8e23f3bff331d8f9afd84a126867bcb97519de0f2c67b109846be'),
 CORE:('85fd724160e66da468a70642c53901f29c30b112','a5f5f8ba75b44a7a77bfad6a7a4eb1500cb7838d1ea45e61a8741d5d5c874f02'),
 G0:('0b22def3eac674657c5176d8bc7fce531314d038','8fa11bcef31b0e3072e1e9bb0ee4ae1e701964953118b1926b5076837ee63bab'),
 STAGE:('9ae76746f3f594db93ab7fbaeb64dcfa5cd1e140','ab5b3fa7b5b97b096f91e0b7963a9857e20918da3f4847fc6d48a11b35f5f957'),
}
SCOPE='synthetic operation boundary v5; no production authority'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0,
 historical_v2_receipt_authenticated=False,prior_v3_receipt_authenticated=False,
 stage_internal_receipt_authenticated=False,actual_dictionary_used=False,actual_model_used=False,
 actual_native_search_verified=False,dictionary_rights_verified=False,redistribution_authorized=False,
 user_identity_authenticated=False,global_execution_enforcement=False,
 custodian_loss_recovery_verified=False,actual_morphology_verified=False,actual_runtime_use_verified=False)

def require(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def capture(name):
    require(name in PINS,'fixed source census')
    path=ROOT/'tools'/name
    for p in (*reversed(path.parents),path):
        st=p.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and path.resolve()==path and 0<st.st_size<=2**20,'source type')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_nlink,getattr(s,'st_file_attributes',0))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(2**20+1);b=os.fstat(f.fileno())
    z=path.lstat()
    require(identity(st)==identity(a)==identity(b)==identity(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw

def load():
    raw={n:capture(n) for n in PINS}
    # The old v4 CLI is NOT executed/imported under a disguised __main__.
    # Check the explicit new private derivative against the exact old source,
    # then execute only the independently pinned new module bytes.
    head,sep,_=raw[V4].partition(b'\ndef run():\n')
    old=b"if __name__!='__main__':raise ImportError('use the fixed lexical CLI')"
    new=b"if __name__!='_fixed_v5_indexed_core':raise ImportError('use the fixed v5 lexical CLI')"
    require(sep and head.count(old)==1 and raw[CORE]==
        b'# Explicit private v5 core extraction of the exact v4 definitions; no old CLI guard bypass.\n'+head.replace(old,new)+b'\n','core derivation')
    v=types.ModuleType('_fixed_v5_indexed_core');v.__file__=str(ROOT/'tools'/CORE)
    exec(compile(raw[CORE],v.__file__,'exec',dont_inherit=True),v.__dict__)
    b=types.ModuleType('_fixed_stage_bridge');b.__file__=str(ROOT/'tools'/BRIDGE)
    exec(compile(raw[BRIDGE],b.__file__,'exec',dont_inherit=True),b.__dict__)
    m=types.ModuleType('_fixed_operation_g0_v3');m.__file__=str(ROOT/'tools'/G0)
    exec(compile(raw[G0],m.__file__,'exec',dont_inherit=True),m.__dict__)
    require(v.ROOT==b.ROOT==m.ROOT==ROOT and b.PINS[b.STAGE]==PINS[STAGE]
        and b.PINS[b.WORK]==PINS[V4],'source origin')
    return v,b,m

def setup(v,stack):
    W=v.capture();o=W.pinned_official();j=o.load_joint();prev=j.load_prior();prior=prev.fixed_prior();g=prior.load_guard()
    pins=dict(g.PINS,**g.REVIEW_PINS,**prior.NEW,**prev.NEW)
    pins.update(run_product_v2_official=o.NEW['run_product_v2_official'],product_synthetic_custodian_restart_probe_v4=W.RESTART,
        g0_partial_selected_closure_semantics=W.PARTIAL,product_synthetic_lexicon_v3=v.LEX,product_synthetic_fts_snapshot_v4=v.FTS)
    finder=g.install(ROOT,pins);W._FINDER=finder;W._OFFICIAL=o;o._ACTIVE_FINDER=finder;o._JOINT=j;j._ACTIVE_FINDER=finder
    def cleanup():
        j._ACTIVE_FINDER=None;o._ACTIVE_FINDER=None;o._JOINT=None;W._FINDER=None;W._OFFICIAL=None
        for name in finder.sources:
            mod=sys.modules.get(name)
            if getattr(getattr(mod,'__spec__',None),'loader',None) is finder:sys.modules.pop(name)
        sys.meta_path.remove(finder)
    stack.callback(cleanup)
    v.W=W;v.L=W.module('product_synthetic_lexicon_v3');v.TX=W.module('product_synthetic_transaction_v2')
    fts=W.module('product_synthetic_fts_snapshot_v4')
    v.INDEX=stack.enter_context(fts.Snapshot(v.L,v.read_fixed('src/store.rs',v.STORE)))
    return W

def emit(state,**fields):
    print(json.dumps(dict(状態=state,**fields,**FLAGS),ensure_ascii=False,allow_nan=False,sort_keys=True),flush=True)

def stage_review(b,query,dismissed=None):
    with b.Child(b.STAGE,'review') as s:
        s.event('検索待ち');s.send(query)
        old=s.event('既存候補レビュー');existing=b.rows(old)
        require(type(dismissed) is list and len(dismissed)==len(existing) and set(dismissed)=={x['候補ID'] for x in existing},'dismissal census')
        s.send('除外 '+' '.join(dismissed));new=s.event('生成候補閲覧');b.rows(new,True);s.finish(0)
    return dict(existing=existing,generated=new['候補'],components=new['構成語義'],
                semantic=new['意味'],place=new['項構造'],syntax=new['構文']),dismissed

def evidence(v,baseline,dismissed,stage):
    receipt=v.compose_receipt(baseline,dismissed)
    view=v.W.module('product_user_review_view_v2')
    expected=dict(existing=view.rows(v.evidence_rows(baseline)),generated=[view.candidate(c) for c in receipt['candidates']],
        components=[v.L.row(w) for w in baseline['components']],semantic='未確定',place='未確定',syntax='未確定')
    require(canonical(stage)==canonical(expected),'stage display parity')
    return receipt

def preflight(m,operation,request,packet=None,approval=None,*,proof=False):
    req=m.request(operation,request,packet,approval)
    rb=m.canonical(req);rp=m.sha(rb)
    raw=m.build(rb,rp);pin=m.sha(raw);d=m.parse(raw,pin)
    require(d['status']=='BLOCKED' and d['request']==req and d['request_pin']==rp
        and all(d[k] is val for k,val in m.FLAGS.items()) and len(d['gates'])==8
        and d['generation']['selected_wheel_metadata_count']==34
        and d['embedding']['selected_wheel_metadata_count']==25
        and d['embedding']['missing_roots']==['onnxruntime']
        and d['embedding']['unreachable']==[],'new G0 denial binding')
    return (pin,req,d) if proof else pin


# Fixed verifier in a separate process. It independently recomputes source,
# stage, prior admission, packet/approval, G0 and the final service command.
# The supplied digest is a local byte commitment, not an external trust root.
_WITNESS_BOOT=r'''
import hashlib,sys
path,size,blob,pin,expected=sys.argv[1:]
size=int(size)
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and 0<size<=2**20):
    raise SystemExit(2)
raw=sys.stdin.buffer.read(size)
if len(raw)!=size or (hashlib.sha1(b'blob '+str(size).encode()+b'\0'+raw).hexdigest(),
                      hashlib.sha256(raw).hexdigest())!=(blob,pin):
    raise SystemExit(2)
sys.argv=[path,'--bundle-sha256',expected]
globals()['__file__']=path
exec(compile(raw,path,'exec',dont_inherit=True),globals())
'''


def witness(bundle,command_pin,action,revision,manifest_pin):
    raw=canonical(bundle);expected=sha(raw);source=capture(WITNESS)
    require(0<len(raw)<=262144,'witness bundle size')
    proc=subprocess.run([sys.executable,'-I','-B','-S','-c',_WITNESS_BOOT,
        str(ROOT/'tools'/WITNESS),str(len(source)),*PINS[WITNESS],expected],
        input=source+raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=ROOT,timeout=120)
    require(proc.returncode==0 and not proc.stderr and len(proc.stdout)<=4096,'independent witness rejected')
    out=json.loads(proc.stdout.decode('utf8'))
    wanted=dict(scope=WITNESS_SCOPE,status='CONSISTENT_SYNTHETIC_ONLY',bundle_sha256=expected,
        command_sha256=command_pin,operation=action,expected_revision=revision,g0_manifest_sha256=manifest_pin,
        **WITNESS_FLAGS)
    require(proc.stdout==canonical(wanted)+b'\n' or proc.stdout==canonical(wanted)+b'\r\n','witness response')
    require(canonical(out)==canonical(wanted),'witness response binding')
    capture(WITNESS)
    return expected


class Session:
    """Trusted private CLI session with independent process witness; no caller owner."""
    def __init__(self,v,b,m,query):
        self.v=v;self.b=b;self.m=m
        self.baseline=canonical(v.INDEX.resolve(query))
        source=capture(WITNESS);module=types.ModuleType('_fixed_witness_guard')
        module.__file__=str(ROOT/'tools'/WITNESS)
        exec(compile(source,module.__file__,'exec',dont_inherit=True),module.__dict__)
        self.guard=module.stable_guard(v,json.loads(self.baseline))
        self.request=self.guard.request
        self.resolve_old=self.guard.check('resolve',self.request)
        self.resolve_g0=preflight(m,'resolve',self.request)
        self.stage=None;self.receipt=None;self.dismissed=None;self.candidate=None
        self.history=[];self.current=None;self.owner=None;self.pending=None
        self.failed=False;self.closed=False;self.entered=False
        self.stack=ExitStack()
        self.restart=v.W.module('product_synthetic_custodian_restart_probe_v4')
        lease_source=capture(LEASE);lease=types.ModuleType('_fixed_owner_scoped_lease')
        lease.__file__=str(ROOT/'tools'/LEASE)
        exec(compile(lease_source,lease.__file__,'exec',dont_inherit=True),lease.__dict__)
        require(lease.ROOT==ROOT and lease.PINS=={'tools/'+SERVICE:PINS[SERVICE]},'owner lease origin')
        self.lease=lease
        self.verified_owner=lease.ScopedCustodian

    def __enter__(self):
        require(not self.entered and not self.closed,'session reentry');self.entered=True;return self
    def __exit__(self,*exc):
        self.closed=True;self.stack.close()
    def active(self):
        require(self.entered and not self.failed and not self.closed,'closed or uncertain session')
    def review(self,stage,dismissed):
        self.active();require(self.stage is None,'review already bound')
        baseline=json.loads(self.baseline);r=evidence(self.v,baseline,dismissed,stage)
        self.compose_old=self.guard.check('compose',self.request)
        self.compose_g0=preflight(self.m,'compose',self.request)
        self.stage=canonical(stage);self.dismissed=canonical(dismissed);self.receipt=canonical(r)
        return r
    def select(self,word):
        self.active();require(self.receipt is not None and self.candidate is None,'selection state')
        selected=[c for c in json.loads(self.receipt)['candidates'] if c['word']==word]
        require(len(selected)==1,'selected candidate census')
        self.candidate=canonical(selected[0])
        return selected[0]
    def actual_state(self):
        if self.owner is None:return [],None
        v=self.v;c=json.loads(self.candidate);sense='fixture-'+v.L.sha(c['word'].encode('ascii'))[:32]
        h=self.owner.history(sense)
        f=self.owner.lookup(c['word'])
        return h,f
    def unchanged(self):
        h,f=self.actual_state()
        require(canonical(h)==canonical(self.history) and canonical(f)==canonical(self.current),'stale service state')
        return h,f
    def prepare(self,operation,definition):
        self.active();require(self.candidate is not None and self.pending is None and len(self.history)<8,'operation state')
        require((operation=='adopt' and not self.history and self.current is None)
            or (operation in ('edit','revoke') and self.current is not None),'operation transition')
        self.unchanged();op=Operation(self,operation,definition);self.pending=op;return op
    def read(self,operation):
        self.active();require(self.pending is None and self.owner is not None and operation in ('lookup','history'),'read state')
        try:
            self.guard.check(operation,self.request);preflight(self.m,operation,self.request)
            h,f=self.unchanged()
            return self.v.W.public_history(h) if operation=='history' else self.v.W.public_lookup(f)
        except BaseException:
            self.failed=True;raise


class Operation:
    def __init__(self,s,operation,definition):
        self.s=s;v=s.v;self.used=False
        self.stage=s.stage;self.receipt=s.receipt;self.history=canonical(s.history);self.current=canonical(s.current)
        self.packet=v.make_packet(json.loads(s.receipt),json.loads(s.candidate),operation,s.current,definition,s.history)
        self.packet_raw=canonical(self.packet);self.approval=v.Approval(self.packet)
        self.review=canonical(dict(scope=SCOPE,stage_sha256=sha(self.stage),receipt_sha256=sha(self.receipt),
            baseline_sha256=sha(s.baseline),dismissed_sha256=sha(s.dismissed),candidate_sha256=sha(s.candidate),
            packet_sha256=self.approval.pin,operation=operation,expected_revision=self.packet['expected_revision'],
            resolve_g0_manifest_sha256=s.resolve_g0,compose_g0_manifest_sha256=s.compose_g0,
            resolve_prior_denial_sha256=s.resolve_old,compose_prior_denial_sha256=s.compose_old,production_authorized=False))
    def consent(self,answer):
        self.s.active();require(self.s.pending is self and not self.used,'pending operation')
        return self.approval.consent(self.approval.raw,self.approval.pin,answer)
    def execute(self,prepared,answer):
        self.s.active();require(self.s.pending is self and not self.used,'pending operation')
        return self.approval.execute(self.approval.raw,self.approval.pin,*prepared,answer)
    def dispatch(self,receipt,packet,stage,approval,review):
        require(not self.used,'consumed operation');self.used=True
        s=self.s;v=s.v;s.active()
        try:
            require(s.pending is self and canonical(receipt)==self.receipt and canonical(stage)==self.stage
                and canonical(packet)==self.packet_raw and type(approval) is bytes and approval==self.approval.approval
                and type(review) is bytes and review==self.review,'frozen operation evidence')
            require(self.approval.state=='execution_requested','separate execute')
            require(canonical(s.history)==self.history and canonical(s.current)==self.current,'stale operation revision')
            for n in PINS:capture(n)
            baseline=json.loads(s.baseline);dismissed=json.loads(s.dismissed)
            current,_=stage_review(s.b,baseline['query'],dismissed)
            require(canonical(current)==self.stage and canonical(evidence(v,baseline,dismissed,current))==self.receipt,'stale stage/receipt')
            h,f=s.unchanged()
            raw,pin=self.approval.command(receipt,f,h,s.guard,s.request)
            command=v.TX.command_check(raw,pin);action=packet['operation']
            require(command['action']==action and command['expected_revision']==len(h)==packet['expected_revision']
                and command['word']==packet['candidate']['word'] and command['sense_id']==packet['sense_id']
                and command['nonce']==packet['nonce'] and command['selected_candidate_sha256']==sha(s.candidate)
                and command['packet_sha256']==self.approval.pin and command['approval_sha256']==v.TX.sha(approval),'prior command binding')
            # The exact new operation-specific G0 denial is part of the
            # command actually delivered to the custodian, not a permit.
            g0,g0_request,g0_manifest=preflight(s.m,action,s.request,command['packet_sha256'],command['approval_sha256'],proof=True)
            command['runtime_input_binding_sha256']=sha(canonical(dict(scope=SCOPE,v4_binding=command['runtime_input_binding_sha256'],
                review_sha256=sha(review),operation=action,g0_manifest_sha256=g0,
                packet_sha256=command['packet_sha256'],approval_sha256=command['approval_sha256'])))
            command['action_sha256']=sha(canonical(dict(scope=SCOPE,action=action,receipt_sha256=sha(self.receipt),
                runtime_binding=command['runtime_input_binding_sha256'],prior_action_sha256=command['action_sha256'])))
            raw=v.TX.canonical(command);pin=v.TX.sha(raw);v.TX.command_check(raw,pin)
            require(canonical(v.checked_baseline(baseline))==s.baseline,'precommit baseline')
            for n in PINS:capture(n)
            # Recompute evidence in an independent fixed process before any
            # mutation service invocation. The witness cannot open that DB.
            bundle=dict(scope=WITNESS_SCOPE,receipt=receipt,stage=stage,packet=packet,
                approval=json.loads(approval),review=json.loads(review),history=h,current=f,
                g0_request=g0_request,g0_manifest=g0_manifest,command=command)
            proof_pin=witness(bundle,pin,action,command['expected_revision'],g0)
            for n in PINS:capture(n)
            s.unchanged()
            # No DB creation before complete review, consent, execution
            # request and both denied preflights. Owner persists across ops.
            if s.owner is None:s.owner=s.stack.enter_context(s.verified_owner())
            s.unchanged()
            ticket=s.owner.issue(canonical(bundle),proof_pin,pin)
            for n in PINS:capture(n)
            leased=s.owner.apply(ticket)
            require(leased['scope']==s.lease.SCOPE and leased['lease_consumed'] is True
                and leased['proof_sha256']==proof_pin and leased['command_sha256']==pin
                and all(leased[k] is val for k,val in s.lease.FLAGS.items()),'owner lease response')
            service=v.W.checked_service(leased['result'],s.restart)
            require(service['service_witness_verified'] is True and service['witness_bundle_sha256']==proof_pin
                and service['witness_command_sha256']==pin,'service proof response')
            out=service['result']
            history,found=s.actual_state();rev=len(h)+1
            require(out['synthetic_transaction_committed'] is True and type(out['revision']) is int and out['revision']==rev
                and canonical(history)==canonical(out['history']) and canonical(found)==canonical(out['lookup'])
                and len(history)==rev and canonical(history[:-1])==canonical(h) and history[-1]['command_sha256']==pin
                and history[-1]['action']==v.TX.ACTIONS[action] and history[-1]['definition']==packet['new_definition']
                and (found is None)==(action=='revoke'),'transaction readback')
            if found is not None:
                require(found['revision']==rev and found['word']==command['word'] and found['sense_id']==command['sense_id']
                    and found['definition']==packet['new_definition'] and found['selected_candidate_sha256']==sha(s.candidate),'lookup binding')
            s.history=history;s.current=found;s.pending=None
            return dict(履歴=v.W.public_history(history),完全一致=v.W.public_lookup(found),版=rev,
                操作=action,G0事前判定='BLOCKED',service_witness_verified=True,owner_scoped_lease_consumed=True)
        except BaseException:
            # Ambiguous commit/ACK loss is NOT claimed rolled back. Do not
            # reattempt or continue in this session on any failed dispatch.
            s.failed=True;raise


def initial_review(s):
    v,b=s.v,s.b;baseline=json.loads(s.baseline);query=baseline['query']
    view=v.W.module('product_user_review_view_v2');expected=view.rows(v.evidence_rows(baseline)) if baseline['existing'] else []
    initial='既存語優先' if baseline['exact'] else '未対応' if not baseline['components'] or not expected else '既存候補レビュー'
    with b.Child(b.STAGE,'review') as child:
        child.event('検索待ち');child.send(query);old=child.event(initial)
        existing=b.rows(old,allow_empty=initial=='未対応')
        require(canonical(existing)==canonical(expected),'ordered existing stage parity')
        if initial!='既存候補レビュー':
            child.finish(0 if initial=='既存語優先' else 2);emit(initial,候補=existing,生成=False)
            return 0 if initial=='既存語優先' else 2
        emit(initial,候補=existing,案内='既存 s番号、全件「除外 s番号 ...」、拒否')
        answer=b.line()
        if answer=='拒否':return 2
        if answer.startswith('既存 '):
            chosen=[x for x in existing if answer=='既存 '+x['候補ID']];require(len(chosen)==1,'existing choice')
            child.send(answer);chosen_stage=child.event('既存語選択')
            require(chosen_stage['生成'] is False and canonical(chosen_stage['候補'])==canonical(chosen),'existing selection parity')
            child.finish(0);emit('既存語選択',候補=chosen,生成=False);return 0
        parts=answer.split(' ');dismissed=parts[1:]
        require(parts[0]=='除外' and len(dismissed)==len(existing) and set(dismissed)=={x['候補ID'] for x in existing},'dismissal census')
        child.send(answer);new=child.event('生成候補閲覧');b.rows(new,True);child.finish(0)
        stage=dict(existing=existing,generated=new['候補'],components=new['構成語義'],
                   semantic=new['意味'],place=new['項構造'],syntax=new['構文'])
    s.review(stage,dismissed)
    emit('表示一致',候補=stage['generated'],構成語義=stage['components'],意味=stage['semantic'],
         項構造=stage['place'],構文=stage['syntax'],案内='選択 語 または 拒否')
    answer=b.line();require(answer.startswith('選択 '),'selection')
    s.select(answer[3:]);return None


def run():
    require(__name__=='__main__','fixed CLI only')
    v,b,m=load()
    with ExitStack() as stack:
        W=setup(v,stack);sys.addaudithook(W.offline)
        emit('検索待ち',案内='固定公開合成語彙。実辞書・実モデル・本番DBは利用しません。')
        query=b.line();require(len(query)<=160,'query limit')
        with Session(v,b,m,query) as s:
            emit('本番実行前検証',本番='拒否',未受入G0=8,不足固定依存=['onnxruntime'],既知埋め込み候補数=25)
            end=initial_review(s)
            if end is not None:return end
            action='adopt';definition=query;word=json.loads(s.candidate)['word']
            for step in range(8):
                op=s.prepare(action,definition);packet=op.packet
                emit('同意待ち',操作=action,語=word,旧語義=packet['prior_definition'],新語義=definition,版=packet['expected_revision'])
                prepared=op.consent(b.line())
                if prepared is None:emit('拒否',合成完了件数=len(s.history));return 2
                emit('承認準備済み',操作=action,案内='本人認証・本番許可なし。専用合成DBのみ「実行」または「拒否」')
                if not op.execute(prepared,b.line()):emit('拒否',合成完了件数=len(s.history));return 2
                result=op.dispatch(json.loads(s.receipt),packet,json.loads(s.stage),prepared[0],op.review)
                emit('合成操作完了',**result)
                for _ in range(12):
                    emit('操作選択',案内='履歴、検索 '+word+'、終了'+('、編集 新語義、取消' if s.current is not None else ''))
                    answer=b.line()
                    if answer=='終了':emit('終了',合成完了件数=len(s.history));return 0
                    if answer=='履歴':emit('履歴',履歴=s.read('history'));continue
                    if answer=='検索 '+word:emit('完全一致検索',結果=s.read('lookup'));continue
                    require(s.current is not None and step<7,'revoked or operation budget')
                    if answer=='取消':action='revoke';definition=s.current['definition'];break
                    require(answer.startswith('編集 '),'operation command');action='edit';definition=v.L.text(answer[3:],512);break
                else:raise ValueError('read budget')
            raise ValueError('operation budget')

def main():
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument('mode',choices=('review-adopt','recover'));a=p.parse_args()
    try:
        sys.stdout.reconfigure(encoding='utf8',errors='strict')
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated')
        expected=ROOT/'tools'/NAME
        require(__name__=='__main__' and Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'entry')
        for p in (*reversed(expected.parents),expected):
            st=p.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        if a.mode=='recover':emit('復旧拒否',db_opened=False,new_db_created=False);return 2
        return run()
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,queue.Empty,subprocess.TimeoutExpired):
        emit('拒否',案内='処理結果が不明な場合も再実行せず、専用セッションを終了します。');return 2
if __name__=='__main__':sys.exit(main())


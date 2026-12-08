"""Versioned indexed public synthetic lexical workbench; never production authorization.

Actual fixed FTS5 snapshot retrieval, composition and disposable SQLite, no real dictionary/model. The
previous official dual-role admission is a denial-only candidate-profile check,
NOT authentication of this new receipt or actual model use. New lexical receipt
and per-operation command bindings have their own scope and never masquerade as
historical v2 adoption packets. Use a trusted interpreter and launcher.
"""
import sys
if __name__!='__main__':raise ImportError('use the fixed lexical CLI')
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import types
import unittest

ROOT=Path(__file__).resolve().parents[1]
PRIOR=('ac51e97b7f542f122dc32969b3d9a5db27f36a50','10880be73f162bc3ab90f9d059e41ca0a532e33ef04cd64c410a19af84ad420b')
LEX=('4ad14b2fd2b83168fcbbb092e794a6d8bb4a0bee','486caaea114a73e67fec67accc5a9a62f115085c7107f94c9c3168fefd179799')
MORPH=('decec385c4c86ccbc52792fda3e3d510ae2af99b','81d2fdcfbb24d4ff518922a6c396813d86b9ffc21df2cd32fe812da26f6e3bc6')
FTS=('93fb7b78f898b92c32a4e97a602e0461fedda252','dfabaa1f9d3a14b9b8e4576acc7cd33a85ad86ce551d5033d3cbea1358583fc7')
STORE=('53a26e3c0c6725d5ef09c6fe3ccf8c6e227e7237','29b11cf2585996c270c262d37ce31b7cb076516b62f09131f4392939b86c0850')
TEST=('09090a04a1017d5e351764ebae8c24f9d001d168','73aa27cdd22f0f90139200a9f17ea4d720f05e128719c64733a8ff21bcfa78e2')
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    user_identity_authenticated=False,actual_morphology_verified=False,actual_runtime_use_verified=False,
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0,
    historical_v2_receipt_authenticated=False,global_execution_enforcement=False,redistribution_authorized=False,
    actual_dictionary_used=False,actual_native_search_verified=False,dictionary_rights_verified=False,prior_v3_receipt_authenticated=False)
SCOPE='public synthetic indexed lexical operation v4; no production authority'
W=None;L=None;TX=None;INDEX=None


def require(ok,reason):
    if not ok:raise ValueError(reason)


def read_fixed(relative,pin):
    path=ROOT/relative
    for part in (*reversed(path.parents),path):
        st=part.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    before=path.lstat();require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=2**20 and path.resolve()==path,'source type')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,'st_file_attributes',0))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());require(identity(a)==identity(before) and a.st_nlink==1,'source changed')
        raw=f.read(2**20+1);after=os.fstat(f.fileno());require(identity(after)==identity(a) and after.st_ctime_ns==a.st_ctime_ns and after.st_nlink==1 and len(raw)==a.st_size,'source changed')
    final=path.lstat();require(identity(final)==identity(before) and final.st_ctime_ns==before.st_ctime_ns and final.st_nlink==1,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==pin,'source pin')
    return raw


def capture():
    raw=read_fixed('tools/run_product_v2_synthetic_workflow.py',PRIOR)
    read_fixed('tools/product_synthetic_lexicon_v3.py',LEX);read_fixed('src/morph.rs',MORPH)
    read_fixed('tools/product_synthetic_fts_snapshot_v4.py',FTS);read_fixed('src/store.rs',STORE)
    w=types.ModuleType('_fixed_lexical_prior');w.__file__=str(ROOT/'tools/run_product_v2_synthetic_workflow.py')
    exec(compile(raw,w.__file__,'exec',dont_inherit=True),w.__dict__);require(w.ROOT==ROOT,'prior root')
    return w


def emit(state,**fields):print(json.dumps(dict(状態=state,**fields,**FLAGS),ensure_ascii=False,allow_nan=False,sort_keys=True),flush=True)


def line():return L.text(W.line(),512)


def fixed_inputs():
    r=W.module('product_runtime_admission_v2');f=W.module('test_product_runtime_admission_v2')
    q=f.fixture_inputs();companion=W.companion_bundle(r,f.fixture_inputs('bekko/a8m'))
    return q,companion


def denial_commitment(out,packed,primary,companion,g0,residual,documents,request):
    """Bind exact individual blocked gates to the actual candidate diagnostic.

    No returned value is an authorization token. The old source is unchanged.
    """
    r=W.module('product_runtime_admission_v2');p=W.module('g0_partial_selected_closure_semantics')
    action=r.pinned_doc(packed['action_bytes'],packed['action_sha256'],65536)
    require(action['operation']=='resolve' and action['request_sha256']==request,'diagnostic request')
    joint=out['joint_binding'];official=out['official_binding'];partial=out['partial_metadata']
    require(out['status']=='BLOCKED' and out['operation']=='resolve' and out['gold_set_count']==0
        and all(out[k] is False for k in W._OFFICIAL.FLAGS) and all(out[k] is False for k in W._OFFICIAL._JOINT.FLAGS)
        and out['prepared_approval_metadata_consistent'] is False
        and out['legacy_direct_execution_remains_reachable'] is True,'denial authority')
    envelope=r.sha(W.joint_envelope('resolve',primary,companion))
    require(joint['operation']=='resolve' and joint['evidence_kind']=='synthetic'
        and joint['action_sha256']==packed['action_sha256'] and joint['envelope_sha256']==envelope
        and joint['generation_bundle_sha256']==r.sha(primary) and joint['embedding_bundle_sha256']==r.sha(companion)
        and out['joint_binding_sha256']==r.sha(r.canonical(joint))
        and official['operation']=='resolve' and official['envelope_sha256']==envelope
        and official['joint_binding_sha256']==out['joint_binding_sha256']
        and out['official_binding_sha256']==r.sha(r.canonical(official)),'diagnostic envelope binding')
    secondary=r.bundle_args(companion,r.sha(companion))
    require(partial['status']=='PARTIAL_METADATA_ONLY' and partial['profile']=='bekko_embedding'
        and partial['evidence_kind']=='synthetic' and all(partial[k] is False for k in p.FLAGS)
        and partial['receipt_sha256']==secondary['receipt_sha256'] and partial['target_sha256']==secondary['target_sha256']
        and partial['missing_fixed_roots']==['onnxruntime'] and partial['missing_selected_roots']==['onnxruntime','psutil']
        and partial['selected_nodes']==34 and partial['marker_checks']==706
        and partial['active_version_checks']==43 and partial['inactive_version_not_evaluated']==663
        and len(partial['reachable_supplied_nodes'])==24 and len(partial['unreachable_supplied_nodes'])==10
        and len(set(partial['reachable_supplied_nodes']+partial['unreachable_supplied_nodes']))==34,'partial denial binding')
    require(residual['status']=='BLOCKED' and set(residual['gates'])==set(r.GATES)
        and len(r.GATES)==out['gates_blocked']==8 and len(documents)==14
        and documents[r.RESIDUAL]==r.RESIDUAL_SHA and all(TX.pin(v) for v in documents.values()),'G0 census')
    require(g0['formal_g0_accepted'] is False and g0['archive_execution_redistribution']=='0/35'
        and g0['formal_independent_crypto']==0 and g0['formal_performance_measurements']==0
        and g0['python_wheel_candidates']==35,'G0 rights and measurement')
    gates={}
    for name,reason in sorted(r.GATES.items()):
        gate=residual['gates'][name]
        require(gate['status']=='blocked' and type(gate['remaining']) is list and gate['remaining']
            and all(type(x) is str and x for x in gate['remaining']),'individual G0 gate')
        gates[name]=dict(status='blocked',reason=reason,evidence=gate)
    require(gates['wheel_rights_and_provenance']['evidence']['acceptance']==dict(
        archive_notice_audit='0/35',execution_permission='0/35',redistribution_permission='0/35'),'wheel rights')
    return L.sha(L.canonical(dict(scope=SCOPE,actual_model_used=False,request_sha256=request,
        official_binding_sha256=out['official_binding_sha256'],partial=partial,g0=g0,
        documents=documents,gates=gates,production_authorized=False)))


def checked_baseline(baseline):
    require(type(baseline) is dict and type(baseline.get('query')) is str,'indexed baseline')
    fresh=INDEX.resolve(baseline['query'])
    require(L.canonical(fresh)==L.canonical(baseline),'fresh indexed baseline')
    return fresh


class Boundary:
    def __init__(self,baseline):
        self.baseline=L.canonical(checked_baseline(baseline))
        self.request=L.sha(self.baseline)
        self.query=baseline['query']
        self.snapshot=baseline['snapshot_sha256'];self.manifest=baseline['manifest_sha256']
        self.q,self.companion=fixed_inputs()

    def check(self,op,request,packet=None,approval=None):
        require(op in ('resolve','compose','adopt','edit','revoke','lookup','history'),'operation')
        mutation=op in ('adopt','edit','revoke')
        require(TX.pin(request) and request==self.request and ((TX.pin(packet) and TX.pin(approval)) if mutation else (packet is None and approval is None)),'operation binding')
        require(L.canonical(INDEX.resolve(self.query))==self.baseline,'indexed operation freshness')
        read_fixed('tools/run_product_v2_synthetic_workflow.py',PRIOR);read_fixed('tools/product_synthetic_lexicon_v3.py',LEX);read_fixed('src/morph.rs',MORPH)
        read_fixed('tools/product_synthetic_fts_snapshot_v4.py',FTS);read_fixed('src/store.rs',STORE)
        W.read_guard()
        prior=W.module('test_product_v2_execution_boundary');route=W.module('test_product_v2_route_gate')
        # The frozen joint evaluator permits only its old historical prepared
        # mutation schema. Use actual candidate-only resolve denial and bind
        # the NEW lexical operation separately; never fabricate v2 trust docs.
        action=dict(prior.prospective(self.q),request_sha256=request)
        packed=route.pack(action,self.q);primary=route.bundle(packed)
        out=W.assess_official('resolve',primary,self.companion)
        require(out['official_binding']['operation']=='resolve' and out['official_binding']['envelope_sha256'] and out['gates_blocked']==8,'official diagnostic')
        partial=out['partial_metadata']
        require(partial['missing_selected_roots']==['onnxruntime','psutil'] and partial['complete_closure_metadata_consistent'] is False,'partial closure')
        r=W.module('product_runtime_admission_v2');g0,residual,_,documents=r.fixed_g0()
        denial=denial_commitment(out,packed,primary,self.companion,g0,residual,documents,request)
        # This is a commitment to the actual denied candidate diagnostic,
        # operation and local evidence, not an execution capability.
        require(L.canonical(INDEX.resolve(self.query))==self.baseline,'indexed operation postcheck')
        return L.sha(L.canonical(dict(scope=SCOPE,operation=op,request_sha256=request,
            packet_sha256=packet,approval_sha256=approval,fixture_sha256=L.fixture_digest(),
            official_binding_sha256=out['official_binding_sha256'],partial_receipt_sha256=partial['receipt_sha256'],
            denied_g0_commitment_sha256=denial,snapshot_sha256=self.snapshot,manifest_sha256=self.manifest,
            fts_source_sha256=FTS[1],store_contract_sha256=STORE[1],production_authorized=False)))


def evidence_rows(baseline):
    checked_baseline(baseline)
    rows=baseline['existing'];provenance=baseline['provenance']
    require(len(rows)==len(provenance),'indexed provenance census')
    result=[]
    for i,(row,ev) in enumerate(zip(rows,provenance)):
        require(ev==dict(source_id=row['source_id'],sense_id=row['sense_id'],
            row_sha256=L.sha(L.canonical(row)),manifest_sha256=baseline['manifest_sha256']),'hit provenance')
        result.append(dict(candidate_id='s'+str(i),row=row,definition_evidence=[ev],approval=False,manifests=[]))
    return result


def compose_receipt(baseline,dismissed):
    fresh=checked_baseline(baseline);require(not fresh['exact'] and fresh['components'],'fresh indexed nonexact baseline')
    policy=W.module('product_user_query_dismissal_v2');rows=evidence_rows(baseline)
    roots=[dict(id='r'+str(i),row=L.row(w)) for i,w in enumerate(baseline['components'])]
    request=dict(query=baseline['query'],existing=[dict(id=x['candidate_id'],row=x['row']) for x in rows],roots=roots)
    request_sha=L.sha(L.canonical(dict(scope=SCOPE,fixture_sha256=L.fixture_digest(),request=request,indexed_baseline_sha256=L.sha(L.canonical(baseline)))))
    base=dict(request=request,request_sha256=request_sha,index_status='validated_index',result=dict(outcome='ambiguous',
        model_status='not_requested',approval_status='unapproved',new_candidates=[],existing_candidates=rows,
        semantic_status='unknown',place_status='unknown',syntax_status='unknown'))
    raw=policy.canonical(base);evidence_sha=L.sha(L.canonical(dict(scope=SCOPE,baseline_sha256=L.sha(raw))))
    sel=dict(scope=policy.SCOPE,request_sha256=request_sha,baseline_evidence_sha256=evidence_sha,
        baseline_request_sha256=request_sha,baseline_stdout_sha256=L.sha(raw),mode='compose',
        dismissed_existing_ids=dismissed,ids=[x['id'] for x in roots],relation='構成順のみ、関係未検証',definition=baseline['query'])
    selection=policy.canonical(sel)
    # Actual prior pure dismissal validator reused on new synthetic baseline.
    checked=policy.prepare(selection,reviewed_baseline_raw=raw,fresh_baseline_raw=policy.canonical(base),
        request_sha256=request_sha,baseline_evidence_sha256=evidence_sha,selection_sha256=L.sha(selection))
    require(checked['adoption_eligible'] is False and checked['approval_status']=='unapproved','dismissal authority')
    candidates=[c for c in L.generate(baseline['components']) if c['word'] not in L.WORDS];require(candidates,'no unambiguous new synthetic candidate')
    return dict(scope=SCOPE,baseline=baseline,dismissed=list(dismissed),dismissal=checked,candidates=candidates,
        historical_v2_receipt_authenticated=False,prior_v3_receipt_authenticated=False,semantic_status='unknown',place_status='unknown',syntax_status='unknown')


class Approval:
    """Single-use local interaction; never a person authenticator or permit."""
    def __init__(self,packet):
        self.raw=TX.canonical(packet);self.pin=TX.sha(self.raw);self.state='reviewed';self.approval=None

    def consent(self,raw,pin,answer):
        require(self.state=='reviewed' and raw==self.raw and pin==self.pin and TX.read_document(raw,pin),'reviewed packet')
        require(answer in ('承認','拒否'),'consent answer')
        if answer=='拒否':self.state='refused';return None
        self.approval=TX.canonical(dict(scope=SCOPE,packet_sha256=self.pin,consent=True,
            identity_authenticated=False,operational_authorization=False));self.state='approval_prepared'
        return self.approval,TX.sha(self.approval)

    def execute(self,raw,pin,approval,approval_pin,answer):
        require(self.state=='approval_prepared' and raw==self.raw and pin==self.pin and approval==self.approval
            and TX.sha(approval)==approval_pin,'prepared approval binding')
        require(answer in ('実行','拒否'),'execution answer')
        self.state='execution_requested' if answer=='実行' else 'refused'
        return answer=='実行'

    def command(self,receipt,current,history,guard,request):
        require(self.state=='execution_requested' and type(guard) is Boundary,'no separate execution request')
        # Consume before validation/dispatch; any failure requires new review.
        self.state='consumed';packet=TX.read_document(self.raw,self.pin)
        expected=make_packet(receipt,packet['candidate'],packet['operation'],current,packet['new_definition'],history,nonce=packet['nonce'])
        require(TX.canonical(expected)==self.raw and request==L.sha(L.canonical(receipt['baseline'])),'fresh operation packet')
        ap=TX.sha(self.approval);binding=guard.check(packet['operation'],request,self.pin,ap)
        return _command(packet,self.approval,receipt,binding)


def make_packet(receipt,candidate,operation,current,new_definition,history,*,nonce=None):
    require(L.canonical(receipt)==L.canonical(compose_receipt(receipt['baseline'],receipt['dismissed'])),'indexed receipt recomputation')
    L.validate_candidate(candidate,receipt['baseline']['components'])
    word=candidate['word'];sense='fixture-'+L.sha(word.encode('ascii'))[:32]
    require(operation in ('adopt','edit','revoke'),'operation')
    require(type(history) is list and len(history)<256,'history budget')
    selected=L.sha(L.canonical(candidate));old=None if current is None else current['definition'];revision=len(history)
    if operation=='adopt':require(current is None and not history,'adopt prior')
    else:
        require(current is not None and history and current['sense_id']==sense and current['word']==word and current['revision']==revision
            and current['selected_candidate_sha256']==selected and history[-1]['definition']==old,'current binding')
    L.text(new_definition,512)
    require((new_definition==old)==(operation=='revoke'),'definition transition')
    nonce=secrets.token_hex(32) if nonce is None else nonce;require(TX.pin(nonce),'nonce')
    return dict(schema=1,scope=SCOPE,operation=operation,nonce=nonce,receipt_sha256=L.sha(L.canonical(receipt)),
        candidate=candidate,sense_id=sense,expected_revision=revision,prior_definition=old,new_definition=new_definition,
        history_sha256=L.sha(L.canonical(history)),fixture_sha256=L.fixture_digest(),
        indexed_baseline_sha256=L.sha(L.canonical(receipt['baseline'])),
        snapshot_sha256=receipt['baseline']['snapshot_sha256'],manifest_sha256=receipt['baseline']['manifest_sha256'],
        production_authorized=False)


def _command(packet,approval,receipt,binding):
    require(packet['receipt_sha256']==L.sha(L.canonical(receipt)) and packet['scope']==SCOPE and packet['production_authorized'] is False,'operation packet')
    fresh=checked_baseline(receipt['baseline'])
    require(packet['indexed_baseline_sha256']==L.sha(L.canonical(fresh)) and packet['snapshot_sha256']==fresh['snapshot_sha256']
        and packet['manifest_sha256']==fresh['manifest_sha256'],'indexed packet binding')
    require(packet['fixture_sha256']==L.fixture_digest() and L.validate_candidate(packet['candidate'],fresh['components']),'candidate binding')
    raw=TX.canonical(packet);pp=TX.sha(raw);ap=TX.sha(approval)
    require(TX.read_document(approval,ap)==dict(scope=SCOPE,packet_sha256=pp,consent=True,identity_authenticated=False,operational_authorization=False),'approval document')
    word=packet['candidate']['word'];definition=packet['new_definition']
    c=dict(schema=1,scope=TX.COMMAND_SCOPE,evidence_kind='synthetic',sense_id=packet['sense_id'],action=packet['operation'],
        expected_revision=packet['expected_revision'],word=word,definition=definition,expected_current_definition=packet['prior_definition'],
        nonce=packet['nonce'],approval_sha256=ap,packet_sha256=pp,candidate_sha256=TX.candidate_digest(word,definition),
        selected_candidate_sha256=L.sha(L.canonical(packet['candidate'])),runtime_input_binding_sha256=binding,
        action_sha256=L.sha(L.canonical(dict(scope=SCOPE,packet_sha256=pp,approval_sha256=ap,admission_sha256=binding,receipt_sha256=packet['receipt_sha256']))))
    raw=TX.canonical(c);pin=TX.sha(raw);TX.command_check(raw,pin);return raw,pin


def run():
    review=W.module('product_user_review_view_v2');restart=W.module('product_synthetic_custodian_restart_probe_v4')
    emit('検索待ち',案内='固定公開合成8語のFTS5/BM25検索。実辞書・実モデル・本番DBは利用しません。',例=['美しい','美しい論理','論理の言語の集団'])
    baseline=INDEX.resolve(line());request=L.sha(L.canonical(baseline));guard=Boundary(baseline);guard.check('resolve',request)
    emit('本番実行前検証',本番='拒否',未受入G0=8,案内='Qwen/Bekko候補経路は未受入。以下はモデルを使用しない独立した合成経路です。')
    rows=evidence_rows(baseline);display=review.rows(rows) if rows else []
    if baseline['exact']:emit('既存語優先',候補=display,生成=False);return 0
    if not baseline['components'] or not rows:
        emit('未対応',候補=display,案内='未知・曖昧な入力を補完して生成しません。');return 2
    emit('既存候補レビュー',候補=display,案内='「既存 s番号」または全件「除外 s番号 ...」、中止「拒否」')
    answer=line()
    if answer=='拒否':emit('拒否');return 2
    if answer.startswith('既存 '):
        chosen=[d for d in display if answer=='既存 '+d['候補ID']];require(len(chosen)==1,'existing choice');emit('既存語選択',候補=chosen,生成=False);return 0
    tokens=answer.split(' ');require(tokens[0]=='除外','dismissal command');receipt=compose_receipt(baseline,tokens[1:]);guard.check('compose',request)
    emit('生成候補レビュー',候補=[review.candidate(c) for c in receipt['candidates']],構成語義=[L.row(w) for w in baseline['components']],
        意味='未確定',項構造='未確定',構文='未確定',案内='合成辞書内の逆分解一致のみ。「選択 語」または「拒否」')
    answer=line()
    if answer=='拒否':emit('拒否');return 2
    selected=[c for c in receipt['candidates'] if answer=='選択 '+c['word']];require(len(selected)==1,'generated selection');candidate=selected[0]
    op='adopt';definition=baseline['query'];current=None;history=[];owner=None
    with ExitStack() as stack:
        for _ in range(16):
            packet=make_packet(receipt,candidate,op,current,definition,history);a=Approval(packet)
            emit('同意待ち',操作=op,語=candidate['word'],旧語義=packet['prior_definition'],新語義=definition,版=packet['expected_revision'],案内='「承認」または「拒否」')
            prepared=a.consent(a.raw,a.pin,line())
            if prepared is None:emit('拒否',合成完了件数=len(history));return 2
            emit('承認準備済み',操作=op,案内='本人認証・本番許可なし。専用合成DBのみ「実行」または「拒否」')
            if not a.execute(a.raw,a.pin,*prepared,line()):emit('拒否',合成完了件数=len(history));return 2
            # Recompute selected receipt and operation state immediately before
            # dispatch. Prior state remains service-checked in BEGIN IMMEDIATE.
            require(L.canonical(receipt)==L.canonical(compose_receipt(baseline,receipt['dismissed'])),'stale indexed receipt')
            raw,pin=a.command(receipt,current,history,guard,request)
            emit('合成実行指示確認',操作=op,本番認可='拒否',案内='操作別の合成コマンドを専用サービスに限定して適用します。')
            if owner is None:owner=stack.enter_context(restart.FixtureCustodian())
            out=W.checked_service(owner.apply(raw,pin),restart)['result']
            require(out['synthetic_transaction_committed'] is True and out['revision']==len(history)+1,'transaction revision')
            h=W.checked_service(owner.history(packet['sense_id']),restart)['result'];found=W.checked_service(owner.lookup(candidate['word']),restart)['result']
            require(h==out['history'] and found==out['lookup'] and h[:-1]==history and h[-1]['command_sha256']==pin and (found is None)==(op=='revoke'),'transaction readback')
            history=h;current=found
            emit('合成操作完了',操作=op,版=len(history),履歴=W.public_history(history),完全一致=W.public_lookup(current))
            for _ in range(32):
                emit('操作選択',案内='「履歴」「検索 '+candidate['word']+'」「終了」'+('「編集 新語義」「取消」' if current is not None else ''))
                answer=line()
                if answer=='終了':emit('終了',合成完了件数=len(history));return 0
                if answer=='履歴':
                    guard.check('history',request);h=W.checked_service(owner.history(packet['sense_id']),restart)['result'];require(h==history,'history changed');emit('履歴',履歴=W.public_history(h));continue
                if answer=='検索 '+candidate['word']:
                    guard.check('lookup',request);f=W.checked_service(owner.lookup(candidate['word']),restart)['result'];require(f==current,'lookup changed');emit('完全一致検索',結果=W.public_lookup(f));continue
                require(current is not None,'revoked sense')
                if answer=='取消':op='revoke';definition=current['definition'];break
                require(answer.startswith('編集 '),'operation command');op='edit';definition=L.text(answer[3:],512);break
            else:raise ValueError('read budget')
        raise ValueError('operation budget')


def main():
    global W,L,TX,INDEX
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False);parser.add_argument('mode',choices=('synthetic-demo','self-test','recover'));args=parser.parse_args()
    try:
        sys.stdin.reconfigure(encoding='utf8',errors='strict');sys.stdout.reconfigure(encoding='utf8',errors='strict')
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'use python -I -B -S')
        expected=ROOT/'tools/run_product_synthetic_indexed_workflow_v4.py'
        require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'fixed launcher path')
        for part in (*reversed(expected.parents),expected):
            st=part.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'launcher link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'launcher type')
        # No independent durable trust root exists. Do not parse a supplied
        # capability, locate/open a DB, or silently create a new session.
        # The old custodian's memory is deliberately not reconstructible here.
        if args.mode=='recover':
            emit('復旧拒否',案内='custodian消失後は独立した永続信頼基盤がありません。DBを開かず新規作成もしません。',
                custodian_loss_recovery_verified=False,db_opened=False,new_db_created=False);return 2
        W=capture();o=W.pinned_official();j=o.load_joint();prev=j.load_prior();prior=prev.fixed_prior();g=prior.load_guard()
        pins=dict(g.PINS,**g.REVIEW_PINS,**prior.NEW,**prev.NEW)
        pins.update(run_product_v2_official=o.NEW['run_product_v2_official'],product_synthetic_custodian_restart_probe_v4=W.RESTART,
            g0_partial_selected_closure_semantics=W.PARTIAL,product_synthetic_lexicon_v3=LEX,product_synthetic_fts_snapshot_v4=FTS)
        if args.mode=='self-test':pins['test_product_synthetic_indexed_workflow_v4']=TEST
        finder=g.install(ROOT,pins);W._FINDER=finder;W._OFFICIAL=o;o._ACTIVE_FINDER=finder;o._JOINT=j;j._ACTIVE_FINDER=finder
        try:
            L=W.module('product_synthetic_lexicon_v3');TX=W.module('product_synthetic_transaction_v2')
            fts=W.module('product_synthetic_fts_snapshot_v4')
            if args.mode!='self-test':sys.addaudithook(W.offline)
            try:
                with fts.Snapshot(L,read_fixed('src/store.rs',STORE)) as index:
                    INDEX=index
                    if args.mode=='self-test':
                        return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(W.module('test_product_synthetic_indexed_workflow_v4'))).wasSuccessful() else 1
                    return run()
            except fts.sqlite3.Error as exc:
                raise ValueError('indexed fixture unavailable or inconsistent') from exc
            finally:
                INDEX=None
        finally:
            j._ACTIVE_FINDER=None;o._ACTIVE_FINDER=None;o._JOINT=None;W._FINDER=None;W._OFFICIAL=None;sys.meta_path.remove(finder)
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,AttributeError,RecursionError,UnicodeError,OverflowError):
        emit('拒否',案内='入力または実行前条件が不正。以降の操作を行わず専用合成DBを破棄します。');return 2


if __name__=='__main__':sys.exit(main())

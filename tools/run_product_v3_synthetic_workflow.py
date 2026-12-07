"""Japanese, offline, fixed PUBLIC SYNTHETIC ONLY v3 workflow.

Historical fixture construction uses simulated captures; the new service DB
is distinct and every mutation requires new interactive consent and execute.
No real morphology, free-query inference, identity, or production authority.
"""
import argparse
import base64
from contextlib import ExitStack, redirect_stdout
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
OFFICIAL=('41382ed5d719c4a922fdba68826fed3635b06be3','525a2b29062aca60ec151dbbc26f27a508b6aaf021151cfb150e14cd3529d7b4')
RESTART=('610079cdfe5615028eeef4d7ca75c2307a52a5b3','ded6a133313ed959ca6ce0fcd6f9223b96059a5a8c6cdb21cbcbc76fa5bd0de3')
PARTIAL=('e50b595ac5019295ffd2ba46d3f1cbd1e2a21a43','61b8b1945a73963123272d9fd5cd044963b033fd10bce0745129f743e4796674')
TEST=('9f5717a98168b38f293f7030d4237b268b7497d5','0a17691475c8127fe308aa299482b53148f777415224674625b8c5bfebdbd658')
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
           user_identity_authenticated=False,actual_morphology_verified=False,actual_runtime_use_verified=False,
           formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
_OFFICIAL=None
_FINDER=None


def require(ok,reason):
    if not ok:raise ValueError(reason)


def pinned_official():
    path=ROOT/'tools/run_product_v3_official_admission.py'
    for part in (*reversed(path.parents),path):
        st=part.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    before=path.lstat();require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=2**20 and path.resolve()==path,'source type')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,'st_file_attributes',0))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());require(identity(a)==identity(before),'source changed')
        raw=f.read(2**20+1);b=os.fstat(f.fileno())
        require(identity(a)==identity(b) and a.st_ctime_ns==b.st_ctime_ns and len(raw)==before.st_size,'source changed')
    final=path.lstat();require(identity(final)==identity(before) and final.st_ctime_ns==before.st_ctime_ns,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==OFFICIAL,'official source pin')
    module=types.ModuleType('_fixed_official_workflow');module.__file__=str(path)
    exec(compile(raw,module.__file__,'exec',dont_inherit=True),module.__dict__)
    require(module.ROOT==ROOT,'source origin');return module


def module(name):
    require(_FINDER is not None and sys.meta_path[0] is _FINDER and name in _FINDER.sources,'capture required')
    require(name not in sys.modules or getattr(getattr(sys.modules[name],'__spec__',None),'loader',None) is _FINDER,'shadowed source')
    m=importlib.import_module(name);require(m.__spec__.loader is _FINDER,'capture required');return m


def emit(**value):
    print(json.dumps(value,ensure_ascii=False,allow_nan=False,sort_keys=True),flush=True)


def line():
    value=sys.stdin.readline(513)
    require(value.endswith('\n') and 1<len(value)<=512,'input length or EOF')
    value=value[:-1]
    require(value==value.strip() and all(c.isprintable() for c in value),'input characters')
    return value


def denied(*args,**kwargs):raise PermissionError('external execution unavailable in fixture construction')


def collect_stages():
    # The original fixed synthetic host/child fixture generates immutable
    # historical receipt bytes using simulated captures, not actual inference.
    # Do this before any NEW service mutation. No caller-supplied input/path.
    full=module('test_full_receipt_approval_trust_v2')
    with patch.object(subprocess,'Popen',side_effect=denied),redirect_stdout(io.StringIO()):
        stages=full.FullReceiptTrustTests().collect()
    require(set(stages)=={0,1,2} and [stages[i]['operation'] for i in range(3)]==['adopt','edit','revoke'],'fixture census')
    return stages


def companion_bundle(r,a):
    enc=lambda b:base64.b64encode(b).decode('ascii')
    return r.canonical(dict(policy=enc(a['policy_bytes']),policy_sha256=a['policy_sha256'],
        selection=enc(a['selection_bytes']),selection_sha256=a['selection_sha256'],
        claims={k:enc(v) for k,v in a['claim_bytes'].items()},claim_pins=a['claim_pins'],
        target=enc(a['target_bytes']),target_sha256=a['target_sha256'],receipt=enc(a['receipt_bytes']),receipt_sha256=a['receipt_sha256']))


def joint_envelope(op,primary,companion):
    r=module('product_runtime_admission_v2');enc=lambda b:base64.b64encode(b).decode('ascii')
    raw=r.canonical(dict(schema=1,scope=_OFFICIAL._JOINT.SCOPE,operation=op,offline_required=True,
        generation_bundle=enc(primary),generation_bundle_sha256=r.sha(primary),
        embedding_bundle=enc(companion),embedding_bundle_sha256=r.sha(companion)))
    return raw


def evaluate_admission(raw,expected):
    r=module('product_runtime_admission_v2');p=module('g0_partial_selected_closure_semantics')
    out=_OFFICIAL.evaluate(raw,expected)
    doc=r.pinned_doc(raw,expected,_OFFICIAL.LIMIT)
    secondary=r.bundle_args(r.decode(doc['embedding_bundle'],r.BUNDLE_LIMIT),doc['embedding_bundle_sha256'])
    partial=p.validate(**{k:secondary[k] for k in ('receipt_bytes','receipt_sha256','target_bytes','target_sha256')})
    require(partial['status']=='PARTIAL_METADATA_ONLY' and partial['profile']=='bekko_embedding'
        and partial['supplied_metadata_consistent'] is True and partial['bounded_marker_version_consistent'] is True
        and partial['missing_fixed_roots']==['onnxruntime'] and all(partial[k] is False for k in p.FLAGS)
        and partial['target_sha256']==secondary['target_sha256'] and partial['receipt_sha256']==secondary['receipt_sha256'],
        'partial receipt binding')
    return dict(out,partial_metadata=partial)


def assess_official(op,primary,companion):
    r=module('product_runtime_admission_v2');raw=joint_envelope(op,primary,companion)
    out=evaluate_admission(raw,r.sha(raw))
    require(out['operation']==op and out['status']=='BLOCKED' and out['known_route_source_count']==26
        and out['generation_metadata_consistent'] is True and out['combined_dependency_metadata_consistent'] is False
        and out['embedding_dependency_rejection']=='missing_profile_roots' and out['gates_blocked']==8
        and all(out[k] is False for k in _OFFICIAL.FLAGS),'fixture official boundary')
    return out


def read_guard():
    o=module('run_product_v3_official');checked=o.inventory()
    require(checked['fixed_route_source_count']==26 and all(checked[k] is False for k in o._flags()),'read route inventory')


def public_history(rows):
    actions={'approved':'採用','edited':'編集','revoked':'取消'}
    return [{'版':h['revision'],'操作':actions[h['action']],'語':h['word'],'語義':h['definition']} for h in rows]


def public_lookup(row):
    return None if row is None else {'版':row['revision'],'語':row['word'],'語義':row['definition']}


def prepare_and_check(stage,q,companion):
    """Interactive review, consent, and separate execution request.

    Result is a command only for the distinct, disposable v4 synthetic service.
    The blocked official diagnostic is NEVER a permit. All pins are internally
    derived from the fixed fixture, not accepted from stdin or claimed identity.
    """
    service=module('product_v2_authorized_service');tx=module('product_synthetic_transaction_v2')
    prior=module('test_product_v2_execution_boundary');auth_fixture=module('test_product_v2_authorized_service')
    full=module('test_full_receipt_approval_trust_v2');p=stage['packet'];a=stage['approval'];op=stage['operation']
    choices=dict(candidate_word=a['candidate']['word'],definition=a['definition'],sense_id=a['sense_id']) if op=='adopt' else {}
    s,display,proposal=service.prepare_session(stage['packet_raw'],stage['pp'],**choices)
    print(display,flush=True);print(proposal,flush=True)
    emit(状態='同意待ち',操作=op,案内='合成操作に限り「承認」または「拒否」と入力')
    answer=line();require(answer in ('承認','拒否'),'consent command')
    prepared=s.consent(stage['packet_raw'],confirmed=answer=='承認')
    if prepared is None:return None
    require(s.state=='approval_prepared' and prepared['approval_bytes']==stage['approval_raw'] and prepared['approval_sha256']==stage['ap']
        and prepared['operational_authorization'] is False and prepared['user_identity_authenticated'] is False,'prepared session binding')
    ext=full.external_documents(stage);docs={k:full.canonical(v) for k,v in ext.items()};pins={k:full.sha(v) for k,v in docs.items()}
    require(docs['packet']==stage['packet_raw'] and docs['approval']==prepared['approval_bytes'],'prepared document binding')
    action=dict(prior.prospective(q),operation=op,attempt=stage['attempt'],step=stage['step'],
        request_sha256=stage['lineage']['request_sha256'],packet_sha256=stage['pp'],approval_sha256=stage['ap'],base_db_sha256=p['base_db_sha256'])
    args=dict(prior.packed(action),runtime_inputs=q,documents=docs,external_pins=pins)
    emit(状態='承認準備済み',操作=op,案内='本番権限なし。専用合成DBで実行する場合のみ「実行」と入力。中止は「拒否」')
    answer=line();require(answer in ('実行','拒否'),'execution command')
    if answer=='拒否':return None
    checked=service.assess(**args)
    diagnostic=assess_official(op,auth_fixture.production_bundle(args),companion)
    require(checked['operation']==op and checked['evidence_kind']=='synthetic' and checked['candidate_runtime_metadata_consistent'] is True
        and checked['trust_metadata_consistent'] is True and checked['approval_metadata_consistent'] is True
        and checked['production_authorized'] is checked['mutation_authorized'] is checked['user_identity_authenticated'] is False
        and diagnostic['prepared_approval_metadata_consistent'] is True,'synthetic operation assessment')
    command=service.command_for(checked,docs['packet'],docs['approval']);raw=tx.canonical(command);pin=tx.sha(raw)
    tx.command_check(raw,pin)
    emit(状態='合成操作準備済み',操作=op,本番='拒否',未受入G0=diagnostic['gates_blocked'],
        案内='依存未達の本番判定は拒否のまま。独立した合成サービスだけに適用')
    return raw,pin,command


def run():
    r=module('product_runtime_admission_v2');f=module('test_product_runtime_admission_v2')
    prior=module('test_product_v2_execution_boundary');route=module('test_product_v2_route_gate')
    review=module('product_user_review_view_v2');restart=module('product_synthetic_custodian_restart_probe_v4')
    read_guard()
    stages=collect_stages();stage=stages[0];p=stage['packet'];q=f.fixture_inputs();companion=companion_bundle(r,f.fixture_inputs('bekko/a8m'))
    action=dict(prior.prospective(q),request_sha256=p['request_sha256'],attempt=stage['attempt'])
    diagnostic=assess_official('resolve',route.bundle(route.pack(action,q)),companion)
    emit(状態='本番実行前検証',本番='拒否',未受入G0=diagnostic['gates_blocked'],
        案内='BekkoのONNX Runtime依存未達。以降は固定合成fixtureのみ。',**FLAGS)
    # The fixed packet has already passed actual prior receipt validation in
    # collect_stages. This projection never represents a new model search.
    reviewed=review.view(stage['packet_raw'],stage['pp']);existing=reviewed['除外候補']
    emit(状態='検索',案内='公開合成fixture専用。既存語または固定架空概念を入力。実検索・形態生成・本番DBではありません。',例=[p['query'],*[x['語義'] for x in existing]])
    query=line();exact=[x for x in existing if query in (x['語'],x['語義'])]
    if exact:
        emit(状態='既存語優先',候補=exact,生成=False,**FLAGS);return 0
    require(query==p['query'],'unsupported fixture query')
    emit(状態='既存候補レビュー',候補=existing,案内='既存語を選ぶ場合は「既存 候補ID」。全件を除外する場合は「除外 候補ID ...」。中止は「拒否」')
    answer=line()
    if answer=='拒否':emit(状態='拒否',**FLAGS);return 2
    if answer.startswith('既存 '):
        selected=[x for x in existing if answer=='既存 '+x['候補ID']];require(len(selected)==1,'existing selection')
        emit(状態='既存語選択',候補=selected,生成=False,**FLAGS);return 0
    ids=answer.split(' ');expected=p['dismissed_existing_ids']
    require(ids[0]=='除外' and len(ids)==len(expected)+1 and set(ids[1:])==set(expected),'dismissal census')
    # The fixed receipt binds all dismissed IDs and the compose result; we
    # require the interactive choice to match it before exposing candidates.
    emit(状態='生成候補レビュー',候補=reviewed['生成候補'],構成語の語義=reviewed['構成語の語義'],
        提案語義=reviewed['提案語義'],案内='固定合成receiptの候補。意味・項構造・実形態は未検証。「選択 語」または「拒否」')
    answer=line()
    if answer=='拒否':emit(状態='拒否',**FLAGS);return 2
    candidate=stage['approval']['candidate']['word'];sense=stage['approval']['sense_id']
    require(answer=='選択 '+candidate,'candidate selection')
    owner=None;completed=0
    with ExitStack() as stack:
        for i in range(3):
            stage=stages[i];op=stage['operation']
            prepared=prepare_and_check(stage,q,companion)
            if prepared is None:emit(状態='拒否',合成完了件数=completed,**FLAGS);return 2
            raw,pin,c=prepared
            require(c['word']==candidate and c['sense_id']==sense and c['expected_revision']==i,'workflow lineage')
            if owner is None:owner=stack.enter_context(restart.FixtureCustodian())
            out=checked_service(owner.apply(raw,pin),restart)
            require(out['status']=='completed' and out['result']['synthetic_transaction_committed'] is True
                and out['result']['revision']==i+1 and out['result']['production_authorized'] is False,'synthetic transaction outcome')
            completed+=1;read_guard()
            h=checked_service(owner.history(sense),restart);found=checked_service(owner.lookup(candidate),restart)
            require(h['status']==found['status']=='completed' and len(h['result'])==completed
                and h['result']==out['result']['history'] and h['result'][-1]['command_sha256']==pin,'synthetic readback')
            require((found['result'] is None)==(op=='revoke'),'synthetic lookup state')
            require(found['result']==out['result']['lookup'],'synthetic exact lookup binding')
            emit(状態='合成操作完了',操作=op,版=completed,語=candidate,履歴=public_history(h['result']),完全一致=public_lookup(found['result']),**FLAGS)
            for _ in range(32):
                emit(状態='操作選択',案内='「履歴」「検索 '+candidate+'」「終了」'+('「編集」' if i==0 else '「取消」' if i==1 else ''))
                answer=line()
                if answer=='終了':emit(状態='終了',合成完了件数=completed,**FLAGS);return 0
                if answer=='履歴':
                    read_guard();result=checked_service(owner.history(sense),restart);require(result['status']=='completed','history read')
                    emit(状態='履歴',履歴=public_history(result['result']),**FLAGS);continue
                if answer=='検索 '+candidate:
                    read_guard();result=checked_service(owner.lookup(candidate),restart);require(result['status']=='completed','lookup read')
                    emit(状態='完全一致検索',結果=public_lookup(result['result']),**FLAGS);continue
                require((i==0 and answer=='編集') or (i==1 and answer=='取消'),'unsupported operation or stage')
                break
            else:raise ValueError('interaction budget')
    raise ValueError('unreachable workflow state')


def checked_service(envelope,restart):
    require(envelope['status']=='completed' and 'capsule' not in envelope and all(envelope[k] is False for k in restart.FLAGS),'custodian outcome')
    result=envelope['service']
    require(result['status']=='completed' and result['production_authorized'] is False and result['execution_authorized'] is False
        and result['formal_g0_accepted'] is False and result['service_pid']!=envelope['harness_pid'],'service outcome')
    return result


def offline(event,args):
    if event.startswith('socket.') or event in ('os.system','os.exec','os.posix_spawn','sqlite3.load_extension'):
        raise PermissionError('offline fixture boundary')


def main(argv=None):
    global _OFFICIAL,_FINDER
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('mode',choices=('synthetic-demo','self-test','admission'))
    parser.add_argument('--bundle-sha256',action='append',help='admission only: bounded joint metadata on stdin, always denied')
    args=parser.parse_args(argv)
    try:
        if args.mode!='self-test':
            sys.stdin.reconfigure(encoding='utf-8',errors='strict');sys.stdout.reconfigure(encoding='utf-8',errors='strict')
        require((args.mode=='admission' and args.bundle_sha256 is not None and len(args.bundle_sha256)==1)
            or (args.mode!='admission' and args.bundle_sha256 is None),'mode/pin mismatch')
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'use python -I -B -S')
        o=pinned_official();j=o.load_joint();prev=j.load_prior();prior=prev.fixed_prior();g=prior.load_guard()
        pins=dict(g.PINS,**g.REVIEW_PINS,**prior.NEW,**prev.NEW)
        pins['run_product_v3_official']=o.NEW['run_product_v3_official'];pins['product_synthetic_custodian_restart_probe_v4']=RESTART
        pins['g0_partial_selected_closure_semantics']=PARTIAL
        if args.mode=='self-test':pins['test_product_v3_synthetic_workflow']=TEST
        finder=g.install(ROOT,pins);_FINDER=finder;_OFFICIAL=o;o._ACTIVE_FINDER=finder;o._JOINT=j;j._ACTIVE_FINDER=finder
        try:
            if args.mode=='self-test':
                suite=unittest.defaultTestLoader.loadTestsFromModule(module('test_product_v3_synthetic_workflow'))
                return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
            sys.addaudithook(offline)
            if args.mode=='admission':
                checked=evaluate_admission(sys.stdin.buffer.read(o.LIMIT+1),args.bundle_sha256[0]);partial=checked['partial_metadata']
                emit(状態='本番実行拒否',status=checked['status'],未受入G0=checked['gates_blocked'],
                    不足固定依存=partial['missing_fixed_roots'],不足選択依存=partial['missing_selected_roots'],
                    到達不能候補数=len(partial['unreachable_supplied_nodes']),検証済み宣言数=partial['marker_checks'],**FLAGS)
                return 2
            return run()
        finally:
            j._ACTIVE_FINDER=None;o._ACTIVE_FINDER=None;o._JOINT=None;_OFFICIAL=None;_FINDER=None;sys.meta_path.remove(finder)
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,AttributeError,RecursionError,UnicodeError):
        emit(状態='拒否',案内='不正な入力または実行前条件。以降の操作を中止し一時合成DBを破棄します。',**FLAGS);return 2


if __name__=='__main__':sys.exit(main())


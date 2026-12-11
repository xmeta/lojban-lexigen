"""Pinned dual-role candidate metadata admission. Always deny production.

This version covers the explicit generation + embedding route, not a claim
that every lexical-only configuration needs both. No DB, model, or dispatch.
Use python -I -B -S; the trusted launcher/interpreter are the boundary.
"""
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import types
import unittest

ROOT=Path(__file__).resolve().parents[1]
PRIOR=('c5f127ca9803c676f2842acb8b2aa782d25b5621','b6b763413dea03919ff8880681aeb2dbff771866103132f0e0c3825b48a1ff21')
TEST=('49b88899473b846816ceb642d625743bc9ee1f02','3d74f3183a363e00f7965f487cffb8b78ba6031770027819eb3d43540fc341db')
SCOPE='v2 generation and embedding joint candidate admission; production denied'
OPERATIONS=('resolve','adopt','edit','revoke')
FIELDS={'schema','scope','operation','offline_required','generation_bundle','generation_bundle_sha256',
        'embedding_bundle','embedding_bundle_sha256'}
LIMIT=16*2**20
FLAGS=('execution_authorized','mutation_authorized','production_authorized','operation_capability',
       'actual_runtime_use_verified','user_identity_authenticated','formal_g0_accepted','formal_gate',
       'freeze','freeze_allowed','redistribution_authorized','dispatched')
_ACTIVE_FINDER=None


def require(ok,reason):
    if not ok:raise ValueError(reason)


def read_prior():
    path=ROOT/'tools/run_product_v2_service.py'
    for part in (*reversed(path.parents),path):
        st=part.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'prior source link')
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=2**20 and path.resolve()==path,'prior source type')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,'st_file_attributes',0))
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
    with os.fdopen(os.open(path,flags),'rb') as f:
        opened=os.fstat(f.fileno());require(identity(opened)==identity(before),'prior source changed')
        raw=f.read(2**20+1);after=os.fstat(f.fileno())
        require(identity(opened)==identity(after) and opened.st_ctime_ns==after.st_ctime_ns and len(raw)==before.st_size,'prior source changed')
    final=path.lstat()
    require(identity(final)==identity(before) and before.st_ctime_ns==final.st_ctime_ns,'prior source changed')
    return raw


def load_prior():
    raw=read_prior()
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PRIOR,'prior source pin')
    mod=types.ModuleType('_fixed_product_v2_service_launcher')
    mod.__file__=str(ROOT/'tools/run_product_v2_service.py')
    exec(compile(raw,mod.__file__,'exec',dont_inherit=True),mod.__dict__)
    require(mod.ROOT==ROOT,'prior source origin')
    return mod


def supplied_wheel_metadata(r,receipt,primary_receipt):
    """Verify supplied partial metadata identities, not a complete closure.

    The previous Bekko validator can reject missing roots before checking the
    receipt body. Do not let that path accept an authority promotion or a
    forged wheel identity, even as an incomplete diagnostic.
    """
    model=r.fixed_module(r.MODEL)
    require(type(receipt) is dict and set(receipt)=={'schema','evidence_kind','target_sha256','lock_sha256',
        'nodes','decisions','native_scope','runtime_scope'},'companion receipt schema')
    require(type(receipt['schema']) is int and receipt['schema']==1 and
        receipt['lock_sha256']==primary_receipt['lock_sha256']==model.LOCK and
        receipt['native_scope']==receipt['runtime_scope']=='unverified','companion receipt scope/lock')
    nodes=receipt['nodes'];decisions=receipt['decisions']
    require(type(nodes) is list and len(nodes)<=35 and type(decisions) is list and len(decisions)<=744,'companion receipt census')
    require(all(type(n) is dict and set(n)=={'name','version','filename','wheel_sha256','metadata_sha256','python_decision'}
        and n['python_decision']=='compatible-external-claim' for n in nodes),'companion node schema')
    require(all(type(d) is dict and set(d)=={'parent','index','requirement','child','marker_decision','version_decision'}
        and type(d['index']) is int and d['index']>=0 and d['marker_decision'] in ('active','inactive')
        and d['version_decision']==('compatible-external-claim' if d['marker_decision']=='active' else 'not-applicable')
        for d in decisions),'companion decision schema')
    ledger=model.wheel_rights_projection(receipt)
    require(ledger['selected_wheel_metadata_identity_count']==len(nodes) and
        ledger['provenance_ledger_metadata_identity_count']==35 and ledger['independent_crypto_verified'] is False and
        ledger['selected_wheel_execution_permissions']==ledger['selected_wheel_redistribution_permissions']==0,
        'companion fixed wheel metadata boundary')
    return ledger


def evaluate(raw,expected):
    """Check both candidate profiles and the actual action before denial.

    External pins are consistency commitments, not authenticated selections.
    The incomplete Bekko dependency receipt is explicitly not validated.
    """
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'use python -I -B -S')
    # Check the launcher's installed capture before any project import, not
    # only the resulting module. This is a trusted-process boundary.
    names=('product_runtime_admission_v2','product_v2_execution_boundary','product_v2_authorized_service')
    finder=_ACTIVE_FINDER
    require(finder is not None and sys.meta_path[0] is finder and
            type(finder).__name__=='CapturedSources' and set(names)<=finder.sources.keys(),'fixed captured source required')
    require(all(name not in sys.modules or getattr(getattr(sys.modules[name],'__spec__',None),'loader',None) is finder
                for name in names),'shadowed project module')
    r=importlib.import_module('product_runtime_admission_v2')
    b=importlib.import_module('product_v2_execution_boundary')
    s=importlib.import_module('product_v2_authorized_service')
    for m in (r,b,s):
        loader=getattr(m.__spec__,'loader',None)
        require(loader is finder,'fixed captured source required')
    doc=r.pinned_doc(raw,expected,LIMIT)
    require(type(doc) is dict and set(doc)==FIELDS and r.canonical(doc)==raw,'joint envelope schema/canonical')
    require(type(doc['schema']) is int and doc['schema']==1 and doc['scope']==SCOPE
            and doc['offline_required'] is True and type(doc['operation']) is str and doc['operation'] in OPERATIONS,'joint envelope scope')
    op=doc['operation']
    primary=r.decode(doc['generation_bundle'],4*2**20)
    companion=r.decode(doc['embedding_bundle'],r.BUNDLE_LIMIT)
    args=b.unpack(primary,doc['generation_bundle_sha256']) if op=='resolve' else s.unpack_authorization(primary,doc['generation_bundle_sha256'])
    secondary=r.bundle_args(companion,doc['embedding_bundle_sha256'])
    action=b.action(args['action_bytes'],args['action_sha256'])
    require(action['operation']==op and action['mode']=='prospective','joint action mismatch')
    p,_,pt,pr=r.policy_binding(**args['runtime_inputs'])
    e,_,et,er=r.policy_binding(**secondary)
    require(p['dependency_profile']=='qwen_generation' and e['dependency_profile']=='bekko_embedding'
            and p['model_profile'].startswith('qwen/') and e['model_profile'].startswith('bekko/'),'joint role census')
    require(p['evidence_kind']==e['evidence_kind']==action['evidence_kind'],'joint evidence kind')
    require(set(pt)==set(et)=={'schema','profile','target','environment','roots','extras'} and
            type(pt['schema']) is type(et['schema']) is int and
            all(pt[k]==et[k] for k in ('schema','target','environment','extras')),'common target environment')
    ledger=supplied_wheel_metadata(r,er,pr)
    # Actual prior operation-specific validation. Mutation includes six trust
    # documents and prepared approval; a resolve receipt alone cannot authorize it.
    first=b.evaluate(**args) if op=='resolve' else s.assess(**args)
    require(first['operation']==op and first['action_sha256']==args['action_sha256'] and
            all(first[k] is False for k in ('execution_authorized','mutation_authorized','formal_g0_accepted','formal_gate','freeze','freeze_allowed')),'primary result mismatch/authority')
    if op=='resolve':
        generation=first['runtime']['joint_metadata_consistent']
        binding=first['runtime']['runtime_input_binding_sha256']
        approval=False
    else:
        generation=first['candidate_runtime_metadata_consistent']
        binding=first['runtime_input_binding_sha256']
        approval=first['approval_metadata_consistent'] and first['trust_metadata_consistent']
        require(approval is True and first['production_authorized'] is False and first['user_identity_authenticated'] is False,'prepared authorization boundary')
    require(type(generation) is bool and binding==action['runtime_input_binding_sha256'],'generation binding')
    embedding=r.evaluate(**secondary)
    require(embedding['dependency_profile']=='bekko_embedding' and embedding['model_profile']==e['model_profile'] and
            embedding['evidence_kind']==e['evidence_kind'] and embedding['status']=='BLOCKED' and
            all(embedding[k] is False for k in r.FALSE_FLAGS) and
            set(embedding['gates'])==set(r.GATES) and all(x['status']=='blocked' for x in embedding['gates'].values()),'embedding result mismatch/authority')
    require(type(embedding['joint_metadata_consistent']) is bool,'embedding result type')
    joint_binding=dict(scope=SCOPE,operation=op,action_sha256=args['action_sha256'],
        envelope_sha256=expected,generation_bundle_sha256=doc['generation_bundle_sha256'],
        embedding_bundle_sha256=doc['embedding_bundle_sha256'],generation_runtime_input_binding_sha256=binding,
        embedding_runtime_input_binding_sha256=embedding['runtime_input_binding_sha256'],
        evidence_kind=p['evidence_kind'],common_target=pt['target'],common_environment=pt['environment'],offline_required=True)
    return dict(scope=SCOPE,status='BLOCKED',operation=op,generation_metadata_consistent=generation,
        embedding_dependency_metadata_consistent=embedding['joint_metadata_consistent'],
        embedding_dependency_rejection=embedding['dependency_rejection'],
        embedding_supplied_wheel_metadata_identities=ledger['selected_wheel_metadata_identity_count'],
        provenance_ledger_metadata_identity_count=ledger['provenance_ledger_metadata_identity_count'],
        combined_dependency_metadata_consistent=generation and embedding['joint_metadata_consistent'],
        prepared_approval_metadata_consistent=approval,gates_blocked=len(r.GATES),
        joint_binding=joint_binding,joint_binding_sha256=r.sha(r.canonical(joint_binding)),
        gold_set_count=0,**{k:False for k in FLAGS})


def report(raw,expected):
    """User-facing redacted diagnostics; no internal digest or dispatch."""
    try:
        result=evaluate(raw,expected)
        out={k:v for k,v in result.items() if k not in ('joint_binding','joint_binding_sha256')}
        out['message']='本番操作は許可されていません。生成・埋め込み候補の実行前条件を確認しました。'
    except (ValueError,TypeError,KeyError,AttributeError,OSError,OverflowError,RecursionError):
        out=dict(status='REJECTED',message='入力または実行前条件が不正です。本番操作は行いません。',**{k:False for k in FLAGS})
    print(json.dumps(out,sort_keys=True,ensure_ascii=True,allow_nan=False))
    return 2


def main(argv=None):
    global _ACTIVE_FINDER
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    modes=p.add_mutually_exclusive_group(required=True)
    modes.add_argument('--self-test',action='store_true')
    modes.add_argument('--bundle-sha256',action='append',help='read fixed joint metadata envelope from stdin; always deny')
    a=p.parse_args(argv)
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'use python -I -B -S')
        require(a.self_test or len(a.bundle_sha256)==1,'duplicate bundle pin')
        prev=load_prior();prior=prev.fixed_prior();g=prior.load_guard()
        pins=dict(g.PINS,**g.REVIEW_PINS,**prior.NEW,**prev.NEW)
        if a.self_test:pins['test_product_v2_joint_admission']=TEST
        finder=g.install(ROOT,pins)
        _ACTIVE_FINDER=finder
        try:
            if a.self_test:
                tests=unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module('test_product_v2_joint_admission'))
                print(json.dumps(dict(captured_public_python_sources=len(pins),formal_g0_accepted=False)),flush=True)
                return 0 if unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful() else 1
            return report(sys.stdin.buffer.read(LIMIT+1),a.bundle_sha256[0])
        finally:
            _ACTIVE_FINDER=None
            sys.meta_path.remove(finder)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,OverflowError,RecursionError):
        print(json.dumps(dict(status='REJECTED',**{k:False for k in FLAGS})))
        return 2


if __name__=='__main__':sys.exit(main())

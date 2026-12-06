"""Operation-bound G0 input preflight; fixed public metadata, always denied.

The new manifest joins actual bounded generation/embedding metadata validators,
wheel identity/rights projection and same-row dictionary normalization. No
caller file, DB, callback or payload is accepted. The synthetic dictionary
evidence is NOT the lexical workbench corpus. Trusted source/interpreter only.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
SCOPE='operation-bound G0 input metadata preflight v3; no operational authority'
RUNTIME='tools/product_runtime_admission_v2.py'
MODEL='tools/g0_model_runtime_rights_receipt.py'
KNOWN='tools/g0_bekko_known_root_projection_v1.py'
LINEAGE='tools/g0_synthetic_joint_lineage_v3.py'
COMMON='tools/g0_common_snapshot_receipt.py'
PINS={
 RUNTIME:('a5df3586a0d577d22a0e27b4d766e6326708e6e6','6a951423f993063213c620281f5e4f0964db1b09f77fe4560e9d7e8ba8a547bc'),
 MODEL:('2a081e971ef58e4fdac055461c4d6659e152be65','efdaaafb80a92b9706ed0222c32484983a16927237565987e0f103cec7f741f7'),
 KNOWN:('2be5180a6b781d2dc92029f4d348e1b19c612277','1b110cfebbc70dd0ded293b608dc9ae44d598596204897c41f90edfa069c5005'),
 LINEAGE:('16b64e5e53954b928f0ca8db0cd0fefcfa28ebbe','c3fff30150170b24a25c4d746cf339bf460b7b387aabad7aca3409789f0fda3b'),
 COMMON:('f3ea6f0c660e4ade98961d7868e08d527211a29b','93125d598a82ab15eb345e27e5e09aaa74d319c0a9f21f7497576a243ef26cb9'),
}
OPERATIONS=('resolve','compose','adopt','edit','revoke','lookup','history')
MUTATIONS=('adopt','edit','revoke')
FLAGS=dict(execution_authorized=False,production_authorized=False,mutation_authorized=False,
    redistribution_authorized=False,operation_capability=False,user_identity_authenticated=False,
    actual_dictionary_used=False,dictionary_rights_authenticated=False,actual_comparison=None,
    actual_model_used=False,artifact_bytes_verified=False,independent_crypto_verified=False,
    selected_closure_verified=False,native_linkage_verified=False,sbom_verified=False,
    runtime_verified=False,formal_performance_verified=False,formal_g0_accepted=False,
    formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
LIMIT=65536


def require(ok,why):
    if not ok:raise ValueError(why)


def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return json.dumps(doc,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')
def pin(x):return type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None and x!='0'*64


def unique(pairs):
    doc={}
    for k,v in pairs:
        require(k not in doc,'duplicate JSON key');doc[k]=v
    return doc


def reject(_):raise ValueError('nonfinite JSON')


def parse(raw,digest):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(digest) and sha(raw)==digest,'input pin')
    doc=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
    require(type(doc) is dict and canonical(doc)==raw,'canonical input')
    return doc


def capture(name):
    require(name in PINS,'fixed source census')
    path=ROOT/name
    for part in (*reversed(path.parents),path):
        s=part.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,'st_file_attributes',0)&0x400),'source link')
    a=path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=LIMIT,'source type')
    def identity(s):
        return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_nlink,getattr(s,'st_file_attributes',0))
    flags=os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
    with os.fdopen(os.open(path,flags),'rb') as f:
        b=os.fstat(f.fileno());require(identity(a)==identity(b),'source changed')
        raw=f.read(LIMIT+1);c=os.fstat(f.fileno())
    d=path.lstat()
    require(identity(a)==identity(b)==identity(c)==identity(d) and a.st_ctime_ns==d.st_ctime_ns
        and b.st_ctime_ns==c.st_ctime_ns and len(raw)==a.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw


def load():
    # Capture every direct module before executing any. Their unchanged nested
    # validators separately pin their own public source and evidence bytes.
    raw={n:capture(n) for n in PINS}
    out={}
    for n in PINS:
        m=types.ModuleType('_preflight_'+Path(n).stem);m.__file__=str(ROOT/n)
        exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        out[n]=m
    require(out[RUNTIME].ROOT==out[MODEL].ROOT==out[KNOWN].ROOT==out[COMMON].ROOT==ROOT
        and out[LINEAGE].ROOT==ROOT/'tools','source root')
    return out


def request(operation,request_sha256,packet_sha256=None,approval_sha256=None):
    require(type(operation) is str and operation in OPERATIONS and pin(request_sha256),'operation request')
    require((pin(packet_sha256) and pin(approval_sha256) and len({request_sha256,packet_sha256,approval_sha256})==3)
        if operation in MUTATIONS else packet_sha256 is None and approval_sha256 is None,'operation packet/approval binding')
    return dict(schema=3,scope=SCOPE,evidence_kind='synthetic',operation=operation,
        request_sha256=request_sha256,packet_sha256=packet_sha256,approval_sha256=approval_sha256,offline_required=True)


def check_request(raw,digest):
    d=parse(raw,digest)
    require(set(d)=={'schema','scope','evidence_kind','operation','request_sha256','packet_sha256','approval_sha256','offline_required'},'request schema')
    require(raw==canonical(request(d['operation'],d['request_sha256'],d['packet_sha256'],d['approval_sha256'])),'request scope')
    return d


def generation(s,env):
    # Fixed root graph, no solver or package acquisition. Independently
    # construct active edges and use actual prior semantic validator below.
    b=s.base;nodes,meta,profiles=b.load_fixed();roots=profiles['qwen_generation']
    require(set(roots)<=nodes.keys(),'generation missing root')
    target=dict(schema=1,profile='qwen_generation',target='linux-x86_64-cp312',
        environment=dict(env),roots=roots,extras={})
    tb=canonical(target);selected=set(roots);todo=sorted(selected);edges=[]
    while todo:
        parent=todo.pop();m=meta[parent];rp=m['requires_python']
        require(s.matches_version(env['python_full_version'],[] if rp is None else s.parse_specs(rp)),'Requires-Python')
        for index,requirement in enumerate(m['requires_dist']):
            child,active,specs,_=s.declaration(requirement,env)
            if active:
                require(child in nodes and s.matches_version(nodes[child]['version'],specs),'generation active dependency')
                if child not in selected:selected.add(child);todo.append(child)
            edges.append(dict(parent=parent,index=index,requirement=requirement,child=child,
                marker_decision='active' if active else 'inactive',
                version_decision='compatible-external-claim' if active else 'not-applicable'))
    receipt=dict(schema=1,evidence_kind='synthetic',target_sha256=sha(tb),lock_sha256=b.LOCK,
        nodes=[dict(name=k,**{f:meta[k][f] for f in ('version','filename','wheel_sha256','metadata_sha256')},
            python_decision='compatible-external-claim') for k in sorted(selected)],
        decisions=sorted(edges,key=lambda x:(x['parent'],x['index'])),native_scope='unverified',runtime_scope='unverified')
    rb=canonical(receipt)
    return dict(target_bytes=tb,target_sha256=sha(tb),receipt_bytes=rb,receipt_sha256=sha(rb))


def model_inputs(m,r,profiles,profile,dependency):
    p=profiles[profile]
    sel=dict(schema=1,evidence_kind='synthetic',profile=profile,repository=p['repository'],revision=p['revision'],
        purpose=m.PURPOSE,producer='fixed-synthetic-input-v3',files=list(p['files'].values()),
        conversion_lineage={'status':'unknown'})
    sb=canonical(sel);sp=sha(sb);claims={}
    # The historical runtime_profile_check requires synthetic execute
    # claims to be "allow" even for a denied diagnostic. These are not
    # authenticated rights and no actual permission is derived from them.
    for f in sel['files']:
        for purpose in ('execute','redistribute'):
            claims[f['path']+'|'+purpose]=canonical(dict(schema=1,evidence_kind='synthetic',selection_sha256=sp,
                profile=profile,repository=p['repository'],revision=p['revision'],producer=sel['producer'],
                claimant='unverified-fixture-claimant',purpose=purpose,file=f,
                decision='allow' if purpose=='execute' else 'unknown'))
    pins={k:sha(v) for k,v in claims.items()}
    policy=dict(schema=1,scope=r.SCOPE,evidence_kind='synthetic',model_profile=profile,
        dependency_profile=r.PROFILES[profile],authorization_state='not-authorized',
        selection_sha256=sp,claim_pins=pins,target_sha256=dependency['target_sha256'],
        receipt_sha256=dependency['receipt_sha256'],residual_sha256=r.RESIDUAL_SHA)
    pb=canonical(policy)
    return dict(policy_bytes=pb,policy_sha256=sha(pb),selection_bytes=sb,selection_sha256=sp,
        claim_bytes=claims,claim_pins=pins,**dependency)


def role(r,m,profile,args,partial=None):
    out=r.evaluate(**args)
    require(out['status']=='BLOCKED' and out['model_profile']==profile and out['evidence_kind']=='synthetic'
        and all(out[k] is False for k in r.FALSE_FLAGS) and set(out['gates'])==set(r.GATES)
        and len(out['gates'])==8 and all(v['status']=='blocked' for v in out['gates'].values()),'runtime denial')
    require(out['runtime_input_binding_sha256']==sha(canonical(out['runtime_input_binding'])),'runtime binding')
    model=m.validate(**{k:args[k] for k in ('selection_bytes','selection_sha256','claim_bytes','claim_pins')})
    require(model['metadata_consistent'] is True and model['profile']==profile
        and model['execute_claims_all_allow'] is True and model['redistribute_claims_all_allow'] is False
        and all(model[k] is False for k in ('rights_authenticated','claimant_authenticated','actual_payload_verified',
            'conversion_lineage_verified','training_data_rights_verified','execution_authorized','redistribution_authorized','formal_g0_accepted')),'model rights')
    nodes=r.parse(args['receipt_bytes'])
    ledger=m.wheel_rights_projection(nodes)
    require(ledger['selected_wheel_metadata_identity_count']==len(nodes['nodes'])
        and ledger['provenance_ledger_metadata_identity_count']==35 and ledger['independent_crypto_verified'] is False
        and ledger['selected_wheel_execution_permissions']==ledger['selected_wheel_redistribution_permissions']==0,'wheel rights')
    if partial is None:
        require(out['joint_metadata_consistent'] is True and out['dependency_rejection'] is None,'generation metadata')
        sem=out['model_runtime_metadata']['dependency_semantics']
    else:
        require(out['joint_metadata_consistent'] is False and out['dependency_rejection']=='missing_profile_roots'
            and out['model_runtime_metadata'] is None and partial['missing_selected_roots']==['onnxruntime']
            and partial['target_sha256']==args['target_sha256'] and partial['receipt_sha256']==args['receipt_sha256']
            and partial['selected_nodes']==25 and partial['unreachable_supplied_nodes']==[]
            and 'psutil' in partial['reachable_supplied_nodes'] and partial['complete_closure_metadata_consistent'] is False,'embedding partial')
        sem=partial
    return dict(model_profile=profile,metadata_model_claims_consistent=True,
        synthetic_execute_claim_labels_all_allow=True,actual_rights_authenticated=False,
        selection_sha256=args['selection_sha256'],claim_pins=args['claim_pins'],
        target_sha256=args['target_sha256'],dependency_receipt_sha256=args['receipt_sha256'],
        policy_sha256=args['policy_sha256'],runtime_input_binding_sha256=out['runtime_input_binding_sha256'],
        runtime_diagnostic_sha256=sha(canonical(out)),model_metadata_sha256=sha(canonical(model)),
        wheel_projection_sha256=sha(canonical(ledger)),selected_wheel_metadata_count=len(nodes['nodes']),
        dependency_diagnostic_sha256=sha(canonical(sem)),marker_checks=sem['marker_checks'],
        active_version_checks=sem['active_version_checks'],requires_python_checks=sem['requires_python_checks'],
        full_profile_metadata_consistent=out['joint_metadata_consistent'],
        missing_roots=[] if partial is None else partial['missing_selected_roots'],
        unreachable=[] if partial is None else partial['unreachable_supplied_nodes'],
        actual_artifact_verified=False,execution_permission=False,redistribution_permission=False,
        target_environment_authenticated=False,onnx_transitive_closure_known=False)


def build(request_bytes,request_pin):
    req=check_request(request_bytes,request_pin)
    mods=load();r,m,k,d=(mods[n] for n in (RUNTIME,MODEL,KNOWN,LINEAGE))
    # The actual old #110 receipt is used as the embedding dependency input,
    # rather than the unrelated incomplete generation-node companion fixture.
    bekko,partial=k.build();_,s=k.load()
    qwen=generation(s,k.ENV)
    qt,bt=(r.parse(x['target_bytes']) for x in (qwen,bekko))
    require(all(qt[x]==bt[x] for x in ('schema','target','environment','extras')),'common target')
    profiles=m.profiles()
    q=role(r,m,'qwen/0.6b',model_inputs(m,r,profiles,'qwen/0.6b',qwen))
    b=role(r,m,'bekko/a8m',model_inputs(m,r,profiles,'bekko/a8m',bekko),partial)
    f=d.fixture();lineage=d.validate(**f)
    require(lineage['synthetic_joint_lineage_verified'] is True and all(lineage[x] is v for x,v in d.FLAGS.items()),'dictionary lineage')
    doc=r.parse(f['receipt_bytes'])
    require(doc['retained_fields']==list(d.RETAINED) and doc['comparison_only_fields']==list(d.COMPARISON),'field partition')
    g,residual,_,documents=r.fixed_g0()
    require(g['formal_g0_accepted'] is False and g['formal_independent_crypto']==0 and g['formal_performance_measurements']==0
        and residual['status']=='BLOCKED' and set(residual['gates'])==set(r.GATES)
        and all(v['status']=='blocked' for v in residual['gates'].values()),'G0 gates')
    for n in PINS:capture(n)
    return canonical(dict(schema=3,scope=SCOPE,status='BLOCKED',request=req,request_pin=request_pin,
        fixed_sources={n:list(v) for n,v in PINS.items()},g0_documents=documents,
        gates={n:dict(status='blocked',reason=r.GATES[n]) for n in sorted(r.GATES)},
        generation=q,embedding=b,common_target_environment=qt['environment'],
        dictionary=dict(evidence_scope='fixed normalization fixture; not product lexical corpus',
            joint_receipt_sha256=f['receipt_sha256'],source_id=doc['source_id'],
            source_manifest_sha256=doc['source_manifest_sha256'],retained_fields=doc['retained_fields'],
            comparison_only_fields=doc['comparison_only_fields'],normalized_output_pins={
                a:{stage:sha(raw) for stage,raw in stages.items()} for a,stages in f['normalized_outputs'].items()},
            known_parent_rows=4,declared_source_rows=6,count_only=2,selected_rows_per_arm=2,
            actual_dictionary_used=False,rights_authenticated=False),
        wheel_archive_notice_audit='0/35',wheel_execution_permission='0/35',wheel_redistribution_permission='0/35',**FLAGS))


def validate(*,request_bytes,request_pin,manifest_bytes,manifest_pin):
    parse(manifest_bytes,manifest_pin)
    require(manifest_bytes==build(request_bytes,request_pin),'exact recomputed manifest')
    return dict(scope=SCOPE,status='BLOCKED',manifest_pin=manifest_pin,
        operation=check_request(request_bytes,request_pin)['operation'],gates_blocked=8,
        generation_metadata_consistent=True,embedding_known_root_metadata_consistent=True,
        embedding_complete_metadata_consistent=False,embedding_missing_roots=['onnxruntime'],
        dictionary_synthetic_lineage_consistent=True,**FLAGS)


def screen_dictionary_claim(*,pins_bytes,pins_sha256,rights_bytes,envelope_bytes):
    """Future metadata-only entrance; no source/artifact path or read permission.

    Reuse the actual fixed external-claim comparison contract, never equate
    comparison-only field claims with product-use or redistribution rights.
    """
    mods=load();c=mods[COMMON]
    require(c.check_source_pins(root=ROOT)==len(c.SOURCE_PINS),'dictionary comparison source pins')
    pins=c.load(pins_bytes,pins_sha256)
    require(pins['expected_evidence_kind']=='external-claim','external dictionary claim only')
    result=c.validate_bundle(pins_bytes=pins_bytes,pins_sha256=pins_sha256,rights_bytes=rights_bytes,envelope_bytes=envelope_bytes)
    require(result['metadata_consistent'] is True and result['rights_authenticated'] is False
        and result['artifact_bytes_verified'] is False and result['source_bytes_verified'] is False
        and result['comparison_authorized'] is False,'dictionary claim boundary')
    for n in PINS:capture(n)
    return dict(scope=SCOPE,status='BLOCKED',comparison_metadata_claim_consistent=True,
        external_pins_sha256=pins_sha256,comparison_authorized=False,source_bytes_verified=False,
        product_use_rights_authenticated=False,product_import_authorized=False,**FLAGS)


def dictionary_bundle(raw,digest):
    doc=parse(raw,digest)
    require(set(doc)=={'pins','pins_sha256','rights','envelope'},'dictionary metadata bundle schema')
    def decode(value):
        require(type(value) is str,'metadata encoding')
        data=base64.b64decode(value,validate=True)
        require(0<len(data)<=LIMIT and base64.b64encode(data).decode('ascii')==value,'metadata encoding')
        return data
    return screen_dictionary_claim(pins_bytes=decode(doc['pins']),pins_sha256=doc['pins_sha256'],
        rights_bytes=decode(doc['rights']),envelope_bytes=decode(doc['envelope']))


def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--request-sha256',action='append')
    mode.add_argument('--dictionary-claim-sha256',action='append')
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated interpreter')
        pins=a.request_sha256 if a.request_sha256 is not None else a.dictionary_claim_sha256
        require(len(pins)==1,'duplicate pin')
        raw=sys.stdin.buffer.read(LIMIT+1);digest=pins[0]
        if a.dictionary_claim_sha256 is not None:
            print(json.dumps(dictionary_bundle(raw,digest),sort_keys=True))
            return 2
        manifest=build(raw,digest)
        # Explicit blocked diagnostic, not a successful admission exit code.
        print(json.dumps(dict(status='BLOCKED',manifest_pin=sha(manifest),gates_blocked=8,
            operation=check_request(raw,digest)['operation'],**FLAGS),sort_keys=True))
        return 2
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError):
        print(json.dumps(dict(status='REJECTED',**FLAGS),sort_keys=True))
        return 1


if __name__=='__main__':raise SystemExit(main())

"""Operation-bound unselected ONNX declared-graph diagnostic, always denied.

Recompute the actual fixed wheel request and graph, never extend the lock,
select a candidate, verify a signature, open a live DB or dispatch.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='tools/product_onnx_operation_diagnostic_v1.py'
WHEEL='tools/product_wheel_claim_subject_v1.py'
GRAPH='tools/g0_onnx_candidate_declared_graph_v1.py'
PINS={
 WHEEL:('dd4dfeb5e02ec6b01fd691bb9562a31d4369206d','707c0521581c1fe306bca34daa56683cc44132bae8213d8af24d32634bf977da'),
 GRAPH:('11a52db8f026a74bfcd12d940f626c58fbbf009a','266f5edea1d003fa3bf08e94b0f6943c6c7752b3f7bf66a8e5b22544d44a440b')}
SCOPE='operation-bound unselected ONNX candidate diagnostic v1; denied'
LIMIT=2**20
FLAGS=dict(production_authorized=False,execution_authorized=False,redistribution_authorized=False,mutation_authorized=False,
 external_authorization_verified=False,signature_authenticated=False,signature_verification_attempted=False,
 issuer_authenticated=False,key_authenticated=False,trusted_clock_verified=False,revocation_checked=False,
 replay_prevention_verified=False,independent_pin_origin_verified=False,claimant_authenticated=False,
 actual_archive_notice_verified=False,actual_third_party_notice_census_verified=False,actual_source_build_binding_verified=False,
 independent_crypto_verified=False,actual_wheel_payload_verified=False,actual_wheel_rights_authenticated=False,
 actual_install_verified=False,selected_closure_verified=False,native_linkage_verified=False,sbom_verified=False,
 runtime_verified=False,formal_quality_verified=False,service_invoked=False,service_db_opened=False,service_db_created=False,
 target_mutation_dispatched=False,test_data_accessed=False,test_data_created=False,formal_performance_measurements=0,
 fixed_lock_changed=False,release_profile_selected=False,candidate_selected=False,actual_artifact_verified=False,
 actual_wheel_downloaded=False,complete_closure_metadata_consistent=False,actual_dependency_closure_verified=False,
 onnx_transitive_closure_known=False,target_environment_authenticated=False,solver_executed=False,actual_rights_authenticated=False,
 formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)

def require(ok,reason):
    if not ok:raise ValueError(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def pin(x):return type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None and x!='0'*64
def unique(pairs):
    d={}
    for k,v in pairs:require(k not in d,'duplicate JSON key');d[k]=v
    return d
def reject(_):raise ValueError('nonfinite')
def parse(raw,digest):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(digest) and sha(raw)==digest,'byte commitment')
    d=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
    require(type(d) is dict and canonical(d)==raw,'canonical object')
    return d
def capture(name):
    require(name in PINS,'source census');p=ROOT/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p and 0<st.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat();require(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS};mods={}
    for n,b in raw.items():
        m=types.ModuleType('_fixed_onnx_operation_'+Path(n).stem);m.__file__=str(ROOT/n)
        exec(compile(b,m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT,'source origin');mods[n]=m
    return raw,mods

def graph_binding(wheel_evidence,wheel,graph):
    e=wheel_evidence['complete_evidence']['joint_evidence']
    manifest=e['proof']['g0_manifest']['embedding'];row=e['dependency']['roles']['embedding']
    r=dict(row['receipt'],evidence_kind='synthetic')
    fixed=sha((json.dumps(r,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode('ascii'))
    require(fixed==graph['known_root_receipt_sha256']==manifest['dependency_receipt_sha256']
        and manifest['selected_wheel_metadata_count']==25 and manifest['missing_roots']==['onnxruntime']
        and manifest['unreachable']==[] and len(r['nodes'])==25 and 'psutil' in {n['name'] for n in r['nodes']}
        and 'onnxruntime' not in {n['name'] for n in r['nodes']},'fixed operation embedding receipt')
    require(wheel['selected_role_counts']=={'generation':34,'embedding':25}
        and wheel['selected_union_count']==35 and wheel['g0_gates_blocked']==8,'wheel census')
    require(graph['status']=='BLOCKED_UNSELECTED_DECLARED_GRAPH_ONLY' and graph['admission']=='DENIED'
        and graph['fixed_lock_count']==35 and graph['existing_known_root_nodes']==25 and graph['scenario_count']==2
        and len(graph['scenarios'])==2,'candidate graph census')
    scenarios=graph['scenarios']
    require([s['onnx_version'] for s in scenarios]==['1.31.1','1.32.0']
        and all(s['candidate_graph_only'] is True and (s['reachable_candidate_nodes'],s['active_declared_edges'],s['total_declarations'],s['unresolved_active_declared_edges'])==(28,29,345,0)
                and pin(s['scenario_metadata_graph_sha256']) for s in scenarios)
        and len({s['scenario_metadata_graph_sha256'] for s in scenarios})==2,'candidate graph semantics')
    return dict(fixed_embedding_receipt_sha256=fixed,known_embedding_nodes=25,missing_fixed_roots=['onnxruntime'],
        unreachable_fixed_nodes=[],psutil_selected=True,unknown_actual_closure=True,scenarios=scenarios,
        graph_validation_sha256=sha(canonical(graph)),direct_evidence_sha256=graph['direct_evidence_sha256'],
        leaf_evidence_sha256=graph['leaf_evidence_sha256'])

def prepare(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin,wheel_pin,*,cli=False):
    e=parse(raw,bundle_pin)
    require(all(pin(p) for p in (proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin,wheel_pin)),'expected pins')
    captured,mods=load();W,G=mods[WHEEL],mods[GRAPH]
    w=W.prepare(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin,cli=cli)
    require(w['status']=='BLOCKED' and w['admission']=='DENIED' and w['request_sha256']==wheel_pin
        and all(w[k] is v and FLAGS[k] is v for k,v in W.FLAGS.items()),'wheel request binding')
    leaf=G.capture(G.LEAF);g=G.validate(leaf_bytes=leaf,leaf_sha256=G.sha(leaf))
    require(all(g[k] is v and FLAGS[k] is v for k,v in G.FLAGS.items()),'graph denial')
    binding=graph_binding(e,w,g);j=w['request']['complete_request']['joint_request']
    require(w['operation']==j['operation'] and j['operation'] in ('adopt','edit','revoke'),'operation')
    diagnostic=dict(schema=1,scope=SCOPE,status='BLOCKED',admission='DENIED',operation=j['operation'],
        expected_revision=j['expected_revision'],nonce=j['nonce'],proof_sha256=proof_pin,
        g0_manifest_sha256=j['g0_manifest_sha256'],complete_request_sha256=complete_pin,
        wheel_request_sha256=wheel_pin,wheel_evidence_sha256=bundle_pin,graph=binding,
        validator_source_pins={n:list(p) for n,p in PINS.items()})
    require({n:capture(n) for n in PINS}==captured,'source changed')
    return dict(scope=SCOPE,status='BLOCKED',admission='DENIED',operation=j['operation'],
        phase='diagnostic-prepared',diagnostic=diagnostic,diagnostic_sha256=sha(canonical(diagnostic)),
        g0_gates_blocked=8,signature_structure_checked=False,**FLAGS)

def intake(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin,wheel_pin,diagnostic_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','wheel_evidence','diagnostic'} and type(d['schema']) is int and d['schema']==1
        and d['scope']==SCOPE and pin(diagnostic_pin) and sha(canonical(d['diagnostic']))==diagnostic_pin,'diagnostic intake schema')
    e=canonical(d['wheel_evidence']);out=prepare(e,sha(e),proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin,wheel_pin,cli=cli)
    require(out['diagnostic_sha256']==diagnostic_pin and canonical(d['diagnostic'])==canonical(out['diagnostic']),'recomputed operation diagnostic')
    return dict(out,phase='diagnostic-verified-denied')

def main():
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated CLI')
        p=ROOT/NAME;require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==p,'entry')
        for q in (*reversed(p.parents),p):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(p.lstat().st_mode) and p.lstat().st_nlink==1,'entry type')
        a=sys.argv[1:];require(len(a)>0 and a[0] in ('prepare','intake') and len(a)==(11 if a[0]=='prepare' else 12) and all(pin(x) for x in a[1:]),'CLI arguments')
        raw=sys.stdin.buffer.read(LIMIT+1)
        out=(prepare if a[0]=='prepare' else intake)(raw,*a[1:],cli=True);code=2
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError):
        out=dict(scope=SCOPE,status='REJECTED',admission='DENIED',signature_structure_checked=False,**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())

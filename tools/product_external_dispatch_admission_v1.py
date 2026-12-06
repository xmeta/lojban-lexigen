"""Final prospective operation subject and fail-closed production admission.

The complete/wheel request and v9 ONNX diagnostic are revalidated together.
The expected command digest is a byte commitment, NOT authenticated live state.
There is no dispatch adapter, caller path, key store, trusted clock, signature
verifier or replay database. Synthetic proof cannot grant production authority.
"""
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
NAME='tools/product_external_dispatch_admission_v1.py'
DIAGNOSTIC='tools/product_onnx_operation_diagnostic_v1.py'
PINS={DIAGNOSTIC:('b07a57568a8d743e6f7c546001184afe28af5111',
    '1835d5b60418ede169f9ae7045ba7d215112073dbd9d5e21b43f9a41f68951c5')}
SCOPE='external operation pre-dispatch admission v1; no authority'
DOMAIN='org.lojban-lexigen.external-dispatch-admission.v1'
AUDIENCE='lojban-lexigen:external-dispatch-admission:v1'
LIMIT=2**20
GATES=('common_snapshot_diff','dictionary_rights','model_rights_and_selection','private_rust_assets',
       'project_license','runtime_resources_and_performance','selected_dependency_and_sbom','wheel_rights_and_provenance')
TRUST_MISSING=('independent_trust_root_absent','trusted_issuer_key_registry_absent',
    'signature_verifier_not_configured','trusted_clock_absent','revocation_source_absent',
    'persistent_replay_ledger_absent','authenticated_live_service_state_absent',
    'production_dispatch_adapter_absent','production_operational_policy_absent')
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,redistribution_authorized=False,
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
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0,
    user_identity_authenticated=False,live_service_state_authenticated=False,dispatch_adapter_configured=False,
    operation_capability=False,permit_issued=False,validity_at_current_time_verified=False)
ERRORS=(ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError)

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(x):return type(x) is str and re.fullmatch('[0-9a-f]{64}',x) is not None and x!='0'*64
def unique(pairs):
    out={}
    for k,v in pairs:require(k not in out,'duplicate JSON key');out[k]=v
    return out
def reject(_):raise ValueError('nonfinite JSON')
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
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink,getattr(x,'st_file_attributes',0))
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat();require(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns
        and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw
def load():
    raw=capture(DIAGNOSTIC);m=types.ModuleType('_fixed_dispatch_diagnostic');m.__file__=str(ROOT/DIAGNOSTIC)
    exec(compile(raw,m.__file__,'exec',dont_inherit=True),m.__dict__)
    require(m.ROOT==ROOT and m.NAME==DIAGNOSTIC,'source origin')
    return raw,m

def prepare(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,
            metadata_pin,complete_pin,claims_pin,wheel_pin,diagnostic_pin,command_pin,*,cli=False):
    bundle=parse(raw,bundle_pin)
    require(all(pin(x) for x in (proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,
        metadata_pin,complete_pin,claims_pin,wheel_pin,diagnostic_pin,command_pin)),'expected pins')
    captured,d=load()
    checked=d.intake(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,
        metadata_pin,complete_pin,claims_pin,wheel_pin,diagnostic_pin,cli=cli)
    require(checked['status']=='BLOCKED' and checked['admission']=='DENIED' and checked['phase']=='diagnostic-verified-denied'
        and checked['diagnostic_sha256']==diagnostic_pin and checked['signature_structure_checked'] is False
        and all(checked[k] is v and FLAGS[k] is v for k,v in d.FLAGS.items()),'diagnostic denial')
    diag=checked['diagnostic']
    evidence=bundle['wheel_evidence']
    proof=evidence['complete_evidence']['joint_evidence']['proof']
    command=proof['command'];manifest=proof['g0_manifest'];g0req=proof['g0_request'];packet=proof['packet']
    require(sha(canonical(proof))==proof_pin==diag['proof_sha256']
        and sha(canonical(command))==command_pin,'exact command commitment')
    operation=command['action'];revision=command['expected_revision']
    require(operation in ('adopt','edit','revoke') and operation==checked['operation']==diag['operation']==packet['operation']==g0req['operation']
        and type(revision) is int and revision==diag['expected_revision']==packet['expected_revision']
        and command['nonce']==diag['nonce']==packet['nonce']
        and command['packet_sha256']==sha(canonical(packet))
        and command['approval_sha256']==sha(canonical(proof['approval']))
        and sha(canonical(manifest))==diag['g0_manifest_sha256']
        and sha(canonical(g0req))==manifest['request_pin'] and canonical(g0req)==canonical(manifest['request'])
        and manifest['status']=='BLOCKED' and manifest['formal_g0_accepted'] is False,'operation binding')
    gates=manifest['gates']
    require(type(gates) is dict and set(gates)==set(GATES) and all(type(gates[k]) is dict
        and set(gates[k])=={'status','reason'} and gates[k]['status']=='blocked' and type(gates[k]['reason']) is str
        and bool(gates[k]['reason']) for k in GATES),'exact eight blocked gates')
    require(all(manifest[k]=='0/35' for k in ('wheel_archive_notice_audit','wheel_execution_permission','wheel_redistribution_permission')),
        'actual wheel rights')
    bindings={k:sha(canonical(proof[k])) for k in ('stage','receipt','packet','approval','review','history','current','g0_request','g0_manifest','command')}
    subject=dict(schema=1,domain=DOMAIN,audience=AUDIENCE,evidence_kind='synthetic-operation-prospective-external-claims',
        operation=operation,expected_revision=revision,nonce=command['nonce'],command_sha256=command_pin,
        proof_sha256=proof_pin,operation_commitments=bindings,
        selected_candidate_sha256=command['selected_candidate_sha256'],action_sha256=command['action_sha256'],
        runtime_input_binding_sha256=command['runtime_input_binding_sha256'],g0_manifest_sha256=diag['g0_manifest_sha256'],
        complete_request_sha256=complete_pin,wheel_request_sha256=wheel_pin,
        diagnostic_bundle_sha256=bundle_pin,diagnostic_sha256=diagnostic_pin,
        diagnostic_validation_sha256=sha(canonical(checked)),gate_decisions_sha256=sha(canonical(gates)),
        validator_source_pins={n:list(v) for n,v in PINS.items()})
    require(capture(DIAGNOSTIC)==captured,'source changed')
    return dict(scope=SCOPE,status='BLOCKED',admission='DENIED',phase='request-prepared',
        operation=operation,expected_revision=revision,command_sha256=command_pin,bundle_sha256=bundle_pin,
        request=subject,request_sha256=sha(canonical(subject)),g0_gates=gates,g0_gates_blocked=8,
        missing_trust_reasons=list(TRUST_MISSING),dispatch_state='not-dispatched',
        signature_structure_checked=False,**FLAGS)

def envelope(e,request_pin):
    require(type(e) is dict and set(e)=={'protected','signature_b64'},'envelope schema')
    p=e['protected']
    require(type(p) is dict and set(p)=={'schema','domain','audience','algorithm','issuer','key_id','issued_at','not_before','expires_at','request_sha256'}
        and type(p['schema']) is int and p['schema']==1 and p['domain']==DOMAIN and p['audience']==AUDIENCE
        and p['algorithm']=='Ed25519' and p['request_sha256']==request_pin,'protected binding')
    for k in ('issuer','key_id'):
        require(type(p[k]) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',p[k]) is not None,'issuer/key')
    i,n,x=(p[k] for k in ('issued_at','not_before','expires_at'))
    require(all(type(t) is int and 0<=t<=253402300799 for t in (i,n,x)) and i<=n<x and x-i<=300,'validity structure')
    s=e['signature_b64'];require(type(s) is str and len(s)==88,'signature encoding')
    b=base64.b64decode(s,validate=True);require(len(b)==64 and base64.b64encode(b).decode('ascii')==s,'signature encoding')
    return sha(canonical(p))

def admit(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,
          complete_pin,claims_pin,wheel_pin,diagnostic_pin,command_pin,request_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','diagnostic_bundle','request','envelope'} and type(d['schema']) is int
        and d['schema']==1 and d['scope']==SCOPE and pin(request_pin) and sha(canonical(d['request']))==request_pin,'admission schema')
    protected=envelope(d['envelope'],request_pin)
    data=canonical(d['diagnostic_bundle'])
    out=prepare(data,sha(data),proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,
        complete_pin,claims_pin,wheel_pin,diagnostic_pin,command_pin,cli=cli)
    require(out['request_sha256']==request_pin and canonical(out['request'])==canonical(d['request']),'recomputed dispatch subject')
    # The final decision is deliberately not a capability. No permitted branch
    # exists even for correctly formatted external signatures and coherent claims.
    return dict(out,phase='pre-dispatch-denied',bundle_sha256=bundle_pin,
        protected_sha256=protected,signature_structure_checked=True)

def main():
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated CLI')
        p=ROOT/NAME;require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==p,'entry')
        for q in (*reversed(p.parents),p):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        a=sys.argv[1:];require(bool(a) and a[0] in ('prepare','admit') and len(a)==(13 if a[0]=='prepare' else 14)
            and all(pin(x) for x in a[1:]),'CLI arguments')
        raw=sys.stdin.buffer.read(LIMIT+1);out=(prepare if a[0]=='prepare' else admit)(raw,*a[1:],cli=True);code=2
    except ERRORS:
        out=dict(scope=SCOPE,status='REJECTED',admission='DENIED',phase='pre-dispatch-rejected',
            dispatch_state='not-dispatched',signature_structure_checked=False,missing_trust_reasons=list(TRUST_MISSING),**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())

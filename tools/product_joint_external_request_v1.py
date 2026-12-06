"""One denied operation authorization subject for proof and three asset claims.

No live service, trust store, clock, revocation or replay ledger. Fixed public
metadata and a synthetic witness only. Separate digest arguments commit bytes,
not independently authenticated origins. The v1 external authorization domain
is not reused: this proposed signing subject also binds asset claim bytes.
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
NAME='product_joint_external_request_v1.py'
AUTH='product_external_operation_authorization_intake_v1.py'
MODEL='product_external_model_claim_intake_v1.py'
DICTIONARY='product_external_dictionary_claim_intake_v1.py'
DEPENDENCY='product_external_dependency_claim_intake_v1.py'
PINS={
 AUTH:('6e93b22c035622e901f8198b7f506e8e667b5abd','2038059eca7d1aa2b3aba1e5724e7081403f2abc624f60ccde05c7d2f5aa4070'),
 MODEL:('439a51956b85b31ea0b150a01938a2b9a394e05f','0a0bd0162cfceb00c75c3d8ea3d5d2a2cce780fbe92eeb9c73eff5c0f2f6390a'),
 DICTIONARY:('57f412cabd7996eed9a75d1f1e3b6f832df336bc','019f4ab6cd57a06f61f7508b2798f1c096f304508b3cde926fb21a61e148c137'),
 DEPENDENCY:('54a959c3b6f7944b3125a716030231ab4a4ed4b7','4f5caf5f37d90d0cc1858277daa7af7828334c0d467e0c5c73aafd6f74fb2dd1')}
SCOPE='joint operation proof and external asset claims v1; denied'
DOMAIN='org.lojban-lexigen.joint-external-operation-assets.v1'
AUDIENCE='lojban-lexigen:joint-operation-assets:v1'
LIMIT=2**20
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    redistribution_authorized=False,external_authorization_verified=False,signature_authenticated=False,
    issuer_authenticated=False,key_authenticated=False,user_identity_authenticated=False,
    independent_pin_origin_verified=False,trusted_clock_verified=False,revocation_checked=False,
    replay_prevention_verified=False,live_service_state_authenticated=False,service_db_created=False,
    service_db_opened=False,service_invoked=False,actual_rights_authenticated=False,
    actual_dictionary_used=False,actual_model_used=False,artifact_bytes_verified=False,
    selected_closure_verified=False,native_linkage_verified=False,sbom_verified=False,
    runtime_verified=False,formal_quality_verified=False,independent_crypto_verified=False,
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
MISSING=('project_license_owner_decision_absent','private_rust_rights_absent',
    'actual_dictionary_and_snapshot_absent','actual_model_tokenizer_and_conversion_lineage_absent',
    'actual_wheel_archive_rights_absent','actual_dependency_closure_and_onnxruntime_absent',
    'actual_native_sbom_runtime_and_formal_quality_absent')
ERRORS=(ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,
    UnicodeError,OverflowError,RecursionError)

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None and v!='0'*64
def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,'duplicate JSON key');d[k]=v
    return d
def reject(_):raise ValueError('nonfinite')
def parse(raw,digest):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(digest) and sha(raw)==digest,'byte commitment')
    d=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
    require(type(d) is dict and canonical(d)==raw,'canonical input')
    return d
def capture(name):
    require(name in PINS,'source census')
    p=ROOT/'tools'/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    s=p.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p and 0<s.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(s)==ident(a)==ident(b)==ident(z) and s.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==s.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw
def load():
    captured={n:capture(n) for n in PINS};mods={}
    for n in PINS:
        m=types.ModuleType('_joint_'+Path(n).stem);m.__file__=str(ROOT/'tools'/n)
        exec(compile(captured[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT,'source root');mods[n]=m
    return captured,mods
def deny_check(out,m):
    require(type(out) is dict and out['status']=='BLOCKED' and all(out[k] is v for k,v in m.FLAGS.items()),'validator denial')

def prepare(raw,bundle_pin,expected_proof_pin,expected_comparison_pin,expected_selection_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','proof','model','dictionary','dependency'} and type(d['schema']) is int
        and d['schema']==1 and d['scope']==SCOPE,'joint schema')
    require(all(pin(x) for x in (expected_proof_pin,expected_comparison_pin,expected_selection_pin)),'expected pins')
    pb=canonical(d['proof']);require(sha(pb)==expected_proof_pin,'proof commitment')
    proof=d['proof'];rb=canonical(proof['g0_request']);mb=canonical(proof['g0_manifest']);rp,mp=sha(rb),sha(mb)
    # Independently valid claims for another operation or another proof cannot
    # be joined here, even when the outer digest is coherently resealed.
    for role in ('model','dictionary','dependency'):
        require(canonical(d[role]['g0_request'])==rb and canonical(d[role]['g0_manifest'])==mb,'cross-operation claim binding')
    captured,mods=load();A,M,D,P=(mods[n] for n in (AUTH,MODEL,DICTIONARY,DEPENDENCY))
    prior=A.request(pb,expected_proof_pin);w=A.load_witness()
    checked=w.verify(pb,expected_proof_pin,cli=cli)
    require(checked['status']=='CONSISTENT_SYNTHETIC_ONLY' and checked['bundle_sha256']==expected_proof_pin
        and checked['command_sha256']==prior['command_sha256'] and checked['operation']==prior['operation']
        and checked['expected_revision']==prior['expected_revision'] and checked['g0_manifest_sha256']==mp==prior['g0_manifest_sha256']
        and all(checked[k] is v for k,v in w.FLAGS.items()),'actual proof denial')
    bodies={k:canonical(d[k]) for k in ('model','dictionary','dependency')}
    pins={k:sha(v) for k,v in bodies.items()}
    model=M.intake(bodies['model'],pins['model'],rp,mp)
    dictionary=D.intake(bodies['dictionary'],pins['dictionary'],rp,mp,expected_comparison_pin,expected_selection_pin)
    dependency=P.intake(bodies['dependency'],pins['dependency'],rp,mp)
    for k,out,m in (('model',model,M),('dictionary',dictionary,D),('dependency',dependency,P)):
        deny_check(out,m)
        require(out['bundle_sha256']==pins[k] and out['g0_request_sha256']==rp and out['g0_manifest_sha256']==mp
            and out['operation']==prior['operation'],'result binding')
    for role in ('generation','embedding'):
        a,b=model['roles'][role],dependency['roles'][role]
        require(a['selected_wheel_metadata_count']==b['selected_nodes']
            and a['dependency_receipt_sha256']==b['fixed_synthetic_receipt_sha256']
            and a['missing_roots']==b['missing_roots'] and a['unreachable']==b['unreachable'],'cross-validator dependency binding')
    require(dictionary['comparison_pins_sha256']==expected_comparison_pin and dictionary['product_selection_sha256']==expected_selection_pin
        and (dictionary['comparison_field_count'],dictionary['retained_field_count'],dictionary['comparison_only_field_count'],
            dictionary['product_claim_count'])==(13,4,9,8),'dictionary result')
    require({n:capture(n) for n in PINS}==captured,'source changed')
    subject=dict(schema=1,domain=DOMAIN,audience=AUDIENCE,evidence_kind='synthetic-operation-with-external-claims',
        evidence_bundle_sha256=bundle_pin,prior_authorization_request_sha256=sha(canonical(prior)),
        proof_sha256=expected_proof_pin,operation=prior['operation'],expected_revision=prior['expected_revision'],
        nonce=prior['nonce'],command_sha256=prior['command_sha256'],packet_sha256=prior['packet_sha256'],
        approval_sha256=prior['approval_sha256'],action_sha256=prior['action_sha256'],
        selected_candidate_sha256=prior['selected_candidate_sha256'],runtime_input_binding_sha256=prior['runtime_input_binding_sha256'],
        g0_request_sha256=rp,g0_manifest_sha256=mp,asset_bundle_pins=pins,
        dictionary_comparison_pins_sha256=expected_comparison_pin,dictionary_selection_sha256=expected_selection_pin,
        validator_source_pins={n:list(p) for n,p in PINS.items()})
    return dict(scope=SCOPE,status='BLOCKED',phase='request-prepared',bundle_sha256=bundle_pin,proof_sha256=expected_proof_pin,
        request=subject,request_sha256=sha(canonical(subject)),synthetic_evidence_consistent=True,
        asset_claims_metadata_consistent=True,signature_structure_checked=False,signature_verification_attempted=False,
        validity_at_current_time_verified=False,operation=prior['operation'],g0_gates_blocked=8,
        missing_reasons=sorted(set(A.MISSING+tuple(M.MISSING)+tuple(D.MISSING)+tuple(P.MISSING)+MISSING)),
        dependency={k:{x:b[x] for x in ('selected_nodes','missing_roots','unreachable','psutil_selected',
            'unknown_onnx_transitive_closure','bounded_fixed_metadata_complete')} for k,b in dependency['roles'].items()},**FLAGS)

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
    sig=e['signature_b64'];require(type(sig) is str and len(sig)==88,'signature encoding')
    b=base64.b64decode(sig,validate=True)
    require(len(b)==64 and base64.b64encode(b).decode('ascii')==sig,'signature encoding')
    return sha(canonical(p))

def intake(raw,bundle_pin,expected_proof_pin,expected_comparison_pin,expected_selection_pin,expected_joint_request_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','evidence','request','envelope'} and type(d['schema']) is int and d['schema']==1
        and d['scope']==SCOPE and pin(expected_joint_request_pin),'intake schema')
    require(sha(canonical(d['request']))==expected_joint_request_pin,'expected joint subject')
    protected_pin=envelope(d['envelope'],expected_joint_request_pin)
    evidence=canonical(d['evidence'])
    result=prepare(evidence,sha(evidence),expected_proof_pin,expected_comparison_pin,expected_selection_pin,cli=cli)
    require(canonical(d['request'])==canonical(result['request']) and result['request_sha256']==expected_joint_request_pin,'recomputed joint subject')
    return dict(result,phase='external-claim-screened',bundle_sha256=bundle_pin,
        evidence_bundle_sha256=result['bundle_sha256'],protected_sha256=protected_pin,signature_structure_checked=True)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('mode',choices=('prepare','intake'))
    names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256')
    for n in names:p.add_argument('--'+n,action='append',required=True)
    p.add_argument('--expected-joint-request-sha256',action='append')
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated CLI')
        expected=ROOT/'tools'/NAME
        require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'entry')
        for q in (*reversed(expected.parents),expected):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        args=[getattr(a,n.replace('-','_')) for n in names];j=a.expected_joint_request_sha256
        require(all(len(x)==1 for x in args) and ((a.mode=='prepare' and j is None) or
            (a.mode=='intake' and j is not None and len(j)==1)),'argument census')
        raw=sys.stdin.buffer.read(LIMIT+1);params=[x[0] for x in args]
        out=prepare(raw,*params,cli=True) if a.mode=='prepare' else intake(raw,*params,j[0],cli=True)
        code=2
    except ERRORS:
        out=dict(scope=SCOPE,status='REJECTED',signature_verification_attempted=False,**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())

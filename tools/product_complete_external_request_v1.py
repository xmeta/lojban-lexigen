"""Proposed complete external authorization subject; never an authorization.

Actual fixed joint operation, quality plan and SBOM/runtime validators. A new
domain binds both prospective attachments to the same operation. This module
cannot dispatch a service, open a live DB, authenticate a signer or establish
durable replay protection. No arbitrary paths, keys, clock or callbacks.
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
NAME='tools/product_complete_external_request_v1.py'
JOINT='tools/product_joint_external_request_v1.py'
QUALITY='tools/product_external_quality_plan_claim_intake_v1.py'
SBOM='tools/product_external_sbom_runtime_claim_intake_v1.py'
PINS={
 JOINT:('ecba32c4af3977ec8062ef2ff60641ae8641a157','af2d7c4e4ef1a16712cd1a20c90c1f47bb3ea4c7aeca3e4180d19155371ee525'),
 QUALITY:('59d14bef3940250319a90c7b90d016c1bd2e7a8b','9dc2c65d6c7b2f5900513e681dd98792c12781f9513cb787acbe09d1aee77cab'),
 SBOM:('2aa00eaf6a624a55c925d2eaf8bcc50c48eccd18','d62b7787fc14998da4a990ee51f355ccb10405f7c97191fccb188e6d6d89c7b9')}
SCOPE='complete prospective operation and asset authorization request v1; denied'
DOMAIN='org.lojban-lexigen.complete-external-operation.v1'
AUDIENCE='lojban-lexigen:complete-external-operation:v1'
LIMIT=2**20
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    redistribution_authorized=False,external_authorization_verified=False,signature_authenticated=False,
    signature_verification_attempted=False,issuer_authenticated=False,key_authenticated=False,
    user_identity_authenticated=False,independent_pin_origin_verified=False,trusted_clock_verified=False,
    revocation_checked=False,replay_prevention_verified=False,live_service_state_authenticated=False,
    service_db_created=False,service_db_opened=False,service_invoked=False,target_mutation_dispatched=False,
    actual_rights_authenticated=False,actual_dictionary_used=False,actual_model_used=False,
    artifact_bytes_verified=False,selected_closure_verified=False,native_linkage_verified=False,
    sbom_verified=False,runtime_verified=False,formal_quality_verified=False,independent_crypto_verified=False,
    formal_performance_measurements=0,test_data_accessed=False,test_data_created=False,
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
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
    require(name in PINS,'source census');p=ROOT/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p and 0<s.st_size<=65536,'source type')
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
        m=types.ModuleType('_complete_'+Path(n).stem);m.__file__=str(ROOT/n)
        exec(compile(captured[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT,'source root');mods[n]=m
    require(mods[QUALITY].PINS[JOINT]==PINS[JOINT] and mods[SBOM].PIN==PINS[JOINT],'joint source identity')
    return captured,mods
def check(out,module):
    require(type(out) is dict and out['status']=='BLOCKED' and all(out[k] is v for k,v in module.FLAGS.items()),'fixed validator denial')

def prepare(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','joint_evidence','quality','sbom'} and type(d['schema']) is int
        and d['schema']==1 and d['scope']==SCOPE,'complete schema')
    require(all(pin(x) for x in (proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin)),'expected pins')
    q,s=d['quality'],d['sbom']
    require(type(q) is dict and set(q)=={'schema','scope','configuration','measurement','corpus_attachment','binding_sha256'}
        and type(s) is dict and set(s)=={'schema','scope','metadata','binding_sha256'},'attachment census')
    require(sha(canonical(q['measurement']))==measurement_pin and sha(canonical(s['metadata']))==metadata_pin,'attachment commitments')
    captured,mods=load();J,Q,S=(mods[n] for n in (JOINT,QUALITY,SBOM))
    data=d['joint_evidence'];jr=canonical(data)
    j=J.prepare(jr,sha(jr),proof_pin,comparison_pin,selection_pin,cli=cli)
    check(j,J);require(j['request_sha256']==joint_pin and j['proof_sha256']==proof_pin,'joint commitment')
    qb=canonical(dict(q,joint_evidence=data));sb=canonical(dict(s,joint_evidence=data))
    quality=Q.intake(qb,sha(qb),proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,cli=cli)
    sbom=S.intake(sb,sha(sb),proof_pin,comparison_pin,selection_pin,joint_pin,metadata_pin,cli=cli)
    for out,module,b in ((quality,Q,qb),(sbom,S,sb)):
        check(out,module)
        require(out['bundle_sha256']==sha(b) and out['joint_request_sha256']==joint_pin
            and out['operation']==j['operation'],'same-operation result binding')
    require(quality['measurement_bundle_sha256']==measurement_pin and sbom['metadata_bundle_sha256']==metadata_pin
        and quality['prospective_plan_metadata_consistent'] is True and sbom['selected_sbom_metadata_consistent'] is True
        and (quality['development_groups'],quality['test_groups'],quality['strata'],quality['bootstrap_resamples'])==(96,144,6,10000)
        and sbom['roles']['generation']['selected_metadata_components']==34
        and sbom['roles']['generation']['selected_active_edges']==43
        and sbom['roles']['embedding']['selected_metadata_components']==25
        and sbom['roles']['embedding']['selected_active_edges']==25
        and sbom['roles']['embedding']['missing_roots']==['onnxruntime'],'semantic result')
    require({n:capture(n) for n in PINS}==captured,'source changed')
    subject=dict(schema=1,domain=DOMAIN,audience=AUDIENCE,evidence_kind='synthetic-operation-with-prospective-external-claims',
        evidence_bundle_sha256=bundle_pin,joint_request_sha256=joint_pin,joint_request=j['request'],
        quality_bundle_sha256=sha(qb),sbom_runtime_bundle_sha256=sha(sb),
        measurement_bundle_sha256=measurement_pin,configuration_sha256=quality['configuration_sha256'],
        corpus_attachment_sha256=quality['corpus_attachment_sha256'],preregistration_manifest_sha256=quality['preregistration_manifest_sha256'],
        measurement_plan_sha256=quality['measurement_plan_sha256'],selected_sbom_sha256=sbom['selected_sbom_sha256'],
        metadata_bundle_sha256=metadata_pin,native_claims_sha256=sbom['native_claims_sha256'],runtime_claims_sha256=sbom['runtime_claims_sha256'],
        quality_validation_sha256=sha(canonical(quality)),sbom_validation_sha256=sha(canonical(sbom)),
        validator_source_pins={n:list(p) for n,p in PINS.items()})
    return dict(scope=SCOPE,status='BLOCKED',phase='request-prepared',bundle_sha256=bundle_pin,
        request=subject,request_sha256=sha(canonical(subject)),operation=j['operation'],g0_gates_blocked=8,
        all_prospective_claims_consistent=True,signature_structure_checked=False,admission='DENIED',
        missing_reasons=sorted(set(j['missing_reasons']+quality['missing_reasons']+sbom['missing_reasons']+
            ['trusted_issuer_key_registry_absent','independent_signature_trust_root_absent','trusted_clock_absent',
             'revocation_source_absent','persistent_replay_ledger_absent','live_service_identity_absent'])),**FLAGS)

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

def intake(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,request_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','evidence','request','envelope'} and type(d['schema']) is int
        and d['schema']==1 and d['scope']==SCOPE and pin(request_pin),'intake schema')
    require(sha(canonical(d['request']))==request_pin,'expected complete subject')
    protected_pin=envelope(d['envelope'],request_pin)
    evidence=canonical(d['evidence'])
    result=prepare(evidence,sha(evidence),proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,cli=cli)
    require(canonical(d['request'])==canonical(result['request']) and result['request_sha256']==request_pin,'recomputed complete subject')
    # The operation boundary deliberately has no service adapter. Even a
    # perfectly structured envelope cannot reach a mutating call.
    return dict(result,phase='pre-dispatch-denied',bundle_sha256=bundle_pin,
        evidence_bundle_sha256=result['bundle_sha256'],protected_sha256=protected_pin,signature_structure_checked=True)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('mode',choices=('prepare','intake'))
    names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
        'expected-joint-request-sha256','expected-measurement-sha256','expected-metadata-sha256')
    for n in names:p.add_argument('--'+n,action='append',required=True)
    p.add_argument('--expected-complete-request-sha256',action='append')
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated CLI')
        expected=ROOT/NAME;require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'entry')
        for q in (*reversed(expected.parents),expected):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        args=[getattr(a,n.replace('-','_')) for n in names];k=a.expected_complete_request_sha256
        require(all(len(x)==1 for x in args) and ((a.mode=='prepare' and k is None) or
            (a.mode=='intake' and k is not None and len(k)==1)),'argument census')
        raw=sys.stdin.buffer.read(LIMIT+1);params=[x[0] for x in args]
        out=prepare(raw,*params,cli=True) if a.mode=='prepare' else intake(raw,*params,k[0],cli=True)
        code=2
    except ERRORS:
        out=dict(scope=SCOPE,status='REJECTED',admission='DENIED',**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())

"""Wheel-specific prospective claims bound to the complete external subject.

Reuses the actual fixed wheel/provenance ledger projection and complete request.
No wheel archive, install, signer authentication, rights or dispatch. The
subject is a new domain; earlier complete envelopes cannot cover these claims.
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
NAME='tools/product_wheel_claim_subject_v1.py'
COMPLETE='tools/product_complete_external_request_v1.py'
LEDGER='tools/g0_model_runtime_rights_receipt.py'
PINS={
 COMPLETE:('651efdf6f34755111bb1db7937638b3539dfdf2e','77a01b3e3290aa5a230509d62f1167eb7abcd568f0a50961e80a2849827d718a'),
 LEDGER:('2a081e971ef58e4fdac055461c4d6659e152be65','efdaaafb80a92b9706ed0222c32484983a16927237565987e0f103cec7f741f7')}
SCOPE='wheel-specific prospective external operation subject v1; denied'
DOMAIN='org.lojban-lexigen.wheel-claim-operation.v1'
AUDIENCE='lojban-lexigen:wheel-claim-operation:v1'
CLAIM_SCOPE='selected wheel external archive provenance and purpose claims; unverified'
ROLES=('generation','embedding')
PURPOSES=('execute','redistribute')
EVIDENCE_ROLES=('archive_notice_manifest','third_party_notice_census','independent_crypto_receipt','source_build_binding')
LIMIT=2**20
FLAGS=dict(production_authorized=False,execution_authorized=False,redistribution_authorized=False,mutation_authorized=False,
 external_authorization_verified=False,signature_authenticated=False,signature_verification_attempted=False,
 issuer_authenticated=False,key_authenticated=False,trusted_clock_verified=False,revocation_checked=False,
 replay_prevention_verified=False,independent_pin_origin_verified=False,claimant_authenticated=False,
 actual_archive_notice_verified=False,actual_third_party_notice_census_verified=False,actual_source_build_binding_verified=False,
 independent_crypto_verified=False,actual_wheel_payload_verified=False,actual_wheel_rights_authenticated=False,
 actual_install_verified=False,selected_closure_verified=False,native_linkage_verified=False,sbom_verified=False,
 runtime_verified=False,formal_quality_verified=False,service_invoked=False,service_db_opened=False,
 service_db_created=False,target_mutation_dispatched=False,test_data_accessed=False,test_data_created=False,
 formal_performance_measurements=0,formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
ERRORS=(ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError)

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def sha(b):return hashlib.sha256(b).hexdigest()
def pin(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None and v!='0'*64
def identity(v):return type(v) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9._:-]{0,127}',v) is not None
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
    raw={n:capture(n) for n in PINS};mods={}
    for n in PINS:
        m=types.ModuleType('_fixed_wheel_'+Path(n).stem);m.__file__=str(ROOT/n)
        exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT,'source root');mods[n]=m
    return raw,mods

def projection(evidence,L):
    """Actual prior 35-wheel ledger check, exact selected role census."""
    dependency=evidence['joint_evidence']['dependency']
    rows={};role_names={};projections={}
    for role,count in (('generation',34),('embedding',25)):
        receipt=dependency['roles'][role]['receipt']
        out=L.wheel_rights_projection(receipt)
        require(out['selected_wheel_metadata_identity_count']==count and out['provenance_ledger_metadata_identity_count']==35
            and out['provenance_sidecar_identity_count']==35 and out['provenance_publish_metadata_counts']=={
                'present-metadata-only':15,'missing':19,'external-index':1}
            and out['independent_crypto_verified'] is False and out['selected_wheel_execution_permissions']==0
            and out['selected_wheel_redistribution_permissions']==0,'fixed ledger denial')
        selected=out['selected_wheel_ledger_rows'];names=[]
        for r in selected:
            name=r['name'];require(name not in names,'duplicate selected wheel');names.append(name)
            require(name not in rows or canonical(rows[name])==canonical(r),'conflicting shared wheel')
            rows[name]=r
        role_names[role]=sorted(names);projections[role]=sha(canonical(out))
    require(len(rows)==35,'selected union census')
    return dict(schema=1,scope=CLAIM_SCOPE,roles=role_names,rows=rows,role_projection_sha256=projections)

def check_claims(claims,prior_pin,projection):
    require(type(claims) is dict and set(claims)=={'schema','scope','complete_request_sha256','projection_sha256','producer','wheels'}
        and type(claims['schema']) is int and claims['schema']==1 and claims['scope']==CLAIM_SCOPE
        and claims['complete_request_sha256']==prior_pin and claims['projection_sha256']==sha(canonical(projection))
        and identity(claims['producer']),'claim scope/binding')
    wheels=claims['wheels'];rows=projection['rows']
    require(type(wheels) is dict and set(wheels)==set(rows),'wheel claim census')
    counts={p:{v:0 for v in ('allow','deny','unknown')} for p in PURPOSES}
    evcounts={k:0 for k in EVIDENCE_ROLES}
    # No claim may substitute the known public metadata projection, wheel
    # digest, or another evidence role for its supposed external evidence.
    known={sha(canonical(projection)),prior_pin}
    for r in rows.values():
        known.update((r['wheel_sha256'],r['metadata_sha256'],sha(canonical(r))))
    used=set()
    def evidence_pin(value):
        require(pin(value) and value not in known and value not in used,'distinct external evidence commitment')
        used.add(value)
    for name,r in rows.items():
        w=wheels[name]
        require(type(w) is dict and set(w)=={'wheel_identity_sha256','selected_roles','claimant','evidence','purposes'}
            and w['wheel_identity_sha256']==sha(canonical(r))
            and w['selected_roles']==[role for role in ROLES if name in projection['roles'][role]]
            and identity(w['claimant']) and w['claimant'].casefold()!=claims['producer'].casefold(),'wheel/role/claimant binding')
        evidence=w['evidence'];rights=w['purposes']
        require(type(evidence) is dict and set(evidence)==set(EVIDENCE_ROLES)
            and type(rights) is dict and set(rights)==set(PURPOSES),'evidence/purpose census')
        for role,v in evidence.items():
            require(type(v) is dict and set(v)=={'state','sha256'} and v['state'] in ('absent','unverified-claim'),'evidence state')
            if v['state']=='absent':require(v['sha256'] is None,'absent commitment')
            else:evidence_pin(v['sha256']);evcounts[role]+=1
        for purpose,v in rights.items():
            require(type(v) is dict and set(v)=={'decision','receipt_sha256'}
                and v['decision'] in ('allow','deny','unknown'),'purpose decision')
            if v['decision']=='unknown':require(v['receipt_sha256'] is None,'unknown rights receipt')
            else:evidence_pin(v['receipt_sha256'])
            # An allow claim must at least name all four distinct evidence
            # commitments. Even then it is not authenticated permission.
            if v['decision']=='allow':
                require(all(x['state']=='unverified-claim' for x in evidence.values()),'allow claim missing evidence')
            counts[purpose][v['decision']]+=1
    return counts,evcounts

def prepare(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','complete_evidence','wheel_claims'} and type(d['schema']) is int and d['schema']==1
        and d['scope']==SCOPE and all(pin(x) for x in (proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin)),
        'wheel subject schema')
    require(sha(canonical(d['wheel_claims']))==claims_pin,'external claim commitment')
    captured,mods=load();A,L=(mods[n] for n in (COMPLETE,LEDGER))
    e=d['complete_evidence'];b=canonical(e)
    prior=A.prepare(b,sha(b),proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,cli=cli)
    require(prior['status']=='BLOCKED' and prior['admission']=='DENIED' and prior['request_sha256']==complete_pin
        and all(prior[k] is v for k,v in A.FLAGS.items()),'prior complete subject denial')
    p=projection(e,L);counts,evcounts=check_claims(d['wheel_claims'],complete_pin,p)
    require({n:capture(n) for n in PINS}==captured,'source changed')
    subject=dict(schema=1,domain=DOMAIN,audience=AUDIENCE,evidence_kind='synthetic-operation-with-unverified-wheel-claims',
        complete_request_sha256=complete_pin,complete_request=prior['request'],evidence_bundle_sha256=bundle_pin,
        wheel_projection_sha256=sha(canonical(p)),wheel_claims_sha256=claims_pin,
        selected_role_projection_sha256=p['role_projection_sha256'],validator_source_pins={n:list(v) for n,v in PINS.items()})
    return dict(scope=SCOPE,status='BLOCKED',admission='DENIED',phase='request-prepared',bundle_sha256=bundle_pin,
        request=subject,request_sha256=sha(canonical(subject)),operation=prior['operation'],g0_gates_blocked=8,
        selected_role_counts={r:len(p['roles'][r]) for r in ROLES},selected_union_count=len(p['rows']),
        external_purpose_claim_counts=counts,unverified_evidence_commitment_counts=evcounts,
        wheel_archive_notice_audit='0/35',wheel_execution_permission='0/35',wheel_redistribution_permission='0/35',
        signature_structure_checked=False,missing_reasons=sorted(set(prior['missing_reasons']+
          ['actual_archive_and_third_party_notice_census_absent','actual_source_build_binding_absent',
           'independent_crypto_and_wheel_rights_authentication_absent'])),**FLAGS)

def intake(raw,bundle_pin,proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin,request_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','evidence','request','envelope'} and type(d['schema']) is int and d['schema']==1
        and d['scope']==SCOPE and pin(request_pin) and sha(canonical(d['request']))==request_pin,'intake schema')
    e=d['envelope'];require(type(e) is dict and set(e)=={'protected','signature_b64'},'envelope schema')
    p=e['protected']
    require(type(p) is dict and set(p)=={'schema','domain','audience','algorithm','issuer','key_id','issued_at','not_before','expires_at','request_sha256'}
        and type(p['schema']) is int and p['schema']==1 and p['domain']==DOMAIN and p['audience']==AUDIENCE
        and p['algorithm']=='Ed25519' and p['request_sha256']==request_pin and identity(p['issuer']) and identity(p['key_id']),'protected binding')
    i,n,x=(p[k] for k in ('issued_at','not_before','expires_at'))
    require(all(type(t) is int and 0<=t<=253402300799 for t in (i,n,x)) and i<=n<x and x-i<=300,'validity structure')
    sig=e['signature_b64'];require(type(sig) is str and len(sig)==88,'signature encoding')
    b=base64.b64decode(sig,validate=True);require(len(b)==64 and base64.b64encode(b).decode('ascii')==sig,'signature encoding')
    evidence=canonical(d['evidence'])
    result=prepare(evidence,sha(evidence),proof_pin,comparison_pin,selection_pin,joint_pin,measurement_pin,metadata_pin,complete_pin,claims_pin,cli=cli)
    require(canonical(d['request'])==canonical(result['request']) and result['request_sha256']==request_pin,'recomputed wheel subject')
    return dict(result,phase='pre-dispatch-denied',bundle_sha256=bundle_pin,
        evidence_bundle_sha256=result['bundle_sha256'],protected_sha256=sha(canonical(p)),signature_structure_checked=True)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('mode',choices=('prepare','intake'))
    names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
        'expected-joint-request-sha256','expected-measurement-sha256','expected-metadata-sha256',
        'expected-complete-request-sha256','expected-wheel-claims-sha256')
    for n in names:p.add_argument('--'+n,action='append',required=True)
    p.add_argument('--expected-wheel-request-sha256',action='append')
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated CLI')
        expected=ROOT/NAME;require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'entry')
        for q in (*reversed(expected.parents),expected):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        args=[getattr(a,n.replace('-','_')) for n in names];k=a.expected_wheel_request_sha256
        require(all(len(x)==1 for x in args) and ((a.mode=='prepare' and k is None) or
            (a.mode=='intake' and k is not None and len(k)==1)),'argument census')
        raw=sys.stdin.buffer.read(LIMIT+1);params=[x[0] for x in args]
        out=prepare(raw,*params,cli=True) if a.mode=='prepare' else intake(raw,*params,k[0],cli=True);code=2
    except ERRORS:
        out=dict(scope=SCOPE,status='REJECTED',admission='DENIED',**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())

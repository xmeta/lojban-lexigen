"""Operation-bound external model metadata claims v1; never rights admission.

No model or wheel payload, arbitrary path, trust key, or runtime dispatch.
The synthetic dependency receipts are independently reconstructed and compared
to the fixed operation G0 manifest; they are not external artifact evidence.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='product_external_model_claim_intake_v1.py'
G0='product_g0_input_preflight_v3.py'
MODEL='g0_model_runtime_rights_receipt.py'
PINS={
 G0:('0b22def3eac674657c5176d8bc7fce531314d038','8fa11bcef31b0e3072e1e9bb0ee4ae1e701964953118b1926b5076837ee63bab'),
 MODEL:('2a081e971ef58e4fdac055461c4d6659e152be65','efdaaafb80a92b9706ed0222c32484983a16927237565987e0f103cec7f741f7'),
}
SCOPE='operation-bound external model metadata claim intake v1; denied'
ROLES={'generation':'qwen/0.6b','embedding':'bekko/a8m'}
LIMIT=262144
FLAGS=dict(production_authorized=False,execution_authorized=False,redistribution_authorized=False,
 mutation_authorized=False,rights_authenticated=False,claimant_authenticated=False,
 independent_pin_origin_verified=False,external_model_metadata_authenticated=False,
 actual_model_used=False,actual_payload_verified=False,actual_install_verified=False,
 conversion_lineage_verified=False,training_data_rights_verified=False,
 selected_closure_verified=False,native_linkage_verified=False,sbom_verified=False,
 runtime_verified=False,independent_crypto_verified=False,formal_g0_accepted=False,
 formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
MISSING=['external_claimant_trust_root_absent','model_payload_and_conversion_lineage_unverified',
 'wheel_archive_and_permissions_unverified','onnxruntime_missing','g0_blocked']

def require(ok,why):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')
def unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,'duplicate JSON key');out[k]=v
    return out
def reject(_):raise ValueError('nonfinite JSON')
def parse(raw,pin):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and type(pin) is str and sha(raw)==pin,'byte commitment')
    d=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
    require(type(d) is dict and canonical(d)==raw,'canonical object')
    return d
def capture(name):
    require(name in PINS,'fixed source census')
    p=ROOT/'tools'/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    st=p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p and 0<st.st_size<=65536,'source type')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_nlink,getattr(s,'st_file_attributes',0))
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(identity(st)==identity(a)==identity(b)==identity(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS};mods={}
    for n in PINS:
        m=types.ModuleType('_fixed_external_model_'+Path(n).stem);m.__file__=str(ROOT/'tools'/n)
        exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT,'source root');mods[n]=m
    return mods[G0],mods[MODEL]

def binding(request_pin,manifest_pin,role,selection_pin,claim_pins):
    """Exact external claim attachment; a commitment, not issuer authentication."""
    return dict(schema=1,scope=SCOPE,evidence_kind='external-claim',
        g0_request_sha256=request_pin,g0_manifest_sha256=manifest_pin,role=role,
        profile=ROLES[role],selection_sha256=selection_pin,claim_pins=claim_pins)

def intake(bundle_bytes,bundle_pin,expected_request_pin,expected_manifest_pin):
    d=parse(bundle_bytes,bundle_pin)
    require(set(d)=={'schema','scope','g0_request','g0_manifest','roles'} and type(d['schema']) is int
        and d['schema']==1 and d['scope']==SCOPE,'bundle schema')
    rb=canonical(d['g0_request']);mb=canonical(d['g0_manifest'])
    require(sha(rb)==expected_request_pin and sha(mb)==expected_manifest_pin,'expected operation pins')
    require(type(d['roles']) is dict and set(d['roles'])==set(ROLES),'role census')
    g,m=load()
    checked=g.validate(request_bytes=rb,request_pin=expected_request_pin,manifest_bytes=mb,manifest_pin=expected_manifest_pin)
    require(checked['status']=='BLOCKED' and checked['manifest_pin']==expected_manifest_pin
        and checked['operation']==d['g0_request']['operation'] and checked['gates_blocked']==8
        and all(checked[k] is val for k,val in g.FLAGS.items()),'G0 denial')
    profiles=m.profiles()
    # Reconstruct actual fixed dependency receipts independently, never ask the
    # external claimant to provide a wheel path or assert closure completeness.
    mods=g.load();k=mods[g.KNOWN];bekko,partial=k.build();_,sem=k.load()
    deps={'generation':g.generation(sem,k.ENV),'embedding':bekko}
    require(partial['selected_nodes']==25 and partial['missing_selected_roots']==['onnxruntime']
        and partial['unreachable_supplied_nodes']==[] and partial['complete_closure_metadata_consistent'] is False
        and 'psutil' in partial['reachable_supplied_nodes'],'Bekko partial dependency')
    results={}
    for role,profile in ROLES.items():
        row=d['roles'][role]
        require(type(row) is dict and set(row)=={'selection','claims','binding'},'role schema')
        s=row['selection'];claims=row['claims'];expected=profiles[profile]
        require(type(s) is dict and s['evidence_kind']=='external-claim' and s['profile']==profile
            and s['conversion_lineage']=={'status':'unknown'},'external profile and lineage scope')
        # Each configured file is an identifier only. No caller paths are read.
        require(type(claims) is dict and set(claims)=={p+'|'+purpose for p in expected['files']
            for purpose in ('execute','redistribute')},'purpose claim census')
        sb=canonical(s);sp=sha(sb);cb={key:canonical(value) for key,value in claims.items()}
        pins={key:sha(raw) for key,raw in cb.items()}
        require(canonical(row['binding'])==canonical(binding(expected_request_pin,expected_manifest_pin,role,sp,pins)),
            'operation claim attachment')
        result=m.validate(selection_bytes=sb,selection_sha256=sp,claim_bytes=cb,claim_pins=pins)
        require(result['metadata_consistent'] is True and result['evidence_kind']=='external-claim'
            and result['profile']==profile and result['file_references']==len(expected['files'])
            and result['rights_claims']==2*len(expected['files'])
            and all(result[x] is False for x in ('claimant_authenticated','rights_authenticated','actual_payload_verified',
                'conversion_lineage_verified','training_data_rights_verified','execution_authorized',
                'redistribution_authorized','selected_release_profile_frozen','formal_g0_accepted')),'model claim denial')
        dep=deps[role];manifest=d['g0_manifest'][role]
        require(manifest['model_profile']==profile and dep['target_sha256']==manifest['target_sha256']
            and dep['receipt_sha256']==manifest['dependency_receipt_sha256'],'dependency manifest binding')
        projection=m.wheel_rights_projection(json.loads(dep['receipt_bytes']))
        count=34 if role=='generation' else 25
        require(projection['selected_wheel_metadata_identity_count']==count==manifest['selected_wheel_metadata_count']
            and sha(canonical(projection))==manifest['wheel_projection_sha256']
            and projection['provenance_ledger_metadata_identity_count']==35
            and projection['selected_wheel_execution_permissions']==projection['selected_wheel_redistribution_permissions']==0
            and projection['independent_crypto_verified'] is False,'wheel projection')
        results[role]=dict(profile=profile,file_references=result['file_references'],rights_claims=result['rights_claims'],
            rights_claim_decision_counts=result['rights_claim_decision_counts'],selection_sha256=sp,claim_pins=pins,
            operation_attachment_sha256=sha(canonical(row['binding'])),claim_validation_sha256=sha(canonical(result)),
            dependency_receipt_sha256=dep['receipt_sha256'],wheel_projection_sha256=sha(canonical(projection)),
            selected_wheel_metadata_count=count,synthetic_dependency_metadata_complete=role=='generation',
            missing_roots=[] if role=='generation' else ['onnxruntime'],unreachable=[],
            actual_rights_authenticated=False,actual_payload_verified=False,execution_authorized=False,
            redistribution_authorized=False)
    for n in PINS:capture(n)
    return dict(scope=SCOPE,status='BLOCKED',external_claim_metadata_consistent=True,
        evidence_kind='external-claim',bundle_sha256=bundle_pin,g0_request_sha256=expected_request_pin,
        g0_manifest_sha256=expected_manifest_pin,operation=checked['operation'],roles=results,
        dependency_evidence_kind='synthetic',missing_trust_reasons=MISSING,**FLAGS)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    for arg in ('bundle-sha256','expected-request-sha256','expected-manifest-sha256'):
        p.add_argument('--'+arg,action='append',required=True)
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated')
        expected=ROOT/'tools'/NAME
        require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'entry')
        for q in (*reversed(expected.parents),expected):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        args=(a.bundle_sha256,a.expected_request_sha256,a.expected_manifest_sha256)
        require(all(len(x)==1 for x in args),'duplicate pin')
        out=intake(sys.stdin.buffer.read(LIMIT+1),*(x[0] for x in args));code=2
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError):
        out=dict(scope=SCOPE,status='REJECTED',external_claim_metadata_consistent=False,
            missing_trust_reasons=MISSING,**FLAGS);code=1
    print(canonical(out).decode('utf8'),flush=True)
    return code
if __name__=='__main__':sys.exit(main())


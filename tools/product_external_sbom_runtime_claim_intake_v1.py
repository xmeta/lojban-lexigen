"""Joint-operation selected wheel SBOM projection and native/runtime claims.

This is not SPDX/CycloneDX or an installed SBOM. The actual prior dependency
validator is invoked by the fixed joint verifier. Binary/native component
membership and linkage are unknown; per-wheel external commitments are not
their contents or permission. No actual environment inspection or payload.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='tools/product_external_sbom_runtime_claim_intake_v1.py'
JOINT='tools/product_joint_external_request_v1.py'
PIN=('23c0a76d1a4347bb4a126ea8e4092a2a1b1d4b7b','1402c760b1671df6e4933dabef361614df40d4df5fd578e2ed9efe32829c22ac')
SCOPE='joint operation external selected wheel sbom and runtime claim intake v1; denied'
SBOM_SCOPE='fixed selected wheel metadata graph projection; not installed sbom'
NATIVE_SCOPE='unverified per-selected-wheel native evidence commitments'
RUNTIME_SCOPE='unverified target environment and runtime evidence commitments'
ROLES=('generation','embedding')
LIMIT=2**20
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    redistribution_authorized=False,external_authorization_verified=False,independent_pin_origin_verified=False,
    actual_payload_verified=False,artifact_bytes_verified=False,actual_install_verified=False,selected_closure_verified=False,
    native_component_membership_known=False,native_linkage_verified=False,sbom_verified=False,installed_sbom_complete=False,
    target_environment_authenticated=False,runtime_verified=False,actual_rights_authenticated=False,
    independent_crypto_verified=False,formal_quality_verified=False,formal_g0_accepted=False,formal_gate=False,
    freeze=False,freeze_allowed=False,gold_set_count=0,service_invoked=False)
MISSING=('actual_wheel_archives_absent','installed_component_and_file_census_absent','actual_native_linkage_absent',
    'actual_installed_sbom_absent','actual_environment_and_runtime_observation_absent',
    'onnxruntime_root_and_transitive_closure_absent','independent_claim_origin_and_rights_absent','g0_blocked')
ERRORS=(ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError)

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
def capture():
    p=ROOT/JOINT
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p and 0<s.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(s)==ident(a)==ident(b)==ident(z) and s.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==s.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PIN,'source pin')
    return raw
def load():
    raw=capture();j=types.ModuleType('_fixed_sbom_joint');j.__file__=str(ROOT/JOINT)
    exec(compile(raw,j.__file__,'exec',dont_inherit=True),j.__dict__)
    require(j.ROOT==ROOT,'source root');return raw,j

def project(evidence):
    """Metadata projection only. Semantic validation occurs in intake()."""
    dep=evidence['dependency'];manifest=dep['g0_manifest'];roles={}
    for role in ROLES:
        row=dep['roles'][role];receipt=row['receipt'];target=row['target']
        components=[{k:n[k] for k in ('name','version','filename','wheel_sha256','metadata_sha256')} for n in receipt['nodes']]
        require(len(components)==len({x['name'] for x in components}),'duplicate component')
        edges=[{k:e[k] for k in ('parent','index','requirement','child')} for e in receipt['decisions'] if e['marker_decision']=='active']
        require(len(edges)==len({(e['parent'],e['index']) for e in edges}),'duplicate edge')
        roles[role]=dict(profile=target['profile'],target_sha256=row['binding']['target_sha256'],
            external_receipt_sha256=row['binding']['receipt_sha256'],
            fixed_receipt_sha256=manifest[role]['dependency_receipt_sha256'],
            fixed_wheel_rights_projection_sha256=manifest[role]['wheel_projection_sha256'],
            missing_roots=manifest[role]['missing_roots'],unreachable=manifest[role]['unreachable'],
            components=components,active_edges=edges)
    return dict(schema=1,scope=SBOM_SCOPE,evidence_kind='external-claim',roles=roles)

def binding(joint_pin,sbom_pin,native_pin,runtime_pin):
    return sha(canonical(dict(scope=SCOPE,joint_request_sha256=joint_pin,selected_sbom_sha256=sbom_pin,
        native_claims_sha256=native_pin,runtime_claims_sha256=runtime_pin)))

def intake(raw,bundle_pin,expected_proof_pin,expected_comparison_pin,expected_selection_pin,expected_joint_request_pin,
        expected_metadata_pin,*,cli=False):
    d=parse(raw,bundle_pin)
    require(set(d)=={'schema','scope','joint_evidence','metadata','binding_sha256'} and type(d['schema']) is int
        and d['schema']==1 and d['scope']==SCOPE,'schema')
    require(all(pin(x) for x in (expected_proof_pin,expected_comparison_pin,expected_selection_pin,expected_joint_request_pin,
        expected_metadata_pin)),'expected pins')
    data=d['joint_evidence'];metadata=d['metadata']
    require(type(metadata) is dict and set(metadata)=={'selected_sbom','native','runtime'}
        and sha(canonical(metadata))==expected_metadata_pin,'metadata commitment')
    sbom=project(data);sb=sha(canonical(sbom))
    require(canonical(metadata['selected_sbom'])==canonical(sbom),'exact selected sbom projection')
    n,r=metadata['native'],metadata['runtime']
    for row,scope in ((n,NATIVE_SCOPE),(r,RUNTIME_SCOPE)):
        require(type(row) is dict and set(row)=={'schema','scope','evidence_kind','selected_sbom_sha256','roles'}
            and type(row['schema']) is int and row['schema']==1 and row['scope']==scope and row['evidence_kind']=='external-claim'
            and row['selected_sbom_sha256']==sb and type(row['roles']) is dict and set(row['roles'])==set(ROLES),'claim scope')
    report={}
    for role in ROLES:
        selected=sbom['roles'][role];components={x['name']:x for x in selected['components']}
        native=n['roles'][role];runtime=r['roles'][role]
        require(type(native) is dict and set(native)==set(components),'native component claim census')
        supplied=0
        for name,row in native.items():
            x=components[name]
            require(type(row) is dict and set(row)=={'wheel_sha256','state','native_file_manifest_sha256','linkage_receipt_sha256'}
                and row['wheel_sha256']==x['wheel_sha256'] and type(row['state']) is str and row['state'] in ('absent','unverified-claim'),
                'native claim binding')
            a,b=row['native_file_manifest_sha256'],row['linkage_receipt_sha256']
            if row['state']=='absent':require(a is None and b is None,'absent native claim')
            else:
                require(pin(a) and pin(b) and len({a,b,x['wheel_sha256'],x['metadata_sha256'],sb})==5,'native commitments')
                supplied+=1
        require(type(runtime) is dict and set(runtime)=={'target','state','environment_observation_sha256',
            'installed_sbom_sha256','runtime_observation_sha256'} and
            canonical(runtime['target'])==canonical(data['dependency']['roles'][role]['target'])
            and type(runtime['state']) is str and runtime['state'] in ('absent','unverified-claim'),'runtime target binding')
        values=[runtime[k] for k in ('environment_observation_sha256','installed_sbom_sha256','runtime_observation_sha256')]
        if runtime['state']=='absent':require(all(x is None for x in values),'absent runtime claim')
        else:require(all(pin(x) for x in values) and len(set(values+[sb,selected['external_receipt_sha256']]))==5,'runtime commitments')
        report[role]=dict(selected_metadata_components=len(components),selected_active_edges=len(selected['active_edges']),
            missing_roots=selected['missing_roots'],unreachable=selected['unreachable'],
            native_commitments_supplied=supplied,native_commitments_absent=len(components)-supplied,
            native_component_membership_known=False,runtime_claim_state=runtime['state'],installed_sbom_verified=False)
    np,rp=sha(canonical(n)),sha(canonical(r))
    require(d['binding_sha256']==binding(expected_joint_request_pin,sb,np,rp),'operation metadata attachment')
    source,j=load();evidence=canonical(data)
    result=j.prepare(evidence,sha(evidence),expected_proof_pin,expected_comparison_pin,expected_selection_pin,cli=cli)
    require(result['status']=='BLOCKED' and result['request_sha256']==expected_joint_request_pin and
        all(result[k] is v for k,v in j.FLAGS.items()),'joint request denial/binding')
    for role in ROLES:
        v=result['dependency'][role];out=report[role]
        require(out['selected_metadata_components']==v['selected_nodes'] and out['missing_roots']==v['missing_roots']
            and out['unreachable']==v['unreachable'],'validated metadata census')
    require(report['generation']['selected_metadata_components']==34 and report['embedding']['selected_metadata_components']==25
        and report['generation']['selected_active_edges']==43 and report['embedding']['selected_active_edges']==25
        and report['embedding']['missing_roots']==['onnxruntime'] and capture()==source,'fixed projection boundary')
    return dict(scope=SCOPE,status='BLOCKED',bundle_sha256=bundle_pin,joint_request_sha256=expected_joint_request_pin,
        metadata_bundle_sha256=expected_metadata_pin,selected_sbom_sha256=sb,native_claims_sha256=np,runtime_claims_sha256=rp,
        selected_sbom_metadata_consistent=True,external_native_commitments_consistent=True,
        external_runtime_commitments_consistent=True,operation=result['operation'],roles=report,
        wheel_archive_notice_audit='0/35',wheel_execution_permission='0/35',wheel_redistribution_permission='0/35',
        missing_reasons=list(MISSING),**FLAGS)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
        'expected-joint-request-sha256','expected-metadata-sha256')
    for n in names:p.add_argument('--'+n,action='append',required=True)
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'isolated CLI')
        expected=ROOT/NAME;require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==expected,'entry')
        for q in (*reversed(expected.parents),expected):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'entry type')
        args=[getattr(a,n.replace('-','_')) for n in names];require(all(len(x)==1 for x in args),'argument census')
        out=intake(sys.stdin.buffer.read(LIMIT+1),*(x[0] for x in args),cli=True);code=2
    except ERRORS:
        out=dict(scope=SCOPE,status='REJECTED',**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())

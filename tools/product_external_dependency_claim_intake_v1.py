"""Operation-bound external dependency claims; metadata-only and always denied.

The fixed synthetic receipts in G0 are not external provenance. External
receipts must independently pass the prior bounded semantics and match the
exact known-root projection except for their external-claim evidence label.
No package acquisition, solver, environment inspection or rights admission.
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
NAME='product_external_dependency_claim_intake_v1.py'
G0='product_g0_input_preflight_v3.py'
KNOWN='g0_bekko_known_root_projection_v1.py'
PINS={
 G0:('0b22def3eac674657c5176d8bc7fce531314d038','8fa11bcef31b0e3072e1e9bb0ee4ae1e701964953118b1926b5076837ee63bab'),
 KNOWN:('2be5180a6b781d2dc92029f4d348e1b19c612277','1b110cfebbc70dd0ded293b608dc9ae44d598596204897c41f90edfa069c5005'),
}
SCOPE='operation-bound external dependency metadata claim intake v1; denied'
ROLES=('generation','embedding')
LIMIT=524288
FLAGS=dict(production_authorized=False,execution_authorized=False,redistribution_authorized=False,
 mutation_authorized=False,execution_permission=False,redistribution_permission=False,
 rights_authenticated=False,claimant_authenticated=False,independent_pin_origin_verified=False,
 target_environment_authenticated=False,external_dependency_metadata_authenticated=False,
 artifact_bytes_verified=False,actual_install_verified=False,selected_closure_verified=False,
 native_linkage_verified=False,sbom_verified=False,runtime_verified=False,independent_crypto_verified=False,
 general_pep508_pep440_compliance=False,solver_executed=False,onnx_transitive_closure_known=False,
 formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
MISSING=('external_claimant_trust_absent','artifact_bytes_unverified','wheel_rights_unverified',
 'target_environment_unverified','onnxruntime_missing','onnx_transitive_closure_unknown',
 'general_dependency_semantics_unsupported','native_runtime_sbom_unverified','g0_blocked')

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
    ident=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_nlink,getattr(s,'st_file_attributes',0))
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS};mods={}
    for n in PINS:
        m=types.ModuleType('_fixed_external_dependency_'+Path(n).stem);m.__file__=str(ROOT/'tools'/n)
        exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT,'source root');mods[n]=m
    return mods[G0],mods[KNOWN]

def dependency_bytes(role,target,receipt):
    # Exact historical target encoding differs between these fixed profiles.
    # Preserve that encoding, including Bekko's ASCII newline.
    def encode(d):
        if role=='embedding':
            return (json.dumps(d,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':'))+'\n').encode('ascii')
        return canonical(d)
    tb=encode(target);rb=encode(receipt)
    return dict(target_bytes=tb,target_sha256=sha(tb),receipt_bytes=rb,receipt_sha256=sha(rb))

def binding(request_pin,manifest_pin,role,target,receipt):
    args=dependency_bytes(role,target,receipt)
    return dict(schema=1,scope=SCOPE,evidence_kind='external-claim',role=role,
        g0_request_sha256=request_pin,g0_manifest_sha256=manifest_pin,
        target_sha256=args['target_sha256'],receipt_sha256=args['receipt_sha256'])

def intake(bundle_bytes,bundle_pin,expected_request_pin,expected_manifest_pin):
    d=parse(bundle_bytes,bundle_pin)
    require(set(d)=={'schema','scope','g0_request','g0_manifest','roles'} and type(d['schema']) is int
        and d['schema']==1 and d['scope']==SCOPE,'bundle schema')
    rb=canonical(d['g0_request']);mb=canonical(d['g0_manifest'])
    require(sha(rb)==expected_request_pin and sha(mb)==expected_manifest_pin,'expected operation pins')
    require(type(d['roles']) is dict and set(d['roles'])==set(ROLES),'role census')
    g,k=load()
    checked=g.validate(request_bytes=rb,request_pin=expected_request_pin,manifest_bytes=mb,manifest_pin=expected_manifest_pin)
    require(checked['status']=='BLOCKED' and checked['gates_blocked']==8 and checked['manifest_pin']==expected_manifest_pin
        and checked['operation']==d['g0_request']['operation'] and all(checked[x] is val for x,val in g.FLAGS.items()),'G0 denial')
    p,s=k.load();bekko,prior=k.build()
    fixed={'generation':g.generation(s,k.ENV),'embedding':bekko}
    require(prior['missing_selected_roots']==['onnxruntime'] and prior['unreachable_supplied_nodes']==[]
        and 'psutil' in prior['reachable_supplied_nodes'] and prior['selected_nodes']==25,'fixed Bekko boundary')
    out={}
    for role in ROLES:
        row=d['roles'][role]
        require(type(row) is dict and set(row)=={'target','receipt','binding'},'role schema')
        target,receipt=row['target'],row['receipt']
        require(type(target) is dict and type(receipt) is dict and receipt['evidence_kind']=='external-claim','external claim only')
        require(canonical(row['binding'])==canonical(binding(expected_request_pin,expected_manifest_pin,role,target,receipt)),'operation attachment')
        args=dependency_bytes(role,target,receipt)
        actual=(s.validate if role=='generation' else p.validate)(**args)
        require(actual['evidence_kind']=='external-claim' and actual['bounded_marker_version_consistent'] is True,'prior semantic result')
        # Only evidence_kind may differ from the independently reconstructed
        # fixed G0 receipt. Thus no disconnected/extra nodes, alternative
        # targets, unsupported extras or omitted known roots can be admitted.
        old=fixed[role];expected=json.loads(old['receipt_bytes']);expected['evidence_kind']='external-claim'
        require(canonical(target)==canonical(json.loads(old['target_bytes']))
            and canonical(receipt)==canonical(expected),'exact fixed projection')
        manifest=d['g0_manifest'][role]
        require(manifest['target_sha256']==old['target_sha256']
            and manifest['dependency_receipt_sha256']==old['receipt_sha256'],'G0 fixed receipt binding')
        count=34 if role=='generation' else 25
        require(actual['selected_nodes']==count==manifest['selected_wheel_metadata_count']
            and all(actual[x]==manifest[x] for x in ('marker_checks','active_version_checks','requires_python_checks')),
            'G0 semantic census')
        missing=[] if role=='generation' else actual['missing_selected_roots']
        unreachable=[] if role=='generation' else actual['unreachable_supplied_nodes']
        require(missing==manifest['missing_roots'] and unreachable==manifest['unreachable']==[],'root census')
        if role=='embedding':
            require(missing==['onnxruntime'] and actual['complete_closure_metadata_consistent'] is False
                and 'psutil' in actual['reachable_supplied_nodes'] and all(actual[x] is False for x in p.FLAGS),'partial boundary')
        require(actual['general_pep508_pep440_compliance'] is False and actual['solver_executed'] is False,'bounded semantics')
        out[role]=dict(profile=target['profile'],external_receipt_sha256=args['receipt_sha256'],
            fixed_synthetic_receipt_sha256=old['receipt_sha256'],target_sha256=args['target_sha256'],
            operation_attachment_sha256=sha(canonical(row['binding'])),prior_semantics_sha256=sha(canonical(actual)),
            selected_nodes=count,marker_checks=actual['marker_checks'],active_version_checks=actual['active_version_checks'],
            requires_python_checks=actual['requires_python_checks'],inactive_dependency_extras_not_evaluated=actual['inactive_dependency_extras_not_evaluated'],
            inactive_prerelease_constraints_not_evaluated=actual['inactive_prerelease_constraints_not_evaluated'],
            missing_roots=missing,unreachable=unreachable,psutil_selected=any(n['name']=='psutil' for n in receipt['nodes']),
            bounded_fixed_metadata_complete=role=='generation',unknown_onnx_transitive_closure=role=='embedding',
            external_claim_metadata_consistent=True,artifact_bytes_verified=False,rights_authenticated=False,
            execution_authorized=False,redistribution_authorized=False)
    for n in PINS:capture(n)
    return dict(scope=SCOPE,status='BLOCKED',external_claim_metadata_consistent=True,evidence_kind='external-claim',
        bundle_sha256=bundle_pin,g0_request_sha256=expected_request_pin,g0_manifest_sha256=expected_manifest_pin,
        operation=checked['operation'],roles=out,missing_trust_reasons=list(MISSING),**FLAGS)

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
        out=dict(scope=SCOPE,status='REJECTED',external_claim_metadata_consistent=False,missing_trust_reasons=list(MISSING),**FLAGS);code=1
    print(canonical(out).decode('utf8'),flush=True)
    return code
if __name__=='__main__':sys.exit(main())


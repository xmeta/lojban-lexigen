"""Operation-bound prospective asset metadata intake. Never opens payloads.
Fixed G0 v3 validators recompute the complete diagnostic. External claims are
opaque commitments, not authenticated evidence, permissions or quality results.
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
NAME='product_g0_asset_intake_v1.py'
G0='product_g0_input_preflight_v3.py'
PIN=('0b22def3eac674657c5176d8bc7fce531314d038','8fa11bcef31b0e3072e1e9bb0ee4ae1e701964953118b1926b5076837ee63bab')
SCOPE='operation-bound prospective G0 asset intake v1; no authority'
LIMIT=262144
ROLES={
 'project_license':'owner_license_decision_absent',
 'private_rust':'authorized_source_and_reuse_absent',
 'dictionary':'authorized_original_and_field_rights_absent',
 'dictionary_snapshot':'independent_actual_snapshot_absent',
 'generation_model':'actual_model_and_lineage_absent',
 'embedding_model':'actual_embedding_and_lineage_absent',
 'tokenizer':'actual_tokenizer_and_rights_absent',
 'quantization':'actual_conversion_and_lineage_absent',
 'onnxruntime':'fixed_root_and_transitive_closure_absent',
 'selected_dependencies':'actual_installed_closure_absent',
 'native_linkage':'actual_native_linkage_absent',
 'sbom':'actual_sbom_absent',
 'wheel_archives':'archive_notice_and_independent_crypto_absent',
 'runtime':'authenticated_runtime_profile_absent',
 'quality':'independent_formal_evaluation_absent',
}
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 user_identity_authenticated=False,actual_asset_verified=False,actual_rights_authenticated=False,
 independent_crypto_verified=False,execution_permission=False,redistribution_permission=False,
 selected_closure_verified=False,native_linkage_verified=False,sbom_verified=False,
 runtime_verified=False,formal_quality_verified=False,formal_g0_accepted=False,
 formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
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
        require(k not in d,'duplicate key');d[k]=v
    return d
def reject(_):raise ValueError('nonfinite')
def parse(raw,digest):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(digest) and sha(raw)==digest,'bundle pin')
    d=json.loads(raw.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
    require(type(d) is dict and canonical(d)==raw,'canonical bundle')
    return d
def capture():
    p=ROOT/'tools'/G0
    for q in (*reversed(p.parents),p):
        s=q.lstat();require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,'st_file_attributes',0)&0x400),'source link')
    s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p and 0<s.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());b=f.read(65537);z=os.fstat(f.fileno())
    t=p.lstat()
    require(ident(s)==ident(a)==ident(z)==ident(t) and s.st_ctime_ns==t.st_ctime_ns and a.st_ctime_ns==z.st_ctime_ns and len(b)==s.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),sha(b))==PIN,'source pin')
    return b
def load():
    b=capture();m=types.ModuleType('_fixed_asset_intake_g0');m.__file__=str(ROOT/'tools'/G0)
    exec(compile(b,m.__file__,'exec',dont_inherit=True),m.__dict__)
    require(m.ROOT==ROOT,'source root');return m

def intake(raw,digest,expected_request_pin):
    d=parse(raw,digest)
    require(set(d)=={'schema','scope','request','manifest','claims'} and type(d['schema']) is int
        and d['schema']==1 and d['scope']==SCOPE,'schema')
    rb=canonical(d['request']);mb=canonical(d['manifest'])
    require(pin(expected_request_pin) and sha(rb)==expected_request_pin,'request pin')
    claims=d['claims'];require(type(claims) is dict and set(claims)==set(ROLES),'role census')
    statuses={}
    for role,reason in ROLES.items():
        c=claims[role]
        require(type(c) is dict and set(c)=={'state','artifact_metadata_sha256','source_identity_sha256',
            'execute_claim_sha256','redistribute_claim_sha256'},'role schema')
        state=c['state'];values=[v for k,v in c.items() if k!='state']
        require(type(state) is str and state in ('absent','unverified-claim'),'role state')
        require(all(x is None for x in values) if state=='absent' else all(pin(x) for x in values),'role claims')
        statuses[role]=dict(state=state,reason=reason,claim_sha256=sha(canonical(c)),
            authenticated=False,artifact_verified=False,execute_authorized=False,redistribute_authorized=False)
    g=load()
    checked=g.validate(request_bytes=rb,request_pin=expected_request_pin,manifest_bytes=mb,manifest_pin=sha(mb))
    require(checked['status']=='BLOCKED' and checked['gates_blocked']==8
        and all(checked[k] is v for k,v in g.FLAGS.items()),'G0 denial')
    manifest=d['manifest'];q=manifest['generation'];b=manifest['embedding']
    require(q['selected_wheel_metadata_count']==34 and b['selected_wheel_metadata_count']==25
        and b['missing_roots']==['onnxruntime'] and b['unreachable']==[]
        and b['full_profile_metadata_consistent'] is False,'fixed partial closure')
    # Inspect actual prior known-root semantic result, not a caller label.
    mods=g.load();known=mods[g.KNOWN];_,partial=known.build()
    require('psutil' in partial['reachable_supplied_nodes']
        and partial['missing_selected_roots']==['onnxruntime']
        and partial['unreachable_supplied_nodes']==[],'known roots')
    capture()
    return dict(scope=SCOPE,status='BLOCKED',bundle_sha256=digest,request_sha256=expected_request_pin,
        manifest_sha256=sha(mb),operation=checked['operation'],roles=statuses,
        gates=manifest['gates'],dependency=dict(generation_nodes=34,embedding_known_nodes=25,
            missing_fixed_roots=partial['missing_fixed_roots'],missing_selected_roots=partial['missing_selected_roots'],
            unreachable_supplied_nodes=partial['unreachable_supplied_nodes'],psutil_reachable=True,
            unknown_transitive_roots=['onnxruntime'],arbitrary_root_metadata_supported=False,
            arbitrary_marker_version_semantics_supported=False,complete_embedding_metadata=False),
        dictionary_lineage=manifest['dictionary'],wheel_archive_notice_audit='0/35',
        wheel_execution_permission='0/35',wheel_redistribution_permission='0/35',**FLAGS)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--bundle-sha256',action='append',required=True)
    p.add_argument('--expected-request-sha256',action='append',required=True)
    a=p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and len(a.bundle_sha256)==len(a.expected_request_sha256)==1,'isolated CLI')
        out=intake(sys.stdin.buffer.read(LIMIT+1),a.bundle_sha256[0],a.expected_request_sha256[0]);code=2
    except ERRORS:
        out=dict(scope=SCOPE,status='REJECTED',**FLAGS);code=1
    print(canonical(out).decode('utf8'),flush=True);return code
if __name__=='__main__':raise SystemExit(main())

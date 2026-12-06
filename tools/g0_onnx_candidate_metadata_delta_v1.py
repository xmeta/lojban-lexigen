"""Fixed public ONNX Runtime candidate metadata delta, not a selected lock.

Actual #110 known-root projection and bounded PEP 440/508 primitives. No
network, wheel payload, solver, install, native link, trust or admission.
"""
import base64
from email import policy
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types
import urllib.parse

ROOT=Path(__file__).absolute().parents[1]
NAME='tools/g0_onnx_candidate_metadata_delta_v1.py'
KNOWN='tools/g0_bekko_known_root_projection_v1.py'
EVIDENCE='docs/evidence/g0-onnx-candidate-metadata-delta-20261207.json'
PINS={KNOWN:('2be5180a6b781d2dc92029f4d348e1b19c612277','1b110cfebbc70dd0ded293b608dc9ae44d598596204897c41f90edfa069c5005'),
 EVIDENCE:('de5255ac70e4f224652bf4a1cb48cae06b9efcb3','439550c45be4a7731d861f47d88ddbeea650cdc44c5780a9ac3cec7018845a26')}
SCOPE='fixed unselected ONNX Runtime candidate direct metadata delta v1; denied'
LOCK='22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab'
VERSIONS=('1.31.1','1.32.0')
CANDIDATES={
 '1.31.1':('1f3dea47f2f0e5117c2404cea7d21fd253ae7836a3bf167a501cdfbb2600d536',23760988,'82f146c3aad08fd55eadf57e410022535697a858bd6bf760320b2328301d41cf'),
 '1.32.0':('99e1074c4b2197accd5073052a465361be17b89c093b8ffb6e6bd8f986c52df8',27780211,'91d44cf95f14be08c76b2a4b1014e10f7776a2a2f0fd0c6e6c12a2c77b13cb25')}
FLAGS=dict(fixed_lock_changed=False,release_profile_selected=False,candidate_selected=False,
 actual_artifact_verified=False,actual_wheel_downloaded=False,actual_install_verified=False,
 complete_closure_metadata_consistent=False,selected_closure_verified=False,actual_dependency_closure_verified=False,
 onnx_transitive_closure_known=False,native_linkage_verified=False,sbom_verified=False,runtime_verified=False,
 target_environment_authenticated=False,solver_executed=False,independent_crypto_verified=False,
 actual_rights_authenticated=False,execution_authorized=False,redistribution_authorized=False,
 formal_quality_verified=False,formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)

def require(ok,why):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(d):return json.dumps(d,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')
def pin(v):return type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None and v!='0'*64
def unique(pairs):
    d={}
    for k,v in pairs:require(k not in d,'duplicate JSON key');d[k]=v
    return d
def reject(_):raise ValueError('nonfinite')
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

def candidate(row,s,env,nodes,selected):
    fields='version filename wheel_sha256 wheel_size_bytes wheel_url release_json_url release_json_sha256 release_json_bytes published_utc metadata_url metadata_sha256 metadata_bytes metadata_base64 requires_python requires_dist provides_extra declared_license_expression declared_license license_files actual_wheel_downloaded execution_authorized redistribution_authorized'.split()
    require(type(row) is dict and set(row)==set(fields) and row['version'] in CANDIDATES,'candidate schema')
    v=row['version'];w,size,h=CANDIDATES[v];filename='onnxruntime-'+v+'-cp312-cp312-manylinux_2_28_x86_64.whl'
    require((row['filename'],row['wheel_sha256'],row['wheel_size_bytes'],row['metadata_sha256'])==(filename,w,size,h)
        and type(row['wheel_size_bytes']) is int and row['release_json_url']=='https://pypi.org/pypi/onnxruntime/'+v+'/json'
        and pin(row['release_json_sha256']) and type(row['release_json_bytes']) is int and 0<row['release_json_bytes']<=2**20
        and all(row[k] is False for k in ('actual_wheel_downloaded','execution_authorized','redistribution_authorized')),'candidate identity/denial')
    u=urllib.parse.urlsplit(row['wheel_url'])
    require(u.scheme=='https' and u.netloc=='files.pythonhosted.org' and not u.query and not u.fragment
        and re.fullmatch('/packages/[a-f0-9]{2}/[a-f0-9]{2}/[a-f0-9]+/'+re.escape(filename),u.path) is not None
        and row['metadata_url']==row['wheel_url']+'.metadata','metadata URL binding')
    require(type(row['metadata_base64']) is str and 0<len(row['metadata_base64'])<=65536 and type(row['metadata_bytes']) is int,'sidecar shape')
    raw=base64.b64decode(row['metadata_base64'],validate=True)
    require(base64.b64encode(raw).decode('ascii')==row['metadata_base64'] and len(raw)==row['metadata_bytes']==5839 and sha(raw)==h,'sidecar byte identity')
    msg=BytesParser(policy=policy.default).parsebytes(raw)
    require(not msg.defects and msg.get_all('Name')==['onnxruntime'] and msg.get_all('Version')==[v]
        and msg.get_all('Requires-Python')==[row['requires_python']] and msg.get_all('Requires-Dist',[])==row['requires_dist']
        and msg.get_all('Provides-Extra',[])==row['provides_extra'] and msg.get_all('License-File',[])==row['license_files']
        and msg['License']==row['declared_license'] and msg['License-Expression']==row['declared_license_expression'],'sidecar parsed fields')
    require(s.matches_version(env['python_full_version'],s.parse_specs(row['requires_python'])),'candidate Requires-Python mismatch')
    require('onnxruntime' not in nodes and 'onnxruntime' not in selected,'fixed root unexpectedly present')
    decisions=[];missing=[];compatible=[];unselected=[];inactive=[]
    for i,req in enumerate(row['requires_dist']):
        child,active,specs,extras=s.declaration(req,env)
        if not active:
            status='inactive-no-requested-extras';inactive.append(child)
        elif child not in nodes:
            status='missing-fixed-lock';missing.append(child)
        else:
            require(s.matches_version(nodes[child]['version'],specs),'fixed version mismatch:'+child)
            if child in selected:status='compatible-fixed-selected';compatible.append(child)
            else:status='compatible-fixed-unselected';unselected.append(child)
        decisions.append(dict(index=i,requirement=req,child=child,active=active,status=status,
            fixed_version=nodes[child]['version'] if child in nodes else None,version_evaluated=active and child in nodes))
    require(len({d['child'] for d in decisions})==len(decisions)==6 and sorted(missing)==['flatbuffers','protobuf']
        and sorted(compatible)==['numpy','packaging'] and not unselected and sorted(inactive)==['ml-dtypes','sympy'],'candidate direct declaration census')
    return dict(version=v,filename=filename,wheel_size_bytes=size,metadata_sha256=h,requires_python_compatible=True,
        declared_license=row['declared_license'],license_file_declarations=len(row['license_files']),decisions=decisions,
        active_direct_count=len(compatible)+len(missing)+len(unselected),missing_fixed_direct_dependencies=sorted(missing),
        compatible_fixed_selected_dependencies=sorted(compatible),inactive_direct_dependencies=sorted(inactive),
        minimum_additional_candidate_count=1+len(missing),full_transitive_candidate_count=None)

def validate(*,evidence_bytes,evidence_sha256):
    fixed={n:capture(n) for n in PINS}
    require(type(evidence_bytes) is bytes and evidence_bytes==fixed[EVIDENCE] and evidence_sha256==sha(evidence_bytes)==PINS[EVIDENCE][1],'fixed evidence identity')
    d=json.loads(evidence_bytes.decode('ascii'),object_pairs_hook=unique,parse_constant=reject)
    require(canonical(d)==evidence_bytes and type(d['schema']) is int and d['schema']==1 and d['fixed_lock_sha256']==LOCK
        and d['fixed_main']=='1d67a48735f1f7da2a288cde2525769e0096bfd1' and d['scope']=='unselected ONNX Runtime public PyPI candidate metadata only'
        and d['simple_url']=='https://pypi.org/simple/onnxruntime/' and pin(d['simple_sha256'])
        and type(d['simple_bytes']) is int and 0<d['simple_bytes']<=2**20
        and all(d[k] is False for k in ('fixed_lock_changed','actual_artifact_verified','actual_dependency_closure_verified','native_linkage_verified','formal_g0_accepted')),'evidence denial')
    require(type(d['rows']) is list and tuple(x['version'] for x in d['rows'])==VERSIONS,'candidate census')
    k=types.ModuleType('_fixed_onnx_known_roots');k.__file__=str(ROOT/KNOWN)
    exec(compile(fixed[KNOWN],k.__file__,'exec',dont_inherit=True),k.__dict__)
    require(k.ROOT==ROOT,'known root origin');p,s=k.load();args=k.construct(s);prior=k.checked(p,args,args)
    require(prior['selected_nodes']==25 and prior['active_version_checks']==25 and prior['missing_fixed_roots']==['onnxruntime']
        and all(prior[f] is False for f in k.FLAGS),'prior known root boundary')
    nodes,_,_=s.base.load_fixed();selected={n['name'] for n in s.base.parse(args['receipt_bytes'])['nodes']}
    require(len(nodes)==35 and len(selected)==25 and 'psutil' in selected,'prior census')
    rows=[candidate(r,s,k.ENV,nodes,selected) for r in d['rows']]
    require({n:capture(n) for n in PINS}==fixed,'source changed')
    return dict(scope=SCOPE,status='BLOCKED_CANDIDATE_METADATA_ONLY',admission='DENIED',evidence_sha256=evidence_sha256,
        fixed_lock_sha256=LOCK,fixed_lock_count=len(nodes),known_root_selected_count=len(selected),
        missing_fixed_roots=['onnxruntime'],candidate_count=len(rows),target='linux-x86_64-cp312',
        target_python=k.ENV['python_full_version'],requested_extras=[],known_root_receipt_sha256=args['receipt_sha256'],
        candidates=rows,wheel_size_difference_bytes=rows[1]['wheel_size_bytes']-rows[0]['wheel_size_bytes'],**FLAGS)

def main():
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and len(sys.argv)==1,'fixed CLI')
        require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==ROOT/NAME,'entry path')
        for q in (*reversed((ROOT/NAME).parents),ROOT/NAME):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG((ROOT/NAME).lstat().st_mode) and (ROOT/NAME).lstat().st_nlink==1,'entry type')
        raw=capture(EVIDENCE);out=validate(evidence_bytes=raw,evidence_sha256=sha(raw));code=2
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError):
        out=dict(scope=SCOPE,status='REJECTED',admission='DENIED',**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())

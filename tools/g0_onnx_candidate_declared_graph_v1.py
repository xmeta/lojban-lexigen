"""Reconstruct two unselected, declared-metadata graphs; no lock or authority."""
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
NAME='tools/g0_onnx_candidate_declared_graph_v1.py'
DIRECT='tools/g0_onnx_candidate_metadata_delta_v1.py'
LEAF='docs/evidence/g0-onnx-missing-leaf-candidates-20261207.json'
PINS={DIRECT:('74bc5b0d0d2e0dc9b8d78c0df3cb47988b371dc6','f9c05c09db43401dfaec706306c2e6964b16f155e9dc79004b03fae989f9ecb7'),
      LEAF:('3ac1df204d3ed8549d48b98751cd50ca6089d6d2','b5abf8a9ff0388f3d53d2d668a62b438402d4d1657ebee65fc1b793bf24e27e5')}
LEAVES={
 'flatbuffers':('25.12.19','flatbuffers-25.12.19-py2.py3-none-any.whl','7634f50c427838bb021c2d66a3d1168e9d199b0607e6329399f04846d42e20b4',26661,'9f38239f96faa21522a6aadab6912e1e560708bbe9c9f696a0679c9403fa089e',1004),
 'protobuf':('7.36.2','protobuf-7.36.2-cp310-abi3-manylinux2014_x86_64.whl','89f23aa53c24553a2416fd4fd1ec06f74fa42b14b546d8883128813f775bbfd2',343223,'445916389cc3a87d5f815d763192372a17a221339d474cb661523157bf07d61c',595)}
SCOPE='unselected candidate declared Python metadata graph; no lock or authority'
FLAGS=dict(fixed_lock_changed=False,release_profile_selected=False,candidate_selected=False,
 actual_artifact_verified=False,actual_wheel_downloaded=False,actual_install_verified=False,
 complete_closure_metadata_consistent=False,selected_closure_verified=False,actual_dependency_closure_verified=False,
 onnx_transitive_closure_known=False,native_linkage_verified=False,sbom_verified=False,runtime_verified=False,
 target_environment_authenticated=False,solver_executed=False,independent_crypto_verified=False,
 actual_rights_authenticated=False,execution_authorized=False,redistribution_authorized=False,
 formal_quality_verified=False,formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)

def require(ok,reason):
    if not ok:raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(d):return json.dumps(d,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')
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

def leaf(row,v,s,env):
    fields='name version filename wheel_sha256 wheel_size_bytes wheel_url simple_url simple_sha256 simple_bytes release_json_url release_json_sha256 release_json_bytes published_utc metadata_url metadata_sha256 metadata_bytes metadata_base64 requires_python requires_dist provides_extra declared_license_expression declared_license license_files actual_wheel_downloaded execution_authorized redistribution_authorized'.split()
    require(type(row) is dict and set(row)==set(fields) and row['name'] in LEAVES,'leaf schema')
    n=row['name'];version,filename,w,size,h,ms=LEAVES[n]
    require((row['version'],row['filename'],row['wheel_sha256'],row['wheel_size_bytes'],row['metadata_sha256'],row['metadata_bytes'])==(version,filename,w,size,h,ms)
        and type(row['wheel_size_bytes']) is int and type(row['metadata_bytes']) is int and all(row[k] is False for k in ('actual_wheel_downloaded','execution_authorized','redistribution_authorized')),'leaf identity and denial')
    require(row['simple_url']=='https://pypi.org/simple/'+n+'/' and row['release_json_url']=='https://pypi.org/pypi/'+n+'/'+version+'/json'
        and v.pin(row['simple_sha256']) and v.pin(row['release_json_sha256']) and all(type(row[k]) is int and 0<row[k]<=8*1024*1024 for k in ('simple_bytes','release_json_bytes')),'publisher observation')
    u=urllib.parse.urlsplit(row['wheel_url'])
    require(u.scheme=='https' and u.netloc=='files.pythonhosted.org' and not u.query and not u.fragment and re.fullmatch('/packages/[a-f0-9]{2}/[a-f0-9]{2}/[a-f0-9]+/'+re.escape(filename),u.path) is not None and row['metadata_url']==row['wheel_url']+'.metadata','leaf URL identity')
    require(type(row['metadata_base64']) is str and 0<len(row['metadata_base64'])<=65536,'leaf sidecar shape')
    raw=base64.b64decode(row['metadata_base64'],validate=True)
    require(base64.b64encode(raw).decode('ascii')==row['metadata_base64'] and len(raw)==ms and sha(raw)==h,'leaf sidecar identity')
    msg=BytesParser(policy=policy.default).parsebytes(raw)
    require(not msg.defects and msg.get_all('Name')==[n] and msg.get_all('Version')==[version]
        and msg.get_all('Requires-Python',[])==([] if row['requires_python'] is None else [row['requires_python']])
        and msg.get_all('Requires-Dist',[])==row['requires_dist']==[] and msg.get_all('Provides-Extra',[])==row['provides_extra']==[]
        and msg.get_all('License-File',[])==row['license_files'] and msg['License']==row['declared_license'] and msg['License-Expression']==row['declared_license_expression'],'leaf parsed fields')
    rp=row['requires_python']
    require(s.matches_version(env['python_full_version'],[] if rp is None else s.parse_specs(rp)),'leaf Python constraint')
    return dict(name=n,version=version,filename=filename,wheel_sha256=w,wheel_size_bytes=size,metadata_sha256=h,
                requires_python=rp,requires_python_constraint_absent=rp is None,requires_dist=[],source='unselected-public-candidate')

def graph(s,env,prior,onnx,leaves,onnx_identity):
    nodes={n['name']:dict(n,source='fixed-known-root') for n in prior['nodes']}
    require(len(nodes)==25 and not set(LEAVES)&nodes.keys() and 'onnxruntime' not in nodes,'prior node census')
    require(set(leaves)==set(LEAVES),'leaf census')
    nodes.update(leaves)
    wheel_sha,size,metadata_sha=onnx_identity
    require(onnx['wheel_size_bytes']==size and onnx['metadata_sha256']==metadata_sha,'ONNX candidate identity')
    nodes['onnxruntime']=dict(name='onnxruntime',version=onnx['version'],filename=onnx['filename'],wheel_sha256=wheel_sha,wheel_size_bytes=size,metadata_sha256=metadata_sha,source='unselected-public-candidate')
    edges=[dict(e) for e in prior['decisions']]
    for d in onnx['decisions']:
        child,active,specs,_=s.declaration(d['requirement'],env)
        require(child==d['child'] and active is d['active'],'ONNX edge identity')
        if active:require(child in nodes and s.matches_version(nodes[child]['version'],specs),'candidate active version mismatch:'+child)
        edges.append(dict(parent='onnxruntime',index=d['index'],requirement=d['requirement'],child=child,marker_decision='active' if active else 'inactive',version_decision='compatible-external-claim' if active else 'not-applicable'))
    adj={n:set() for n in nodes};active=0
    for e in edges:
        require(e['parent'] in nodes,'unknown parent')
        if e['marker_decision']=='active':
            require(e['child'] in nodes,'unknown active child');adj[e['parent']].add(e['child']);active+=1
    require(len({(e['parent'],e['index']) for e in edges})==len(edges),'duplicate edge')
    roots={'numpy','onnxruntime','psutil','tokenizers'};seen=set(roots);todo=list(roots)
    while todo:
        for ch in adj[todo.pop()]-seen:seen.add(ch);todo.append(ch)
    require(seen==set(nodes) and len(seen)==28 and active==29,'candidate graph reachability')
    body=dict(nodes=[nodes[n] for n in sorted(nodes)],edges=sorted(edges,key=lambda e:(e['parent'],e['index'])))
    return dict(onnx_version=onnx['version'],reachable_candidate_nodes=28,active_declared_edges=29,total_declarations=len(edges),unresolved_active_declared_edges=0,scenario_metadata_graph_sha256=sha(canonical(body)),additional_declared_wheel_bytes=onnx['wheel_size_bytes']+sum(x['wheel_size_bytes'] for x in leaves.values()),candidate_graph_only=True)

def validate(*,leaf_bytes,leaf_sha256):
    fixed={n:capture(n) for n in PINS}
    require(type(leaf_bytes) is bytes and leaf_bytes==fixed[LEAF] and leaf_sha256==sha(leaf_bytes)==PINS[LEAF][1],'fixed leaf evidence identity')
    v=types.ModuleType('_fixed_direct');v.__file__=str(ROOT/DIRECT);exec(compile(fixed[DIRECT],v.__file__,'exec',dont_inherit=True),v.__dict__)
    require(v.ROOT==ROOT,'direct source origin');raw=v.capture(v.EVIDENCE);direct=v.validate(evidence_bytes=raw,evidence_sha256=v.sha(raw))
    require(v.FLAGS==FLAGS and direct['admission']=='DENIED' and all(direct[f] is value for f,value in FLAGS.items()),'prior denial')
    d=json.loads(leaf_bytes.decode('ascii'),object_pairs_hook=v.unique,parse_constant=v.reject)
    require(canonical(d)==leaf_bytes and type(d['schema']) is int and d['schema']==1 and d['scope']=='unselected missing ONNX direct dependency candidate public metadata only' and all(d[k] is False for k in ('actual_artifact_verified','actual_dependency_closure_verified','fixed_lock_changed','formal_g0_accepted')),'leaf evidence denial')
    require(type(d['rows']) is list and [r['name'] for r in d['rows']]==list(LEAVES),'leaf census')
    k=types.ModuleType('_fixed_known');k.__file__=str(ROOT/v.KNOWN);exec(compile(v.capture(v.KNOWN),k.__file__,'exec',dont_inherit=True),k.__dict__)
    p,s=k.load();args=k.construct(s);k.checked(p,args,args)
    prior=s.base.parse(args['receipt_bytes']);require(args['receipt_sha256']==direct['known_root_receipt_sha256'],'prior receipt identity')
    leaves={r['name']:leaf(r,v,s,k.ENV) for r in d['rows']}
    scenarios=[graph(s,k.ENV,prior,o,leaves,v.CANDIDATES[o['version']]) for o in direct['candidates']]
    require({n:capture(n) for n in PINS}==fixed,'source changed')
    return dict(scope=SCOPE,status='BLOCKED_UNSELECTED_DECLARED_GRAPH_ONLY',admission='DENIED',fixed_lock_count=35,existing_known_root_nodes=25,leaf_evidence_sha256=leaf_sha256,direct_evidence_sha256=direct['evidence_sha256'],known_root_receipt_sha256=args['receipt_sha256'],scenario_count=len(scenarios),scenarios=scenarios,leaf_candidates=list(leaves.values()),**FLAGS)

def main():
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and len(sys.argv)==1,'fixed CLI')
        require(Path(os.path.abspath(__file__))==Path(os.path.abspath(sys.argv[0]))==ROOT/NAME,'entry path')
        for q in (*reversed((ROOT/NAME).parents),ROOT/NAME):
            st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'entry link')
        require(stat.S_ISREG((ROOT/NAME).lstat().st_mode) and (ROOT/NAME).lstat().st_nlink==1,'entry type')
        raw=capture(LEAF);out=validate(leaf_bytes=raw,leaf_sha256=sha(raw));code=2
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError):
        out=dict(scope=SCOPE,status='REJECTED',admission='DENIED',**FLAGS);code=1
    sys.stdout.buffer.write(canonical(out)+b'\n');return code
if __name__=='__main__':raise SystemExit(main())

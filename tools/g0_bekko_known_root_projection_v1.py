"""Reconstruct only the reachable known-root Bekko metadata projection.

Fixed CPython 3.12.1 synthetic target; no solver, wheel payload, rights,
installation or inference. Missing ONNX root and its unknown closure remain.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import types

ROOT=Path(__file__).resolve().parents[1]
PARTIAL='tools/g0_partial_selected_closure_semantics.py'
PINS={
 PARTIAL:('e50b595ac5019295ffd2ba46d3f1cbd1e2a21a43','61b8b1945a73963123272d9fd5cd044963b033fd10bce0745129f743e4796674'),
 'tools/g0_selected_closure_semantics.py':('d8c649f21f3f5603e3a24c730f2bbc4ca49ee365','87deac9f391958ed4fbbee8e800940603396fd3f2db7eece8465b1b22325d63e'),
 'tools/g0_selected_closure_receipt.py':('722e35f39535da661265cfe0d7d3076df873ccf0','d25e1558a23c504f48da5fe6a5ff951fc13a51235a588411c6c969b3cef54347'),
}
SCOPE='Bekko a8m fixed known-root partial metadata projection v1; nonoperational'
ROOTS=['numpy','onnxruntime','psutil','tokenizers']
ENV=dict(implementation_name='cpython',implementation_version='3.12.1',
 os_name='posix',platform_machine='x86_64',platform_python_implementation='CPython',
 platform_release='fixture',platform_system='Linux',platform_version='fixture',
 python_full_version='3.12.1',python_version='3.12',sys_platform='linux')
FLAGS=('complete_closure_metadata_consistent','selected_closure_verified',
 'native_linkage_verified','runtime_verified','execution_permission',
 'redistribution_permission','execution_authorized','redistribution_authorized',
 'rights_authenticated','formal_g0_accepted','artifact_bytes_verified',
 'target_environment_authenticated','independent_crypto_verified','solver_executed',
 'actual_model_used','actual_native_execution','onnx_transitive_closure_known')

def require(ok,why):
    if not ok:raise ValueError(why)

def sha(raw):return hashlib.sha256(raw).hexdigest()

def canonical(doc):
    return (json.dumps(doc,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':'))+'\n').encode('ascii')

def capture(name,pin):
    path=ROOT/name
    for part in (*reversed(path.parents),path):
        st=part.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and path.resolve()==path and 0<before.st_size<=65536,'source type')
    identity=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_mtime_ns,s.st_nlink)
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);z=os.fstat(f.fileno())
    final=path.lstat()
    require(identity(before)==identity(a)==identity(z)==identity(final) and before.st_ctime_ns==final.st_ctime_ns and a.st_ctime_ns==z.st_ctime_ns and len(raw)==before.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),sha(raw))==pin,'source pin')
    return raw

def load():
    raw={name:capture(name,pin) for name,pin in PINS.items()}
    p=types.ModuleType('_known_root_fixed_partial');p.__file__=str(ROOT/PARTIAL)
    exec(compile(raw[PARTIAL],p.__file__,'exec',dont_inherit=True),p.__dict__)
    require(p.ROOT==ROOT and p.PINS=={k:v for k,v in PINS.items() if k!=PARTIAL},'prior source binding')
    s=p.load_semantics()
    require(s.ROOT==s.base.ROOT==ROOT,'prior root')
    return p,s

def construct(s):
    b=s.base;nodes,meta,profiles=b.load_fixed()
    require(profiles['bekko_embedding']==ROOTS and set(ROOTS)-nodes.keys()=={'onnxruntime'},'fixed root census')
    target=dict(schema=1,profile='bekko_embedding',target='linux-x86_64-cp312',
                environment=dict(ENV),roots=list(ROOTS),extras={})
    tb=canonical(target);selected=set(ROOTS)&nodes.keys();todo=sorted(selected);edges=[]
    while todo:
        parent=todo.pop()
        m=meta[parent]
        rp=m['requires_python']
        require(s.matches_version(ENV['python_full_version'],[] if rp is None else s.parse_specs(rp)),'Requires-Python mismatch')
        for i,req in enumerate(m['requires_dist']):
            child,active,specs,_=s.declaration(req,ENV)
            if active:
                require(child in nodes,'known-root active dependency absent from lock')
                require(s.matches_version(nodes[child]['version'],specs),'known-root version mismatch')
                if child not in selected:selected.add(child);todo.append(child)
            edges.append(dict(parent=parent,index=i,requirement=req,child=child,
                 marker_decision='active' if active else 'inactive',
                 version_decision='compatible-external-claim' if active else 'not-applicable'))
    receipt=dict(schema=1,evidence_kind='synthetic',target_sha256=sha(tb),lock_sha256=b.LOCK,
        nodes=[dict(name=k,**{f:meta[k][f] for f in ('version','filename','wheel_sha256','metadata_sha256')},
                    python_decision='compatible-external-claim') for k in sorted(selected)],
        decisions=sorted(edges,key=lambda e:(e['parent'],e['index'])),native_scope='unverified',runtime_scope='unverified')
    rb=canonical(receipt)
    return dict(receipt_bytes=rb,receipt_sha256=sha(rb),target_bytes=tb,target_sha256=sha(tb))

def checked(p,args,expected):
    # The actual prior partial validator must accept the candidate body.
    out=p.validate(**args)
    require(args==expected,'not exact reconstructed known-root projection')
    require(out['status']=='PARTIAL_METADATA_ONLY' and out['profile']=='bekko_embedding' and out['evidence_kind']=='synthetic'
        and out['missing_fixed_roots']==out['missing_selected_roots']==['onnxruntime']
        and out['unreachable_supplied_nodes']==[] and 'psutil' in out['reachable_supplied_nodes']
        and len(out['reachable_supplied_nodes'])==out['selected_nodes']
        and all(out[k] is False for k in p.FLAGS),'partial verification boundary')
    for name,pin in PINS.items():capture(name,pin)
    return dict(out,scope=SCOPE,**{k:False for k in FLAGS if k not in out})

def build():
    p,s=load();args=construct(s)
    return args,checked(p,args,args)

def validate(*,receipt_bytes,receipt_sha256,target_bytes,target_sha256):
    p,s=load();expected=construct(s)
    return checked(p,dict(receipt_bytes=receipt_bytes,receipt_sha256=receipt_sha256,
        target_bytes=target_bytes,target_sha256=target_sha256),expected)


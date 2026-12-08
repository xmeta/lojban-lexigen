"""Versioned managed entry extending v1 with fixed external model claim intake.

The v1 entry remains byte-identical and is invoked as its own fixed CLI.
Only model-claim is added. No payload, arbitrary target, permission or global
execution enforcement. Trusted interpreter/repository only.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='tools/run_product_managed_entry_v2.py'
V1='tools/run_product_managed_entry_v1.py'
MODEL='tools/product_external_model_claim_intake_v1.py'
PINS={
 V1:('26d6e096b4b0d56de589fdc000a9046a9350b4ad','7553becec6d8bad303647edc00d16d9c81bc0b2b8a213127f1c3bd22c113d1b4'),
 MODEL:('439a51956b85b31ea0b150a01938a2b9a394e05f','0a0bd0162cfceb00c75c3d8ea3d5d2a2cce780fbe92eeb9c73eff5c0f2f6390a')}
SCOPE='managed public synthetic entry v2; model claims denied'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 rights_authenticated=False,actual_payload_verified=False,redistribution_authorized=False,
 formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
LIMIT=262144

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def capture(name):
    require(name in PINS,'source census')
    p=ROOT/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p and 0<st.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS}
    m=types.ModuleType('_fixed_managed_v1');m.__file__=str(ROOT/V1)
    exec(compile(raw[V1],m.__file__,'exec',dont_inherit=True),m.__dict__)
    require(m.ROOT==ROOT and m.NAME==V1,'source root')
    return m,raw

def model_route(m,raw,args):
    inspect=args==['inspect']
    require(inspect or (len(args)==4 and all(m.pin(x) for x in args[1:])),'model route arguments')
    sources=m.capture_all()
    require(MODEL not in sources,'source collision')
    sources[MODEL]=raw[MODEL]
    with tempfile.TemporaryDirectory(prefix='lexigen-managed-model-v2-') as td:
        root=Path(td).resolve(strict=True);m.materialize(root,sources)
        require({n:capture(n) for n in PINS}==raw and
            dict(m.capture_all(),**{MODEL:raw[MODEL]})==sources,'prelaunch sources')
        m.check_capsule(root,sources)
        if inspect:
            m.report('CONSISTENT_SOURCE_ONLY',managed_routes=['inspect','review','recover','g0','dictionary-claim',
                'prepare-external','external-authorization','asset-intake','model-claim'],
                fixed_source_count=len(sources),fixed_source_bytes=sum(map(len,sources.values())),
                manifest_sha256=m.MANIFEST_PIN[1],legacy_sources_retained_as_evidence=list(m.LEGACY),
                legacy_direct_execution_remains_reachable=True,managed_legacy_dispatch_allowed=False,
                binary_count=0,actual_payload_count=0,dispatched=False)
            return 0
        bundle,request,manifest=args[1:]
        data=sys.stdin.buffer.read(LIMIT+1);require(len(data)<=LIMIT,'request size')
        p=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(root/MODEL),*PINS[MODEL],
            '--bundle-sha256',bundle,'--expected-request-sha256',request,'--expected-manifest-sha256',manifest],
            input=data,cwd=root,capture_output=True,timeout=120)
        require(p.returncode in (1,2) and not p.stderr and 0<len(p.stdout)<=65536,'model response')
        out=json.loads(p.stdout.decode('utf8'),object_pairs_hook=m.unique,parse_constant=m.reject)
        require(type(out) is dict and out['status']==('BLOCKED' if p.returncode==2 else 'REJECTED')
            and out['scope']=='operation-bound external model metadata claim intake v1; denied'
            and all(out[k] is v for k,v in FLAGS.items())
            and all(out[k] is False for k in ('claimant_authenticated','independent_pin_origin_verified',
                'actual_model_used','selected_closure_verified','native_linkage_verified','sbom_verified',
                'runtime_verified','independent_crypto_verified')),'model authority')
        if out['status']=='BLOCKED':
            require(out['bundle_sha256']==bundle and out['g0_request_sha256']==request
                and out['g0_manifest_sha256']==manifest and out['dependency_evidence_kind']=='synthetic'
                and out['roles']['generation']['selected_wheel_metadata_count']==34
                and out['roles']['embedding']['selected_wheel_metadata_count']==25
                and out['roles']['embedding']['missing_roots']==['onnxruntime'],'model response binding')
        m.check_capsule(root,sources)
        require({n:capture(n) for n in PINS}==raw and dict(m.capture_all(),**{MODEL:raw[MODEL]})==sources,'postlaunch sources')
        print(canonical(out).decode('ascii'),flush=True);return 2

def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==ROOT/NAME,'fixed managed entry')
        m,raw=load();args=sys.argv[1:]
        if args and args[0] in ('model-claim','inspect'):
            require(args[0]=='model-claim' or args==['inspect'],'inspect arguments')
            return model_route(m,raw,args)
        # All other routes must match the unchanged v1 grammar. Its own
        # fixed source capsule and v7 admission/service checks remain intact.
        route,_,_=m.select(args)
        require(capture(V1)==raw[V1] and capture(MODEL)==raw[MODEL],'prelaunch source')
        p=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(ROOT/V1),*PINS[V1],*args],cwd=ROOT)
        require(p.returncode in (0,2) and (route in ('review','inspect') or p.returncode==2),'v1 response')
        require(capture(V1)==raw[V1] and capture(MODEL)==raw[MODEL],'postlaunch source')
        return p.returncode
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        print(canonical(dict(scope=SCOPE,status='REJECTED',dispatch_state='not-established',
            transaction_outcome_known=False,**FLAGS)).decode('ascii'),flush=True)
        return 2
if __name__=='__main__':raise SystemExit(main())

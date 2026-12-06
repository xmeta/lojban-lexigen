"""Managed v5: exact dependency and joint external request/claim denial routes.

All previous routes remain owned by fixed v4. The new routes only process
bounded metadata and synthetic proof. No runtime service or actual payload.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types

ROOT=Path(__file__).absolute().parents[1]
NAME='tools/run_product_managed_entry_v5.py'
V4='tools/run_product_managed_entry_v4.py'
DEP='tools/product_external_dependency_claim_intake_v1.py'
JOINT='tools/product_joint_external_request_v1.py'
PINS={
 V4:('0da188122a60de16ad14d4a8228cae9494469dc9','6b567f8a3efa90f274fa994f4663275683d39f4e0de12516bfa437ce9c4c8175'),
 DEP:('54a959c3b6f7944b3125a716030231ab4a4ed4b7','4f5caf5f37d90d0cc1858277daa7af7828334c0d467e0c5c73aafd6f74fb2dd1'),
 JOINT:('23c0a76d1a4347bb4a126ea8e4092a2a1b1d4b7b','1402c760b1671df6e4933dabef361614df40d4df5fd578e2ed9efe32829c22ac')}
SCOPE='managed public synthetic entry v5; dependency and joint external requests denied'
ROUTES={'dependency-claim':3,'prepare-joint-external':4,'joint-external-authorization':5}
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    redistribution_authorized=False,external_authorization_verified=False,signature_authenticated=False,
    independent_pin_origin_verified=False,actual_rights_authenticated=False,artifact_bytes_verified=False,
    selected_closure_verified=False,native_linkage_verified=False,sbom_verified=False,runtime_verified=False,
    independent_crypto_verified=False,formal_g0_accepted=False,formal_gate=False,freeze=False,
    freeze_allowed=False,gold_set_count=0)

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def commitment(d):return hashlib.sha256(json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')).hexdigest()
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
    v4=types.ModuleType('_fixed_managed_v4');v4.__file__=str(ROOT/V4)
    exec(compile(raw[V4],v4.__file__,'exec',dont_inherit=True),v4.__dict__)
    require(v4.ROOT==ROOT and v4.NAME==V4,'v4 origin')
    prior=v4.load()
    return raw,v4,prior
def sources(raw,v4,prior):
    require({n:capture(n) for n in PINS}==raw,'source capture')
    s=v4.sources(*prior)
    require(not set(s)&{DEP,JOINT},'source collision')
    s.update({n:raw[n] for n in (DEP,JOINT)})
    return s
def report(status,**kw):
    print(canonical(dict(scope=SCOPE,status=status,**kw,**FLAGS)).decode('ascii'),flush=True)
def new_route(raw,v4,prior,args):
    m=prior[2][2];route=args[0];inspect=args==['inspect']
    require(inspect or (route in ROUTES and len(args)==ROUTES[route]+1 and all(m.pin(x) for x in args[1:])),'route arguments')
    s=sources(raw,v4,prior)
    with tempfile.TemporaryDirectory(prefix='lexigen-managed-joint-v5-') as td:
        root=Path(td).resolve(strict=True);m.materialize(root,s)
        require(sources(raw,v4,prior)==s,'prelaunch source');m.check_capsule(root,s)
        if inspect:
            report('CONSISTENT_SOURCE_ONLY',managed_routes=['inspect','review','recover','g0','dictionary-claim',
                'prepare-external','external-authorization','asset-intake','model-claim','prepare-external-edit',
                'prepare-external-revoke',v4.ROUTE,*ROUTES],fixed_source_count=len(s),fixed_source_bytes=sum(map(len,s.values())),
                legacy_sources_retained_as_evidence=list(m.LEGACY),legacy_direct_execution_remains_reachable=True,
                managed_legacy_dispatch_allowed=False,distribution_verified=False,binary_count=0,actual_payload_count=0,dispatched=False)
            return 0
        bundle=args[1]
        if route=='dependency-claim':
            target=DEP;cap=524288
            names=('bundle-sha256','expected-request-sha256','expected-manifest-sha256');params=[]
        else:
            target=JOINT;cap=2**20
            names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256')
            params=['prepare' if route=='prepare-joint-external' else 'intake']
            if route=='joint-external-authorization':names+=('expected-joint-request-sha256',)
        params += [z for k,v in zip(names,args[1:]) for z in ('--'+k,v)]
        data=sys.stdin.buffer.read(cap+1);require(len(data)<=cap,'request size')
        child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(root/target),*PINS[target],*params],
            input=data,cwd=root,capture_output=True,timeout=240)
        require(child.returncode in (1,2) and not child.stderr and 0<len(child.stdout)<=65536,'denial response')
        out=json.loads(child.stdout.decode('utf8'),object_pairs_hook=m.unique,parse_constant=m.reject)
        common=('production_authorized','execution_authorized','mutation_authorized','redistribution_authorized',
            'independent_pin_origin_verified','artifact_bytes_verified','selected_closure_verified','native_linkage_verified',
            'sbom_verified','runtime_verified','independent_crypto_verified','formal_g0_accepted','formal_gate','freeze','freeze_allowed')
        require(type(out) is dict and out['status']==('BLOCKED' if child.returncode==2 else 'REJECTED')
            and all(out[k] is False for k in common) and type(out['gold_set_count']) is int and out['gold_set_count']==0,'response authority')
        if target==DEP:
            require(out['scope']=='operation-bound external dependency metadata claim intake v1; denied'
                and all(out[k] is False for k in ('rights_authenticated','external_dependency_metadata_authenticated',
                    'actual_install_verified','general_pep508_pep440_compliance','solver_executed')),'dependency denial')
            if out['status']=='BLOCKED':
                require((out['bundle_sha256'],out['g0_request_sha256'],out['g0_manifest_sha256'])==tuple(args[1:])
                    and out['roles']['generation']['selected_nodes']==34 and out['roles']['embedding']['selected_nodes']==25
                    and out['roles']['embedding']['missing_roots']==['onnxruntime'],'dependency binding')
        else:
            require(out['scope']=='joint operation proof and external asset claims v1; denied'
                and all(out[k] is False for k in ('external_authorization_verified','signature_authenticated',
                    'signature_verification_attempted','service_db_created','service_db_opened','service_invoked',
                    'live_service_state_authenticated','actual_rights_authenticated')),'joint denial')
            if out['status']=='BLOCKED':
                req=out['request'];require(out['bundle_sha256']==bundle and out['proof_sha256']==args[2]
                    and req['proof_sha256']==args[2] and req['dictionary_comparison_pins_sha256']==args[3]
                    and req['dictionary_selection_sha256']==args[4] and out['request_sha256']==commitment(req)
                    and out['g0_gates_blocked']==8,'joint binding')
                require(out['phase']==('request-prepared' if route=='prepare-joint-external' else 'external-claim-screened')
                    and out['signature_structure_checked'] is (route=='joint-external-authorization')
                    and (route!='joint-external-authorization' or out['request_sha256']==args[5]),'joint phase')
        m.check_capsule(root,s);require(sources(raw,v4,prior)==s,'postlaunch source')
        print(canonical(out).decode('ascii'),flush=True);return 2
def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'fixed entry')
        raw,v4,prior=load();v3=prior[1];m=prior[2][2]
        entry=ROOT/NAME;m.ancestors(entry)
        st=entry.lstat();require(m.plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
        args=sys.argv[1:]
        if args and args[0] in ('inspect',*ROUTES):return new_route(raw,v4,prior,args)
        if args and args[0]==v4.ROUTE:require(len(args)==6 and all(m.pin(x) for x in args[1:]),'dictionary route')
        elif args and args[0] in v3.ROUTES:require(len(args)==1,'prior preparation route')
        elif args and args[0]=='model-claim':require(len(args)==4 and all(m.pin(x) for x in args[1:]),'model route')
        else:m.select(args)
        require({n:capture(n) for n in PINS}==raw,'prelaunch source')
        child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(ROOT/V4),*PINS[V4],*args],cwd=ROOT)
        require(child.returncode in (0,2) and (args==['review'] or child.returncode==2),'v4 exit')
        require({n:capture(n) for n in PINS}==raw,'postlaunch source')
        return child.returncode
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        report('REJECTED',dispatch_state='not-established',transaction_outcome_known=False);return 2
if __name__=='__main__':raise SystemExit(main())

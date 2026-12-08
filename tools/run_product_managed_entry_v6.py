"""Managed v6 adds prospective SBOM/runtime and quality plan claim routes.

No installed SBOM, measurement, actual corpus, runtime, production or rights
admission. Fixed v5 delegates all existing routes unchanged.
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
NAME='tools/run_product_managed_entry_v6.py'
V5='tools/run_product_managed_entry_v5.py'
QUALITY='tools/product_external_quality_plan_claim_intake_v1.py'
SBOM='tools/product_external_sbom_runtime_claim_intake_v1.py'
PROTOCOL='docs/EVALUATION_PROTOCOL.md'
PINS={
 V5:('9532e65832d2f48e9041fb44e40eb33279368f7a','60c1c431ff2b2146e077fbc261e1a2141b6aae6b4bc58987395480337ed9b9af'),
 QUALITY:('59d14bef3940250319a90c7b90d016c1bd2e7a8b','9dc2c65d6c7b2f5900513e681dd98792c12781f9513cb787acbe09d1aee77cab'),
 SBOM:('2aa00eaf6a624a55c925d2eaf8bcc50c48eccd18','d62b7787fc14998da4a990ee51f355ccb10405f7c97191fccb188e6d6d89c7b9'),
 PROTOCOL:('ae45e8d7a15e2777f080ec990630d5af355e1236','17d2cd2ba10c8f6571d26e37f94d97598bce95a3a3a070cde05859d32f45b50e')}
ROUTES={'quality-plan-claim':QUALITY,'sbom-runtime-claim':SBOM}
SCOPE='managed public synthetic entry v6; prospective quality and sbom runtime claims denied'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    external_authorization_verified=False,independent_pin_origin_verified=False,formal_quality_verified=False,
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0,service_invoked=False)
LIMIT=2**20
def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def capture_at(root,name):
    require(name in PINS,'source census');p=root/name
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
def capture(name):return capture_at(ROOT,name)
def load():
    raw={n:capture(n) for n in PINS};v5=types.ModuleType('_fixed_managed_v5');v5.__file__=str(ROOT/V5)
    exec(compile(raw[V5],v5.__file__,'exec',dont_inherit=True),v5.__dict__)
    require(v5.ROOT==ROOT and v5.NAME==V5,'v5 origin')
    return raw,v5,v5.load()
def sources(raw,v5,prior):
    require({n:capture(n) for n in PINS}==raw,'source capture')
    s=v5.sources(*prior)
    require(not set(s)&set(raw),'source collision')
    s.update(raw);return s
def report(status,**kw):
    print(canonical(dict(scope=SCOPE,status=status,**kw,**FLAGS)).decode('ascii'),flush=True)
def check_capsule(m,root,s):
    # v1's original path grammar intentionally excludes Markdown. Extend the
    # census for exactly the pinned evaluation protocol, not arbitrary docs.
    names=set();dirs=set();expected=m.expected_dirs(s)
    def walk(p):
        require(m.plain(p.lstat(),stat.S_ISDIR),'capsule directory')
        for child in p.iterdir():
            rel=child.relative_to(root).as_posix();st=child.lstat()
            if m.plain(st,stat.S_ISDIR):
                require(rel in expected,'extra capsule directory');dirs.add(rel);walk(child)
            else:
                require(rel in s and m.plain(st,stat.S_ISREG),'extra capsule file');names.add(rel)
    walk(root);require(names==set(s) and dirs==expected,'capsule census')
    for name,data in s.items():
        actual=capture_at(root,PROTOCOL) if name==PROTOCOL else m.capture(root,name,m.pins(data))
        require(actual==data,'capsule source changed')
def materialize(m,root,s):
    m.materialize(root,{n:b for n,b in s.items() if n!=PROTOCOL})
    path=root/PROTOCOL;m.ancestors(path)
    with path.open('xb') as f:f.write(s[PROTOCOL])
    check_capsule(m,root,s)
def route(raw,v5,prior,args):
    m=prior[2][2][2];inspect=args==['inspect']
    require(inspect or (args[0] in ROUTES and len(args)==7 and all(m.pin(x) for x in args[1:])),'route arguments')
    s=sources(raw,v5,prior)
    with tempfile.TemporaryDirectory(prefix='lexigen-managed-g0-plan-v6-') as td:
        root=Path(td).resolve(strict=True);materialize(m,root,s)
        require(sources(raw,v5,prior)==s,'prelaunch sources');check_capsule(m,root,s)
        if inspect:
            report('CONSISTENT_SOURCE_ONLY',managed_routes=['inspect','review','recover','g0','dictionary-claim',
                'prepare-external','external-authorization','asset-intake','model-claim','prepare-external-edit',
                'prepare-external-revoke','dictionary-product-claim',*v5.ROUTES,*ROUTES],
                fixed_source_count=len(s),fixed_source_bytes=sum(map(len,s.values())),
                legacy_sources_retained_as_evidence=list(m.LEGACY),legacy_direct_execution_remains_reachable=True,
                managed_legacy_dispatch_allowed=False,distribution_verified=False,binary_count=0,actual_payload_count=0,dispatched=False)
            return 0
        target=ROUTES[args[0]]
        names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
            'expected-joint-request-sha256','expected-measurement-sha256' if target==QUALITY else 'expected-metadata-sha256')
        params=[z for k,v in zip(names,args[1:]) for z in ('--'+k,v)]
        data=sys.stdin.buffer.read(LIMIT+1);require(len(data)<=LIMIT,'request size')
        child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(root/target),*PINS[target],*params],
            input=data,cwd=root,capture_output=True,timeout=240)
        require(child.returncode in (1,2) and not child.stderr and 0<len(child.stdout)<=65536,'denial response')
        out=json.loads(child.stdout.decode('utf8'),object_pairs_hook=m.unique,parse_constant=m.reject)
        require(type(out) is dict and out['status']==('BLOCKED' if child.returncode==2 else 'REJECTED')
            and all(out[k] is v for k,v in FLAGS.items()),'response authority')
        if target==QUALITY:
            require(out['scope']=='joint operation prospective external quality plan claim v1; denied'
                and all(out[k] is False for k in ('registration_authenticated','baseline_payload_verified','actual_configuration_verified',
                    'actual_corpus_verified','independent_custody_verified','test_data_accessed','test_data_created','budgets_approved'))
                and type(out['formal_performance_measurements']) is int and out['formal_performance_measurements']==0,'quality denial')
            if out['status']=='BLOCKED':
                require(out['measurement_bundle_sha256']==args[6] and
                    (out['development_groups'],out['test_groups'],out['strata'],out['bootstrap_resamples'])==(96,144,6,10000),
                    'quality response binding')
        else:
            require(out['scope']=='joint operation external selected wheel sbom and runtime claim intake v1; denied'
                and all(out[k] is False for k in ('actual_install_verified','selected_closure_verified','native_component_membership_known',
                    'native_linkage_verified','sbom_verified','installed_sbom_complete','target_environment_authenticated','runtime_verified',
                    'actual_rights_authenticated','independent_crypto_verified')),'sbom denial')
            if out['status']=='BLOCKED':
                require(out['metadata_bundle_sha256']==args[6] and out['roles']['generation']['selected_metadata_components']==34
                    and out['roles']['embedding']['selected_metadata_components']==25
                    and out['roles']['embedding']['missing_roots']==['onnxruntime'],'sbom response binding')
        if out['status']=='BLOCKED':
            require(out['bundle_sha256']==args[1] and out['joint_request_sha256']==args[5],'joint response binding')
        check_capsule(m,root,s);require(sources(raw,v5,prior)==s,'postlaunch source')
        print(canonical(out).decode('ascii'),flush=True);return 2
def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'fixed entry')
        raw,v5,prior=load();v4=prior[1];v3=prior[2][1];m=prior[2][2][2]
        entry=ROOT/NAME;m.ancestors(entry)
        st=entry.lstat();require(m.plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
        args=sys.argv[1:]
        if args and args[0] in ('inspect',*ROUTES):return route(raw,v5,prior,args)
        if args and args[0] in v5.ROUTES:require(len(args)==v5.ROUTES[args[0]]+1 and all(m.pin(x) for x in args[1:]),'v5 route')
        elif args and args[0]==v4.ROUTE:require(len(args)==6 and all(m.pin(x) for x in args[1:]),'dictionary route')
        elif args and args[0] in v3.ROUTES:require(len(args)==1,'preparation route')
        elif args and args[0]=='model-claim':require(len(args)==4 and all(m.pin(x) for x in args[1:]),'model route')
        else:m.select(args)
        require({n:capture(n) for n in PINS}==raw,'prelaunch source')
        child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(ROOT/V5),*PINS[V5],*args],cwd=ROOT)
        require(child.returncode in (0,2) and (args==['review'] or child.returncode==2),'v5 exit')
        require({n:capture(n) for n in PINS}==raw,'postlaunch source')
        return child.returncode
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        report('REJECTED',dispatch_state='not-established',transaction_outcome_known=False);return 2
if __name__=='__main__':raise SystemExit(main())

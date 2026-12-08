"""Managed v10 final external pre-dispatch denial; prior v9 stays frozen."""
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
NAME='tools/run_product_managed_entry_v10.py'
V9='tools/run_product_managed_entry_v9.py'
A='tools/product_external_dispatch_admission_v1.py'
PINS={
 V9:('6288b6997e23284d8b4297774130f28fa8521521','6ba97d9cfd93f34fb617282f0d348bff0671782b68dfd16a8b0ea7d223aba13d'),
 A:('f35b97c5c5c3b5fd3450b13c0ed2acd82da87a80','dc400cb54dd6c590afe4b60f426a5d83d422b4d9f61913a0cdf4b150debbe7e0')}
PRIOR_ROUTES=('inspect','review','recover','g0','dictionary-claim','prepare-external',
 'external-authorization','asset-intake','model-claim','prepare-external-edit','prepare-external-revoke',
 'dictionary-product-claim','dependency-claim','prepare-joint-external','joint-external-authorization',
 'quality-plan-claim','sbom-runtime-claim','prepare-complete-external','complete-external-authorization',
 'prepare-wheel-claims','wheel-claim-authorization','prepare-onnx-diagnostic','verify-onnx-diagnostic')
ROUTES={'prepare-dispatch-admission':12,'external-dispatch-admission':13}
SCOPE='managed public synthetic entry v10; external pre-dispatch denial'
LIMIT=2**20
DENIAL=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 redistribution_authorized=False,external_authorization_verified=False,signature_authenticated=False,
 signature_verification_attempted=False,service_invoked=False,service_db_opened=False,service_db_created=False,
 target_mutation_dispatched=False,operation_capability=False,permit_issued=False,dispatch_adapter_configured=False,
 formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def capture(name):
    require(name in PINS,'source census');p=ROOT/name
    for q in (*reversed(p.parents),p):
        s=q.lstat();require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,'st_file_attributes',0)&0x400),'source link')
    s=p.lstat();require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and p.resolve()==p and 0<s.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink,getattr(x,'st_file_attributes',0))
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(s)==ident(a)==ident(b)==ident(z) and s.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==s.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS};mods={}
    for n in PINS:
        m=types.ModuleType('_fixed_v10_'+Path(n).stem);m.__file__=str(ROOT/n)
        exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT and m.NAME==n,'source origin');mods[n]=m
    v9,a=mods[V9],mods[A]
    require(a.PINS=={v9.D:v9.PINS[v9.D]} and all(a.FLAGS[k] is v for k,v in DENIAL.items()),'prior source and denial')
    return raw,v9,a,v9.load()
def sources(raw,v9,prior):
    require({n:capture(n) for n in PINS}==raw,'source capture')
    s=v9.sources(prior[0],prior[1],prior[3]);require(not set(s)&set(raw),'source collision')
    s.update(raw);return s
def report(status,**kw):
    print(canonical(dict(scope=SCOPE,status=status,**kw,**DENIAL)).decode('ascii'),flush=True)
def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'fixed entry')
        raw,v9,a,prior=load()
        p8=prior[3];p7=p8[2];v6=p7[1];m=p7[2][2][2][2][2]
        entry=ROOT/NAME;m.ancestors(entry);st=entry.lstat()
        require(m.plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
        args=sys.argv[1:];require(bool(args),'route')
        if args[0] not in ('inspect',*ROUTES):
            require(args[0] in PRIOR_ROUTES,'closed prior route')
            require({n:capture(n) for n in PINS}==raw,'prelaunch source')
            child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(ROOT/V9),*PINS[V9],*args],cwd=ROOT)
            require(child.returncode in (0,2) and (args==['review'] or child.returncode==2),'prior exit')
            require({n:capture(n) for n in PINS}==raw,'postlaunch source')
            return child.returncode
        inspect=args==['inspect']
        require(inspect or (args[0] in ROUTES and len(args)==ROUTES[args[0]]+1 and all(m.pin(x) for x in args[1:])),'route arguments')
        s=sources(raw,v9,prior)
        with tempfile.TemporaryDirectory(prefix='lexigen-managed-final-admission-v10-') as td:
            root=Path(td).resolve(strict=True);v6.materialize(m,root,s)
            require(sources(raw,v9,prior)==s,'prelaunch source');v6.check_capsule(m,root,s)
            if inspect:
                report('CONSISTENT_SOURCE_ONLY',managed_routes=[*PRIOR_ROUTES,*ROUTES],
                    fixed_source_count=len(s),fixed_source_bytes=sum(map(len,s.values())),
                    legacy_sources_retained_as_evidence=list(m.LEGACY),legacy_direct_execution_remains_reachable=True,
                    managed_legacy_dispatch_allowed=False,distribution_verified=False,binary_count=0,actual_payload_count=0,dispatched=False)
                return 0
            preparing=args[0]=='prepare-dispatch-admission';data=sys.stdin.buffer.read(LIMIT+1)
            require(len(data)<=LIMIT,'request size')
            child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(root/A),*PINS[A],
                'prepare' if preparing else 'admit',*args[1:]],input=data,cwd=root,capture_output=True,timeout=300)
            require(child.returncode in (1,2) and not child.stderr and 0<len(child.stdout)<=65536,'denial response')
            out=json.loads(child.stdout.decode('utf8'),object_pairs_hook=m.unique,parse_constant=m.reject)
            require(type(out) is dict and out['status']==('BLOCKED' if child.returncode==2 else 'REJECTED')
                and out['scope']==a.SCOPE and out['admission']=='DENIED' and out['dispatch_state']=='not-dispatched'
                and all(out[k] is v for k,v in a.FLAGS.items()),'denial boundary')
            if out['status']=='BLOCKED':
                r=out['request'];g=out['g0_gates']
                require(r['domain']==a.DOMAIN and r['audience']==a.AUDIENCE and r['proof_sha256']==args[2]
                    and r['complete_request_sha256']==args[8] and r['wheel_request_sha256']==args[10]
                    and r['diagnostic_sha256']==args[11] and r['command_sha256']==args[12]==out['command_sha256']
                    and out['bundle_sha256']==args[1] and out['request_sha256']==a.sha(a.canonical(r))
                    and r['operation']==out['operation'] and r['expected_revision']==out['expected_revision']
                    and set(g)==set(a.GATES) and all(v['status']=='blocked' for v in g.values())
                    and r['gate_decisions_sha256']==a.sha(a.canonical(g)) and out['g0_gates_blocked']==8
                    and out['missing_trust_reasons']==list(a.TRUST_MISSING)
                    and out['phase']==('request-prepared' if preparing else 'pre-dispatch-denied')
                    and out['signature_structure_checked'] is (not preparing)
                    and (r['diagnostic_bundle_sha256']==args[1] if preparing else out['request_sha256']==args[13]),'response binding')
            v6.check_capsule(m,root,s);require(sources(raw,v9,prior)==s,'postlaunch source')
            print(canonical(out).decode('ascii'),flush=True);return 2
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        report('REJECTED',admission='DENIED',dispatch_state='not-dispatched',transaction_outcome_known=False);return 2
if __name__=='__main__':raise SystemExit(main())

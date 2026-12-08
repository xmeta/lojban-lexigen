"""Fixed managed v7: complete prospective external authorization denial.

New signing subject includes quality and SBOM/runtime attachments. No actual
trust, service adapter or authorization. Prior v6 routes are unchanged.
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
NAME='tools/run_product_managed_entry_v7.py'
V6='tools/run_product_managed_entry_v6.py'
COMPLETE='tools/product_complete_external_request_v1.py'
PINS={
 V6:('219b265b15464772b565d11769c359989d1d7459','d30c3c30586f270adc267c0e146a1467941ded1d1d39bd42e8a070d5dcf31ab2'),
 COMPLETE:('1da3a7bb91908609cb48be2845bdaf4f1d8fded7','d922b7da73f1c20584d3a13a8b131d396908535665c4b745cea85905552fc433')}
ROUTES={'prepare-complete-external':7,'complete-external-authorization':8}
SCOPE='managed public synthetic entry v7; complete prospective external authorization denied'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    external_authorization_verified=False,signature_authenticated=False,signature_verification_attempted=False,
    trusted_clock_verified=False,revocation_checked=False,replay_prevention_verified=False,service_invoked=False,
    service_db_opened=False,service_db_created=False,target_mutation_dispatched=False,
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
LIMIT=2**20
def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def commitment(d):return hashlib.sha256(json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf8')).hexdigest()
def capture(name):
    require(name in PINS,'source census');p=ROOT/name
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
    raw={n:capture(n) for n in PINS};v6=types.ModuleType('_fixed_managed_v6');v6.__file__=str(ROOT/V6)
    exec(compile(raw[V6],v6.__file__,'exec',dont_inherit=True),v6.__dict__)
    require(v6.ROOT==ROOT and v6.NAME==V6,'v6 origin')
    return raw,v6,v6.load()
def sources(raw,v6,prior):
    require({n:capture(n) for n in PINS}==raw,'source capture')
    s=v6.sources(*prior);require(not set(s)&set(raw),'source collision')
    s.update(raw);return s
def report(status,**kw):
    print(canonical(dict(scope=SCOPE,status=status,**kw,**FLAGS)).decode('ascii'),flush=True)
def route(raw,v6,prior,args):
    m=prior[2][2][2][2];inspect=args==['inspect']
    require(inspect or (args[0] in ROUTES and len(args)==ROUTES[args[0]]+1 and all(m.pin(x) for x in args[1:])),'route arguments')
    s=sources(raw,v6,prior)
    with tempfile.TemporaryDirectory(prefix='lexigen-managed-complete-v7-') as td:
        root=Path(td).resolve(strict=True);v6.materialize(m,root,s)
        require(sources(raw,v6,prior)==s,'prelaunch source');v6.check_capsule(m,root,s)
        if inspect:
            report('CONSISTENT_SOURCE_ONLY',managed_routes=['inspect','review','recover','g0','dictionary-claim',
                'prepare-external','external-authorization','asset-intake','model-claim','prepare-external-edit',
                'prepare-external-revoke','dictionary-product-claim','dependency-claim','prepare-joint-external',
                'joint-external-authorization',*v6.ROUTES,*ROUTES],fixed_source_count=len(s),fixed_source_bytes=sum(map(len,s.values())),
                legacy_sources_retained_as_evidence=list(m.LEGACY),legacy_direct_execution_remains_reachable=True,
                managed_legacy_dispatch_allowed=False,distribution_verified=False,binary_count=0,actual_payload_count=0,dispatched=False)
            return 0
        preparing=args[0]=='prepare-complete-external'
        names=('bundle-sha256','expected-proof-sha256','expected-comparison-sha256','expected-selection-sha256',
            'expected-joint-request-sha256','expected-measurement-sha256','expected-metadata-sha256')
        if not preparing:names+=('expected-complete-request-sha256',)
        params=['prepare' if preparing else 'intake']+[z for k,v in zip(names,args[1:]) for z in ('--'+k,v)]
        data=sys.stdin.buffer.read(LIMIT+1);require(len(data)<=LIMIT,'request size')
        child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(root/COMPLETE),*PINS[COMPLETE],*params],
            input=data,cwd=root,capture_output=True,timeout=240)
        require(child.returncode in (1,2) and not child.stderr and 0<len(child.stdout)<=65536,'denial response')
        out=json.loads(child.stdout.decode('utf8'),object_pairs_hook=m.unique,parse_constant=m.reject)
        require(type(out) is dict and out['status']==('BLOCKED' if child.returncode==2 else 'REJECTED')
            and out['scope']=='complete prospective operation and asset authorization request v1; denied'
            and out['admission']=='DENIED' and all(out[k] is v for k,v in FLAGS.items()),'response authority')
        require(all(out[k] is False for k in ('redistribution_authorized','issuer_authenticated','key_authenticated',
            'independent_pin_origin_verified','user_identity_authenticated','live_service_state_authenticated',
            'actual_rights_authenticated','actual_dictionary_used','actual_model_used','artifact_bytes_verified',
            'selected_closure_verified','native_linkage_verified','sbom_verified','runtime_verified','formal_quality_verified',
            'independent_crypto_verified','test_data_accessed','test_data_created'))
            and type(out['formal_performance_measurements']) is int and out['formal_performance_measurements']==0,'extended denial')
        if out['status']=='BLOCKED':
            req=out['request'];old=req['joint_request']
            require(out['bundle_sha256']==args[1] and old['proof_sha256']==args[2]
                and old['dictionary_comparison_pins_sha256']==args[3] and old['dictionary_selection_sha256']==args[4]
                and req['joint_request_sha256']==commitment(old)==args[5] and req['measurement_bundle_sha256']==args[6]
                and req['metadata_bundle_sha256']==args[7] and out['request_sha256']==commitment(req)
                and out['g0_gates_blocked']==8 and out['operation']==old['operation'],'complete response binding')
            require(out['phase']==('request-prepared' if preparing else 'pre-dispatch-denied')
                and out['signature_structure_checked'] is (not preparing)
                and (preparing or out['request_sha256']==args[8]),'complete phase')
        v6.check_capsule(m,root,s);require(sources(raw,v6,prior)==s,'postlaunch source')
        print(canonical(out).decode('ascii'),flush=True);return 2
def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'fixed entry')
        raw,v6,prior=load();v5=prior[1];v4=prior[2][1];v3=prior[2][2][1];m=prior[2][2][2][2]
        entry=ROOT/NAME;m.ancestors(entry)
        st=entry.lstat();require(m.plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
        args=sys.argv[1:]
        if args and args[0] in ('inspect',*ROUTES):return route(raw,v6,prior,args)
        if args and args[0] in v6.ROUTES:require(len(args)==7 and all(m.pin(x) for x in args[1:]),'v6 route')
        elif args and args[0] in v5.ROUTES:require(len(args)==v5.ROUTES[args[0]]+1 and all(m.pin(x) for x in args[1:]),'v5 route')
        elif args and args[0]==v4.ROUTE:require(len(args)==6 and all(m.pin(x) for x in args[1:]),'dictionary route')
        elif args and args[0] in v3.ROUTES:require(len(args)==1,'preparation route')
        elif args and args[0]=='model-claim':require(len(args)==4 and all(m.pin(x) for x in args[1:]),'model route')
        else:m.select(args)
        require({n:capture(n) for n in PINS}==raw,'prelaunch source')
        child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(ROOT/V6),*PINS[V6],*args],cwd=ROOT)
        require(child.returncode in (0,2) and (args==['review'] or child.returncode==2),'v6 exit')
        require({n:capture(n) for n in PINS}==raw,'postlaunch source')
        return child.returncode
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        report('REJECTED',admission='DENIED',dispatch_state='not-established',transaction_outcome_known=False);return 2
if __name__=='__main__':raise SystemExit(main())

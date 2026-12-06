"""Source-only v9: fixed operation-bound candidate diagnostic routes."""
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
NAME='tools/run_product_managed_entry_v9.py'
V8='tools/run_product_managed_entry_v8.py'
D='tools/product_onnx_operation_diagnostic_v1.py'
PINS={
 V8:('f9185019035f386843c402d64e4b08a5443b2662','281a492b5c3db25f7cd0faefb55c4ee93e9fabebd0ac9b67212b039e67dde1fc'),
 D:('b07a57568a8d743e6f7c546001184afe28af5111','1835d5b60418ede169f9ae7045ba7d215112073dbd9d5e21b43f9a41f68951c5'),
 'tools/g0_onnx_candidate_declared_graph_v1.py':('11a52db8f026a74bfcd12d940f626c58fbbf009a','266f5edea1d003fa3bf08e94b0f6943c6c7752b3f7bf66a8e5b22544d44a440b'),
 'tools/g0_onnx_candidate_metadata_delta_v1.py':('74bc5b0d0d2e0dc9b8d78c0df3cb47988b371dc6','f9c05c09db43401dfaec706306c2e6964b16f155e9dc79004b03fae989f9ecb7'),
 'docs/evidence/g0-onnx-candidate-metadata-delta-20261207.json':('de5255ac70e4f224652bf4a1cb48cae06b9efcb3','439550c45be4a7731d861f47d88ddbeea650cdc44c5780a9ac3cec7018845a26'),
 'docs/evidence/g0-onnx-missing-leaf-candidates-20261207.json':('3ac1df204d3ed8549d48b98751cd50ca6089d6d2','b5abf8a9ff0388f3d53d2d668a62b438402d4d1657ebee65fc1b793bf24e27e5')}
ROUTES={'prepare-onnx-diagnostic':10,'verify-onnx-diagnostic':11}
SCOPE='managed public synthetic entry v9; unselected ONNX diagnostics denied'
LIMIT=2**20
DENIAL=dict(production_authorized=False,execution_authorized=False,redistribution_authorized=False,
 mutation_authorized=False,external_authorization_verified=False,signature_authenticated=False,service_invoked=False,
 service_db_opened=False,service_db_created=False,target_mutation_dispatched=False,formal_g0_accepted=False,
 formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
def require(ok,reason):
    if not ok:raise ValueError(reason)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def capture(name):
    require(name in PINS,'source census');p=ROOT/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p and 0<st.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat();require(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS};mods={}
    for n in (V8,D):
        m=types.ModuleType('_fixed_v9_'+Path(n).stem);m.__file__=str(ROOT/n)
        exec(compile(raw[n],m.__file__,'exec',dont_inherit=True),m.__dict__)
        require(m.ROOT==ROOT and m.NAME==n,'source origin');mods[n]=m
    require(all(mods[D].FLAGS[k] is v for k,v in DENIAL.items()),'diagnostic denial')
    return raw,mods[V8],mods[D],mods[V8].load()
def sources(raw,v8,prior):
    require({n:capture(n) for n in PINS}==raw,'source capture')
    s=v8.sources(*prior);require(not set(s)&set(raw),'source collision');s.update(raw)
    return s
def report(status,**kw):
    print(canonical(dict(scope=SCOPE,status=status,**kw,**DENIAL)).decode('ascii'),flush=True)
def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'fixed entry')
        raw,v8,d,prior=load()
        v7=prior[1];p7=prior[2];v6=p7[1];p6=p7[2];v5=p6[1];p5=p6[2];v4=p5[1];p4=p5[2];v3=p4[1];m=p7[2][2][2][2][2]
        entry=ROOT/NAME;m.ancestors(entry);st=entry.lstat()
        require(m.plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
        args=sys.argv[1:];require(bool(args),'route')
        if args[0] not in ('inspect',*ROUTES):
            if args[0] in v8.ROUTES:require(len(args)==v8.ROUTES[args[0]]+1 and all(m.pin(x) for x in args[1:]),'v8 route')
            elif args[0] in v7.ROUTES:require(len(args)==v7.ROUTES[args[0]]+1 and all(m.pin(x) for x in args[1:]),'v7 route')
            elif args[0] in v6.ROUTES:require(len(args)==7 and all(m.pin(x) for x in args[1:]),'v6 route')
            elif args[0] in v5.ROUTES:require(len(args)==v5.ROUTES[args[0]]+1 and all(m.pin(x) for x in args[1:]),'v5 route')
            elif args[0]==v4.ROUTE:require(len(args)==6 and all(m.pin(x) for x in args[1:]),'dictionary route')
            elif args[0] in v3.ROUTES:require(len(args)==1,'preparation route')
            elif args[0]=='model-claim':require(len(args)==4 and all(m.pin(x) for x in args[1:]),'model route')
            else:m.select(args)
            require({n:capture(n) for n in PINS}==raw,'prelaunch source')
            child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(ROOT/V8),*PINS[V8],*args],cwd=ROOT)
            require(child.returncode in (0,2) and (args==['review'] or child.returncode==2),'v8 exit')
            require({n:capture(n) for n in PINS}==raw,'postlaunch source')
            return child.returncode
        inspect=args==['inspect']
        require(inspect or (args[0] in ROUTES and len(args)==ROUTES[args[0]]+1 and all(m.pin(x) for x in args[1:])),'route arguments')
        s=sources(raw,v8,prior)
        with tempfile.TemporaryDirectory(prefix='lexigen-managed-onnx-v9-') as td:
            root=Path(td).resolve(strict=True);v6.materialize(m,root,s)
            require(sources(raw,v8,prior)==s,'prelaunch source');v6.check_capsule(m,root,s)
            if inspect:
                report('CONSISTENT_SOURCE_ONLY',managed_routes=['inspect','review','recover','g0','dictionary-claim',
                    'prepare-external','external-authorization','asset-intake','model-claim','prepare-external-edit',
                    'prepare-external-revoke','dictionary-product-claim','dependency-claim','prepare-joint-external',
                    'joint-external-authorization',*v6.ROUTES,*v7.ROUTES,*v8.ROUTES,*ROUTES],
                    fixed_source_count=len(s),fixed_source_bytes=sum(map(len,s.values())),
                    legacy_sources_retained_as_evidence=list(m.LEGACY),legacy_direct_execution_remains_reachable=True,
                    managed_legacy_dispatch_allowed=False,distribution_verified=False,binary_count=0,actual_payload_count=0,dispatched=False)
                return 0
            preparing=args[0]=='prepare-onnx-diagnostic';data=sys.stdin.buffer.read(LIMIT+1)
            require(len(data)<=LIMIT,'request size')
            child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(root/D),*PINS[D],
                'prepare' if preparing else 'intake',*args[1:]],input=data,cwd=root,capture_output=True,timeout=300)
            require(child.returncode in (1,2) and not child.stderr and 0<len(child.stdout)<=65536,'denial response')
            out=json.loads(child.stdout.decode('utf8'),object_pairs_hook=m.unique,parse_constant=m.reject)
            require(type(out) is dict and out['status']==('BLOCKED' if child.returncode==2 else 'REJECTED')
                and out['scope']==d.SCOPE and out['admission']=='DENIED' and all(out[k] is v for k,v in d.FLAGS.items())
                and out['signature_structure_checked'] is False,'diagnostic denial')
            if out['status']=='BLOCKED':
                q=out['diagnostic'];g=q['graph']
                require(q['proof_sha256']==args[2] and q['complete_request_sha256']==args[8]
                    and q['wheel_request_sha256']==args[10] and out['diagnostic_sha256']==d.sha(d.canonical(q))
                    and q['status']=='BLOCKED' and q['admission']=='DENIED' and q['operation']==out['operation']
                    and out['g0_gates_blocked']==8 and g['missing_fixed_roots']==['onnxruntime']
                    and g['known_embedding_nodes']==25 and g['unknown_actual_closure'] is True
                    and len(g['scenarios'])==2 and all(x['candidate_graph_only'] is True for x in g['scenarios'])
                    and out['phase']==('diagnostic-prepared' if preparing else 'diagnostic-verified-denied')
                    and (q['wheel_evidence_sha256']==args[1] if preparing else out['diagnostic_sha256']==args[11]),'diagnostic binding')
            v6.check_capsule(m,root,s);require(sources(raw,v8,prior)==s,'postlaunch source')
            print(canonical(out).decode('ascii'),flush=True);return 2
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        report('REJECTED',admission='DENIED',dispatch_state='not-established',transaction_outcome_known=False);return 2
if __name__=='__main__':raise SystemExit(main())

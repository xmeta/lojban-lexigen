"""Managed v4 adds denied, operation-bound dictionary product claims.

The pinned v3 owns all prior routes. No dictionary payload, actual rights,
production distribution or global execution enforcement is provided.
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
NAME='tools/run_product_managed_entry_v4.py'
V3='tools/run_product_managed_entry_v3.py'
DICTIONARY='tools/product_external_dictionary_claim_intake_v1.py'
PINS={
 V3:('28938208a1c210ea16e54aef5009a6cf99c11d6b','cfee55ee4a38924729289fbe0c6f213d43d74a1ab6ccaac27755e057d4fd420a'),
 DICTIONARY:('57f412cabd7996eed9a75d1f1e3b6f832df336bc','019f4ab6cd57a06f61f7508b2798f1c096f304508b3cde926fb21a61e148c137')}
ROUTE='dictionary-product-claim'
SCOPE='managed public synthetic entry v4; dictionary product claims denied'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    actual_dictionary_used=False,actual_derivation_verified=False,source_bytes_verified=False,
    artifact_bytes_verified=False,rights_authenticated=False,claimant_authenticated=False,
    producer_independence_authenticated=False,independent_pin_origin_verified=False,
    comparison_authorized=False,product_import_authorized=False,product_use_authorized=False,
    redistribution_authorized=False,actual_comparison=None,formal_g0_accepted=False,
    formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)
LIMIT=262144

def require(ok,why):
    if not ok:raise ValueError(why)
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def capture(name):
    require(name in PINS,'fixed source census')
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
    v3=types.ModuleType('_fixed_managed_v3');v3.__file__=str(ROOT/V3)
    exec(compile(raw[V3],v3.__file__,'exec',dont_inherit=True),v3.__dict__)
    require(v3.ROOT==ROOT and v3.NAME==V3,'v3 origin')
    prior=v3.load()
    return raw,v3,prior
def sources(raw,v3,prior):
    require({n:capture(n) for n in PINS}==raw,'source capture')
    s=v3.sources(prior[1],prior[2],prior[3],prior[0])
    require(DICTIONARY not in s,'source collision')
    s[DICTIONARY]=raw[DICTIONARY]
    return s
def report(status,**kw):
    print(canonical(dict(scope=SCOPE,status=status,**kw,**FLAGS)).decode('ascii'),flush=True)
def dictionary_route(raw,v3,prior,args):
    m=prior[2]
    inspect=args==['inspect']
    require(inspect or (len(args)==6 and all(m.pin(x) for x in args[1:])),'dictionary route arguments')
    s=sources(raw,v3,prior)
    with tempfile.TemporaryDirectory(prefix='lexigen-managed-dictionary-v4-') as td:
        root=Path(td).resolve(strict=True);m.materialize(root,s)
        require(sources(raw,v3,prior)==s,'prelaunch sources');m.check_capsule(root,s)
        if inspect:
            report('CONSISTENT_SOURCE_ONLY',managed_routes=['inspect','review','recover','g0','dictionary-claim',
                'prepare-external','external-authorization','asset-intake','model-claim',*v3.ROUTES,ROUTE],
                fixed_source_count=len(s),fixed_source_bytes=sum(map(len,s.values())),
                legacy_sources_retained_as_evidence=list(m.LEGACY),legacy_direct_execution_remains_reachable=True,
                managed_legacy_dispatch_allowed=False,distribution_verified=False,
                binary_count=0,actual_payload_count=0,dispatched=False)
            return 0
        bundle,request,manifest,comparison,selection=args[1:]
        data=sys.stdin.buffer.read(LIMIT+1);require(len(data)<=LIMIT,'request size')
        p=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(root/DICTIONARY),*PINS[DICTIONARY],
            '--bundle-sha256',bundle,'--expected-request-sha256',request,'--expected-manifest-sha256',manifest,
            '--expected-comparison-sha256',comparison,'--expected-selection-sha256',selection],
            input=data,cwd=root,capture_output=True,timeout=120)
        require(p.returncode in (1,2) and not p.stderr and 0<len(p.stdout)<=65536,'dictionary response')
        out=json.loads(p.stdout.decode('utf8'),object_pairs_hook=m.unique,parse_constant=m.reject)
        require(type(out) is dict and out['status']==('BLOCKED' if p.returncode==2 else 'REJECTED')
            and out['scope']=='operation-bound external dictionary metadata claim intake v1; denied'
            and all(out[k] is v for k,v in FLAGS.items()),'dictionary authority')
        if out['status']=='BLOCKED':
            require((out['bundle_sha256'],out['g0_request_sha256'],out['g0_manifest_sha256'],
                out['comparison_pins_sha256'],out['product_selection_sha256'])==(bundle,request,manifest,comparison,selection)
                and (out['comparison_field_count'],out['retained_field_count'],out['comparison_only_field_count'],
                    out['product_claim_count'])==(13,4,9,8)
                and all(out[k] is True for k in ('comparison_metadata_claim_consistent','product_claim_metadata_consistent',
                    'comparison_only_fields_excluded_from_product','contributor_fields_excluded'))
                and out['external_normalization_lineage_authenticated'] is False,'dictionary response binding')
        m.check_capsule(root,s);require(sources(raw,v3,prior)==s,'postlaunch sources')
        print(canonical(out).decode('ascii'),flush=True);return 2
def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'fixed managed entry')
        raw,v3,prior=load();m=prior[2]
        entry=ROOT/NAME;m.ancestors(entry)
        st=entry.lstat();require(m.plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
        args=sys.argv[1:]
        if args and args[0] in ('inspect',ROUTE):
            require(args[0]==ROUTE or args==['inspect'],'inspect arguments')
            return dictionary_route(raw,v3,prior,args)
        if args and args[0] in v3.ROUTES:require(len(args)==1,'prior preparation arguments')
        elif args and args[0]=='model-claim':require(len(args)==4 and all(m.pin(x) for x in args[1:]),'model route arguments')
        else:m.select(args)
        require({n:capture(n) for n in PINS}==raw and v3.load()[0]==prior[0],'prelaunch source')
        child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(ROOT/V3),*PINS[V3],*args],cwd=ROOT)
        require(child.returncode in (0,2) and (args==['review'] or child.returncode==2),'v3 exit')
        require({n:capture(n) for n in PINS}==raw and v3.load()[0]==prior[0],'postlaunch source')
        return child.returncode
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        report('REJECTED',dispatch_state='not-established',transaction_outcome_known=False);return 2

if __name__=='__main__':raise SystemExit(main())

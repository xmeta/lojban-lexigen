"""Managed v3 adds two denied external request preparation routes.

The unchanged v2 entry owns all prior routes. A fixed source-only capsule
permits explicit synthetic setup adoption; edit/revoke are never dispatched.
Not a production distribution or OS/global entry enforcement mechanism.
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
NAME='tools/run_product_managed_entry_v3.py'
V2='tools/run_product_managed_entry_v2.py'
PREPARE='tools/product_external_request_prepare_v2.py'
PINS={
 V2:('66c485651757d4dda59246418ad08e63c4ae5d34','9ecca68e5b0f7e04dc189af2acf8abea7b8005ceaa608ea497f9cab02bc2c45e'),
 PREPARE:('ea69ad2517c7ed7e42c4d6beabc122871c7877bd','2e49ea2f6e62422b6424746e2464f97c0f7fb19029cde051518b5c0893aad178')}
ROUTES={'prepare-external-edit':'edit','prepare-external-revoke':'revoke'}
SCOPE='managed public synthetic entry v3; external edit/revoke requests denied'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
    external_authorization_verified=False,target_mutation_dispatched=False,
    formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0)

def require(ok,why):
    if not ok:raise ValueError(why)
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
    v2=types.ModuleType('_fixed_managed_v2');v2.__file__=str(ROOT/V2)
    exec(compile(raw[V2],v2.__file__,'exec',dont_inherit=True),v2.__dict__)
    require(v2.ROOT==ROOT and v2.NAME==V2,'v2 origin')
    v1,prior=v2.load()
    return raw,v2,v1,prior
def sources(v2,v1,prior,raw):
    require({n:v2.capture(n) for n in v2.PINS}==prior and {n:capture(n) for n in PINS}==raw,'source capture')
    s=v1.capture_all()
    require(v2.MODEL not in s and PREPARE not in s,'source collision')
    s.update({v2.MODEL:prior[v2.MODEL],PREPARE:raw[PREPARE]})
    return s
def report(status,**kw):
    print(json.dumps(dict(scope=SCOPE,status=status,**kw,**FLAGS),
        sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False),flush=True)
def route(raw,v2,v1,prior,args):
    s=sources(v2,v1,prior,raw)
    with tempfile.TemporaryDirectory(prefix='lexigen-managed-external-v3-') as td:
        root=Path(td).resolve(strict=True);v1.materialize(root,s)
        require(sources(v2,v1,prior,raw)==s,'prelaunch sources')
        v1.check_capsule(root,s)
        if args==['inspect']:
            report('CONSISTENT_SOURCE_ONLY',managed_routes=['inspect','review','recover','g0','dictionary-claim',
                'prepare-external','external-authorization','asset-intake','model-claim',*ROUTES],
                fixed_source_count=len(s),fixed_source_bytes=sum(map(len,s.values())),
                legacy_sources_retained_as_evidence=list(v1.LEGACY),legacy_direct_execution_remains_reachable=True,
                managed_legacy_dispatch_allowed=False,distribution_verified=False,
                binary_count=0,actual_payload_count=0,dispatched=False)
            return 0
        require(len(args)==1 and args[0] in ROUTES,'target route arguments')
        # Interactive fixed child controls two separate consent transitions.
        # Only the synthetic adoption can write. The target returns denial.
        p=subprocess.run([sys.executable,'-I','-B','-S','-c',v1.BOOT,str(root/PREPARE),
            *PINS[PREPARE],ROUTES[args[0]]],cwd=root,check=False)
        require(p.returncode==2,'target route exit')
        v1.check_capsule(root,s)
        require(sources(v2,v1,prior,raw)==s,'postlaunch sources')
        return 2
def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'fixed managed entry')
        raw,v2,v1,prior=load()
        entry=ROOT/NAME;v1.ancestors(entry)
        st=entry.lstat();require(v1.plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
        args=sys.argv[1:]
        if args and args[0] in ('inspect',*ROUTES):
            require(len(args)==1,'route arguments')
            return route(raw,v2,v1,prior,args)
        if args and args[0]=='model-claim':
            require(len(args)==4 and all(v1.pin(x) for x in args[1:]),'model route arguments')
        else:v1.select(args)
        require({n:capture(n) for n in PINS}==raw and {n:v2.capture(n) for n in v2.PINS}==prior,'prelaunch source')
        child=subprocess.run([sys.executable,'-I','-B','-S','-c',v1.BOOT,str(ROOT/V2),*PINS[V2],*args],cwd=ROOT)
        require(child.returncode in (0,2) and (args==['review'] or child.returncode==2),'v2 exit')
        require({n:capture(n) for n in PINS}==raw and {n:v2.capture(n) for n in v2.PINS}==prior,'postlaunch source')
        return child.returncode
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        report('REJECTED',dispatch_state='not-established',transaction_outcome_known=False)
        return 2

if __name__=='__main__':raise SystemExit(main())

"""Fixed v11 entry: owner-local synthetic review; production admission denied."""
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
NAME='tools/run_product_managed_entry_v11.py'
V10='tools/run_product_managed_entry_v10.py'
LIFE='tools/run_product_synthetic_operation_boundary_v8.py'
LEASE='tools/product_synthetic_owner_scoped_lease_v1.py'
PINS={
 V10:('33d17ace67f42d2d5b0134b929180ee26be3558d','1205fe4a0f175c22170d004d21e014465ebb24261d29140e1a584f18086567fe'),
 LIFE:('c55e53519780a5ddc42f8a4b7b7a22dd942c1d19','cee444d53128f470948824f02f88eb1a9ad55f8530abd877350dbab910ab01bf'),
 LEASE:('113e45e134ab7df3190ec8b5139280532f82c968','6863a67c4968de3e1fa89dbb2488c5591c782940421490e0a73f8be8c8be089d')}
SCOPE='managed public synthetic entry v11; owner-local lease only'
ROUTE='review-owner-scoped'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 external_authorization_verified=False,external_identity_authenticated=False,independent_trust_root_verified=False,
 formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0,
 custodian_loss_recovery_verified=False,shared_db_multi_custodian_verified=False,distribution_verified=False,
 global_execution_enforcement=False)
def require(ok,why):
    if not ok:raise ValueError(why)
def capture(name):
    require(name in PINS,'source census');p=ROOT/name
    for q in (*reversed(p.parents),p):
        st=q.lstat();require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400),'source link')
    st=p.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and p.resolve()==p and 0<st.st_size<=65536,'source type')
    ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink,getattr(x,'st_file_attributes',0))
    with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(65537);b=os.fstat(f.fileno())
    z=p.lstat()
    require(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns
        and len(raw)==st.st_size,'source changed')
    require((hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PINS[name],'source pin')
    return raw
def load():
    raw={n:capture(n) for n in PINS};v10=types.ModuleType('_fixed_managed_v10');v10.__file__=str(ROOT/V10)
    exec(compile(raw[V10],v10.__file__,'exec',dont_inherit=True),v10.__dict__)
    require(v10.ROOT==ROOT and v10.NAME==V10,'prior origin')
    return raw,v10,v10.load()
def sources(raw,v10,prior):
    require({n:capture(n) for n in PINS}==raw,'source capture')
    s=v10.sources(prior[0],prior[1],prior[3]);require(not set(s)&set(raw),'source collision')
    s.update(raw);return s
def report(status,**kw):
    print(json.dumps(dict(scope=SCOPE,status=status,**kw,**FLAGS),sort_keys=True,ensure_ascii=True,allow_nan=False),flush=True)
def main():
    try:
        require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'fixed entry')
        raw,v10,prior=load()
        p9=prior[3];p8=p9[3];p7=p8[2];v6=p7[1];m=p7[2][2][2][2][2]
        entry=ROOT/NAME;m.ancestors(entry);st=entry.lstat()
        require(m.plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
        args=sys.argv[1:];require(bool(args),'route')
        if args[0] not in ('inspect','review',ROUTE,'recover'):
            require(args[0] in (*v10.PRIOR_ROUTES,*v10.ROUTES),'closed prior route')
            require({n:capture(n) for n in PINS}==raw,'prelaunch source')
            child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(ROOT/V10),*PINS[V10],*args],cwd=ROOT)
            require(child.returncode==2,'prior exit')
            require({n:capture(n) for n in PINS}==raw,'postlaunch source')
            return 2
        require(len(args)==1,'route arguments')
        s=sources(raw,v10,prior)
        with tempfile.TemporaryDirectory(prefix='lexigen-managed-owner-lease-v11-') as td:
            root=Path(td).resolve(strict=True);v6.materialize(m,root,s)
            require(sources(raw,v10,prior)==s,'prelaunch sources');v6.check_capsule(m,root,s)
            if args==['inspect']:
                report('CONSISTENT_SOURCE_ONLY',managed_routes=[*v10.PRIOR_ROUTES,*v10.ROUTES,ROUTE],
                    fixed_source_count=len(s),fixed_source_bytes=sum(map(len,s.values())),
                    review_target=LIFE,owner_lease_source=LEASE,legacy_sources_retained_as_evidence=list(m.LEGACY),
                    legacy_direct_execution_remains_reachable=True,managed_legacy_dispatch_allowed=False,
                    binary_count=0,actual_payload_count=0,dispatched=False)
                return 0
            mode='recover' if args==['recover'] else 'review-adopt'
            # Real interactive process, not a callback or injected owner.
            child=subprocess.run([sys.executable,'-I','-B','-S','-c',m.BOOT,str(root/LIFE),*PINS[LIFE],mode],cwd=root)
            require(child.returncode in (0,2) and (mode!='recover' or child.returncode==2),'lifecycle exit')
            v6.check_capsule(m,root,s);require(sources(raw,v10,prior)==s,'postlaunch sources')
            return child.returncode
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError):
        report('REJECTED',admission='DENIED',transaction_outcome_known=False);return 2
if __name__=='__main__':raise SystemExit(main())

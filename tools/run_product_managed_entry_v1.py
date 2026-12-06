"""Managed public synthetic routes from a fixed source-only temporary capsule.

This is an application-level dispatch boundary, not an OS sandbox, global
entrypoint lock, executable distribution, external identity or permission.
Legacy sources remain necessary as pinned evidence and are physically reachable
to a trusted local developer. Only fixed targets can be launched here.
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

ROOT=Path(__file__).absolute().parents[1]
NAME='tools/run_product_managed_entry_v1.py'
BASE='5be864bb79df73789e7846c09f62c2f1ff1af990'
MANIFEST='docs/evidence/product-managed-source-capsule-v1-20261207.json'
MANIFEST_PIN=('25ba72e431d3038472320ebc4a20f5df4be2778c','56fa669dd2c793a773057e656e7490c24dc46b9e1e1e2e072c4c6cb2fb611b71')
ENTRY='tools/run_product_synthetic_operation_boundary_v7.py'
ENTRY_PIN=('609dcca73509fd4cc89993a2976d67ec900749d9','90f78447315801eaecf78465c91cce0e82d6bb1c6deb5f91adc459d505592de9')
G0='tools/product_g0_input_preflight_v3.py'
G0_PIN=('0b22def3eac674657c5176d8bc7fce531314d038','8fa11bcef31b0e3072e1e9bb0ee4ae1e701964953118b1926b5076837ee63bab')
AUTH='tools/product_external_operation_authorization_intake_v1.py'
AUTH_PIN=('6e93b22c035622e901f8198b7f506e8e667b5abd','2038059eca7d1aa2b3aba1e5724e7081403f2abc624f60ccde05c7d2f5aa4070')
ASSET='tools/product_g0_asset_intake_v1.py'
ASSET_PIN=('4db826258cff434dda0684f1eabd7d05193d98e1','dfc2208e4cb492bcadd563c91298926353a5696f29cfe3c7ed2114fdaff9c8b1')
PREPARE='tools/product_external_request_prepare_v1.py'
PREPARE_PIN=('6aad36e6a8fcc93c435848012c36a6ece20d380a','4368b3a1c6622aa3cd66164f1498b999d40d6b5e8fab915d549a129b150734fa')
SCOPE='fixed public synthetic source-only execution capsule; no distribution authority'
FLAGS=dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
 user_identity_authenticated=False,external_authorization_authenticated=False,
 formal_g0_accepted=False,formal_gate=False,freeze=False,freeze_allowed=False,gold_set_count=0,
 actual_dictionary_used=False,actual_model_used=False,redistribution_authorized=False,
 global_execution_enforcement=False,distribution_verified=False,os_sandbox_verified=False,
 custodian_loss_recovery_verified=False)
LIMIT=2**20
LEGACY=(
 'tools/product_user_query.py','tools/product_user_query.sh',
 'tools/product_native_user_adoption.py','tools/product_native_user_adoption.sh',
 'tools/product_native_user_lifecycle.py','tools/product_native_user_lifecycle.sh',
 'tools/product_user_query_resolve_v2.py','tools/product_user_query_resolve_v2.sh',
 'tools/product_user_adoption_v2.py','tools/product_user_adoption_v2.sh',
 'tools/product_user_lifecycle_v2.py','tools/product_user_lifecycle_v2.sh',
 'tools/run_product_v2_service.py','tools/product_v2_authorized_service.py',
 'tools/product_synthetic_transaction_v2.py','tools/product_synthetic_recovery_probe_v2.py',
 'tools/run_product_synthetic_indexed_workflow_v4.py','tools/run_product_synthetic_operation_boundary_v5.py',
 'tools/run_product_synthetic_operation_boundary_v6.py','src/lib.rs','src/main.rs','src/store.rs','Cargo.toml')
ERRORS=(ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,RuntimeError,
 UnicodeError,OverflowError,RecursionError,subprocess.SubprocessError)

def require(ok,reason):
    if not ok:raise ValueError(reason)

def canonical(doc):
    return json.dumps(doc,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def sha(raw):return hashlib.sha256(raw).hexdigest()
def pins(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode('ascii')+b'\0'+raw).hexdigest(),sha(raw)
def pin(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None and value!='0'*64

def unique(pairs):
    doc={}
    for k,v in pairs:
        require(k not in doc,'duplicate JSON key');doc[k]=v
    return doc

def reject(_):raise ValueError('nonfinite JSON')

def plain(st,kind):
    return kind(st.st_mode) and not stat.S_ISLNK(st.st_mode) and not(getattr(st,'st_file_attributes',0)&0x400)

def ancestors(path):
    for part in reversed(path.parents):
        require(plain(part.lstat(),stat.S_ISDIR),'non-directory or linked ancestor')

def capture(root,relative,expected=None):
    """Only fixed callers supply relative paths; no caller API for selecting source roots."""
    require(type(relative) is str and re.fullmatch(
        r'(?:tools/[a-zA-Z0-9_]+\.(?:py|sh)|src/[a-zA-Z0-9_]+\.rs|docs/evidence/[a-zA-Z0-9_-]+\.json|Cargo\.toml)',relative),
        'source path')
    path=root/relative;ancestors(path)
    st=path.lstat()
    require(plain(st,stat.S_ISREG) and st.st_nlink==1 and 0<st.st_size<=LIMIT
        and path.resolve(strict=True)==path,'source file')
    ident=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_nlink,getattr(s,'st_file_attributes',0))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
        a=os.fstat(f.fileno());raw=f.read(LIMIT+1);b=os.fstat(f.fileno())
    ancestors(path);z=path.lstat()
    require(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns
        and a.st_ctime_ns==b.st_ctime_ns and len(raw)==st.st_size,'source changed')
    if expected is not None:require(pins(raw)==expected,'source pin')
    return raw

def capture_all():
    raw=capture(ROOT,MANIFEST,MANIFEST_PIN)
    doc=json.loads(raw.decode('ascii'),object_pairs_hook=unique,parse_constant=reject)
    require(canonical(doc)==raw and set(doc)=={'schema','scope','base','entry','files'}
        and type(doc['schema']) is int and doc['schema']==1 and doc['scope']==SCOPE
        and doc['base']==BASE and doc['entry']==ENTRY and type(doc['files']) is list
        and len(doc['files'])==161,'manifest schema')
    rows={};sources={}
    for row in doc['files']:
        require(type(row) is dict and set(row)=={'path','git_blob','sha256','bytes','reference'},'source row')
        p=row['path'];require(type(p) is str and p not in rows and type(row['bytes']) is int
            and 0<row['bytes']<=LIMIT and type(row['git_blob']) is str
            and re.fullmatch('[0-9a-f]{40}',row['git_blob']) and pin(row['sha256']),'source identity')
        content=capture(ROOT,p,(row['git_blob'],row['sha256']))
        require(len(content)==row['bytes'],'source size')
        rows[p]=row;sources[p]=content
    require(list(rows)==sorted(rows) and sum(map(len,sources.values()))==3049223
        and pins(sources[ENTRY])==ENTRY_PIN and pins(sources[G0])==G0_PIN
        and set(LEGACY)<=rows.keys(),'source census')
    require(rows[ENTRY]['reference'] is None,'source root reference')
    for p,row in rows.items():
        if p==ENTRY:continue
        seen={p};n=p
        while n!=ENTRY:
            parent=rows[n]['reference']
            require(type(parent) is str and parent in rows and parent not in seen,'source reference chain')
            ref=rows[n]
            require(ref['git_blob'].encode('ascii') in sources[parent] or ref['sha256'].encode('ascii') in sources[parent],
                'source reference pin')
            seen.add(parent);n=parent
    require(capture(ROOT,MANIFEST,MANIFEST_PIN)==raw,'manifest changed')
    for path,expected in ((AUTH,AUTH_PIN),(ASSET,ASSET_PIN),(PREPARE,PREPARE_PIN)):
        require(path not in sources,'additional source collision')
        sources[path]=capture(ROOT,path,expected)
    return sources

def expected_dirs(sources):
    out=set()
    for path in sources:
        for part in Path(path).parents:
            if part!=Path('.'):out.add(part.as_posix())
    return out

def check_capsule(root,sources):
    """Exact directory census and full source re-capture; no payload scan."""
    names=set();dirs=set()
    def walk(p):
        require(plain(p.lstat(),stat.S_ISDIR),'capsule directory')
        for child in p.iterdir():
            rel=child.relative_to(root).as_posix();st=child.lstat()
            if plain(st,stat.S_ISDIR):
                require(rel in expected_dirs(sources),'extra capsule directory')
                dirs.add(rel);walk(child)
            else:
                require(rel in sources and plain(st,stat.S_ISREG),'extra capsule file')
                names.add(rel)
    walk(root)
    require(names==set(sources) and dirs==expected_dirs(sources),'capsule census')
    for p,raw in sources.items():
        require(capture(root,p,pins(raw))==raw,'capsule source changed')

def materialize(root,sources):
    require(plain(root.lstat(),stat.S_ISDIR) and not any(root.iterdir()),'fresh capsule')
    for p,raw in sources.items():
        path=root/p;path.parent.mkdir(parents=True,exist_ok=True);ancestors(path)
        with path.open('xb') as f:f.write(raw)
    check_capsule(root,sources)

BOOT=r'''
import hashlib,os,stat,sys
from pathlib import Path
p=Path(sys.argv[1]);blob,pin=sys.argv[2:4];args=sys.argv[4:]
if not(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and p.is_absolute()):
    raise SystemExit(2)
for part in (*reversed(p.parents),p):
    st=part.lstat()
    if stat.S_ISLNK(st.st_mode) or (getattr(st,'st_file_attributes',0)&0x400):
        raise SystemExit(2)
st=p.lstat()
if not(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=2**20 and p.resolve(strict=True)==p):
    raise SystemExit(2)
with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)),'rb') as f:
    a=os.fstat(f.fileno());raw=f.read(2**20+1);b=os.fstat(f.fileno())
z=p.lstat()
ident=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_size,x.st_mtime_ns,x.st_nlink)
if not(ident(st)==ident(a)==ident(b)==ident(z) and st.st_ctime_ns==z.st_ctime_ns and a.st_ctime_ns==b.st_ctime_ns
       and len(raw)==st.st_size and (hashlib.sha1(b'blob '+str(len(raw)).encode('ascii')+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==(blob,pin)):
    raise SystemExit(2)
sys.argv=[str(p),*args]
g={'__name__':'__main__','__file__':str(p),'__package__':None}
exec(compile(raw,str(p),'exec',dont_inherit=True),g)
'''

def select(args):
    """Closed exact route grammar. Never accept arbitrary entrypoint/argv."""
    if args==['inspect']:return 'inspect',None,()
    if args==['review']:return 'review',ENTRY,('review-adopt',)
    if args==['recover']:return 'recover',ENTRY,('recover',)
    if args==['prepare-external']:return 'prepare-external',PREPARE,()
    if len(args)==2 and args[0] in ('g0','dictionary-claim') and pin(args[1]):
        return args[0],G0,('--request-sha256' if args[0]=='g0' else '--dictionary-claim-sha256',args[1])
    if len(args)==3 and args[0] in ('external-authorization','asset-intake') and all(pin(x) for x in args[1:]):
        return args[0],AUTH if args[0]=='external-authorization' else ASSET,(
            '--bundle-sha256',args[1],
            '--expected-proof-sha256' if args[0]=='external-authorization' else '--expected-request-sha256',args[2])
    raise ValueError('unsupported managed route')

def report(status,**kw):
    print(canonical(dict(scope=SCOPE,status=status,**kw,**FLAGS)).decode('ascii'),flush=True)

def run():
    require(__name__=='__main__' and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
        and Path(os.path.abspath(sys.argv[0]))==Path(os.path.abspath(__file__))==ROOT/NAME,'managed entry')
    entry=ROOT/NAME;ancestors(entry)
    st=entry.lstat();require(plain(st,stat.S_ISREG) and st.st_nlink==1 and entry.resolve(strict=True)==entry,'entry type')
    route,target,args=select(sys.argv[1:])
    sources=capture_all()
    with tempfile.TemporaryDirectory(prefix='lexigen-managed-public-v1-') as td:
        root=Path(td).resolve(strict=True)
        materialize(root,sources)
        # No changed repository source is accepted at the launch boundary.
        require(capture_all()==sources,'prelaunch source change')
        check_capsule(root,sources)
        if target is None:
            report('CONSISTENT_SOURCE_ONLY',managed_routes=['inspect','review','recover','g0','dictionary-claim','prepare-external','external-authorization','asset-intake'],
                fixed_source_count=len(sources),fixed_source_bytes=sum(map(len,sources.values())),
                manifest_sha256=MANIFEST_PIN[1],legacy_sources_retained_as_evidence=list(LEGACY),
                legacy_direct_execution_remains_reachable=True,managed_legacy_dispatch_allowed=False,
                binary_count=0,actual_payload_count=0,dispatched=False)
            return 0
        command=[sys.executable,'-I','-B','-S','-c',BOOT,str(root/target),*pins(sources[target]),*args]
        # The fixed v7 child owns interactive consent and service dispatch. A
        # child return other than 0/2 is never converted to success.
        if route in ('review','recover','prepare-external'):
            child=subprocess.run(command,cwd=root,check=False)
            code=child.returncode
            require(code in (0,2) and (route=='review' or code==2),'child exit')
        else:
            cap=524288 if target==AUTH else 262144 if target==ASSET else 65536
            raw=sys.stdin.buffer.read(cap+1)
            require(len(raw)<=cap,'request size')
            child=subprocess.run(command,input=raw,cwd=root,capture_output=True,timeout=120,check=False)
            require(child.returncode in (1,2) and not child.stderr and 0<len(child.stdout)<=8192,'denial response')
            out=json.loads(child.stdout.decode('utf8'),object_pairs_hook=unique,parse_constant=reject)
            require(type(out) is dict and out['status']==('BLOCKED' if child.returncode==2 else 'REJECTED')
                and all(out[k] is False for k in ('production_authorized','execution_authorized','mutation_authorized',
                'formal_g0_accepted','formal_gate','freeze','freeze_allowed','user_identity_authenticated')),'denial authority')
            require(type(out['gold_set_count']) is int and out['gold_set_count']==0,'denial gold')
            if target==AUTH:
                require(all(out[k] is False for k in ('external_authorization_verified','signature_authenticated',
                    'service_invoked','service_db_created','service_db_opened','replay_prevention_verified')),'external denial')
                if out['status']=='BLOCKED':
                    require(out['bundle_sha256']==args[1] and out['proof_sha256']==args[3],'external response binding')
            if target==ASSET:
                require(all(out[k] is False for k in ('actual_asset_verified','actual_rights_authenticated',
                    'execution_permission','redistribution_permission','formal_quality_verified')),'asset denial')
                if out['status']=='BLOCKED':
                    require(out['bundle_sha256']==args[1] and out['request_sha256']==args[3],'asset response binding')
            code=2
        check_capsule(root,sources)
        require(capture_all()==sources,'postlaunch source change')
        if route not in ('review','recover','prepare-external'):
            print(canonical(out).decode('ascii'),flush=True)
        return code

def main():
    try:return run()
    except ERRORS:
        report('REJECTED',dispatch_state='not-established',transaction_outcome_known=False)
        return 2

if __name__=='__main__':raise SystemExit(main())

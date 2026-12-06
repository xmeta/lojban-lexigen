"""PUBLIC SYNTHETIC ONLY complete service-process restart fixture (v3).

A trusted external test harness owns a private temporary parent and holds a
scoped recovery capability/checkpoint; it never owns a live PR98 Sandbox.
The first service process creates the sandbox, then exits. Each subsequent
service process attaches only that sandbox, validates its entire journal and
executes the unchanged frozen PR98 transaction. No production/authentication
claim, arbitrary DB/path API, or recovery after loss of the external harness.
Same-user hostile processes/interpreter, filesystem rollback of an unobserved
commit, and power-loss durability are outside this test's trust boundary.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import types

SCOPE="public synthetic complete service restart probe v3"
PRIOR98="product_synthetic_transaction_v2.py"
PRIOR99="product_synthetic_recovery_probe_v2.py"
PINS={
    PRIOR98:("cae6d54e822d07426e1c0f2cee98ccdf06263717","722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856"),
    PRIOR99:("dd0a8029d604411457901eeac98a666ae724a714","14fb06c4d081137a622f01c8f89a462c8bebd38da30024e18e0e3c8cf363e80f"),
}
MARKER="synthetic-recovery-v3.json"
PARENT_PREFIX="lexigen-durable-fixture-v3-"
SOURCE_CAP=65536
REQUEST_CAP=262144
RESPONSE_CAP=4*2**20
CRASH_CODES={"after_history":73,"after_fts":74,"after_commit":75}
FLAGS=dict(production_authorized=False,execution_authorized=False,identity_authenticated=False,
    external_authorization_verified=False,formal_g0_accepted=False,harness_loss_recovery_verified=False,
    power_loss_durability_verified=False,actual_morphology_verified=False)
BOOTSTRAP=("import hashlib,sys\n"
           "n=int(sys.argv[1]); assert 0<n<=65536\n"
           "raw=sys.stdin.buffer.read(n)\n"
           "if len(raw)!=n or hashlib.sha256(raw).hexdigest()!=sys.argv[2]: raise SystemExit(91)\n"
           "g={'__name__':'_complete_restart_fixture_service'}\n"
           "exec(compile(raw,'<captured-complete-restart-probe>','exec',dont_inherit=True),g)\n"
           "raise SystemExit(g['_child']())\n")


def require(ok,reason):
    if not ok:raise ValueError(reason)


def sha(data):return hashlib.sha256(data).hexdigest()


def canonical(doc):
    return json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf8")


def _unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,"duplicate_json");out[k]=v
    return out


def _reject(_):raise ValueError("nonfinite_json")


def parse(raw):
    value=json.loads(raw.decode("utf8"),object_pairs_hook=_unique,parse_constant=_reject)
    require(type(value) is dict and canonical(value)==raw,"canonical_request")
    return value


def _pin(h):return type(h) is str and re.fullmatch("[0-9a-f]{64}",h) is not None and h!="0"*64
def _id(value):return type(value) is list and len(value)==2 and all(type(x) is int and x>=0 for x in value)
def _encode(raw):return base64.b64encode(raw).decode("ascii")
def _decode(value,limit):
    require(type(value) is str,"encoded_bytes")
    raw=base64.b64decode(value,validate=True)
    require(0<len(raw)<=limit and _encode(raw)==value,"encoded_bytes")
    return raw
def _mac(body,key):return hmac.new(key,canonical(body),hashlib.sha256).hexdigest()
def _signed(body,key):return dict(body,mac=_mac(body,key))
def _unsigned(doc,key,reason):
    require(type(doc) is dict and _pin(doc.get("mac")),reason)
    body=dict(doc);mac=body.pop("mac")
    require(hmac.compare_digest(mac,_mac(body,key)),reason)
    return body


def _plain(path,directory=False):
    require(path.is_absolute() and path.resolve(strict=True)==path,"scope_path")
    for q in (*reversed(path.parents),path):
        st=q.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not(getattr(st,"st_file_attributes",0)&0x400),"scope_link")
        if q!=path or directory:require(stat.S_ISDIR(st.st_mode),"scope_directory")
        else:require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"scope_file")
    return st


def _identity(st):return [st.st_dev,st.st_ino]


def _read(path,maximum):
    path=Path(path).absolute();before=_plain(path)
    require(0<before.st_size<=maximum,"bounded_file_size")
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        a=os.fstat(f.fileno())
        require(_identity(a)==_identity(before) and stat.S_ISREG(a.st_mode),"file_identity")
        raw=f.read(maximum+1);b=os.fstat(f.fileno())
        require(len(raw)==before.st_size==a.st_size==b.st_size and a.st_mtime_ns==b.st_mtime_ns
                and a.st_ctime_ns==b.st_ctime_ns,"file_changed")
    final=_plain(path)
    require(_identity(final)==_identity(before) and final.st_mtime_ns==before.st_mtime_ns
            and final.st_ctime_ns==before.st_ctime_ns,"file_changed")
    return raw


def _load(name,raw):
    require(name in PINS and type(raw) is bytes and 0<len(raw)<=SOURCE_CAP,"prior_source")
    blob=hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
    require((blob,sha(raw))==PINS[name],"prior_source_pin")
    module=types.ModuleType("_fixed_"+name.removesuffix(".py"))
    exec(compile(raw,"<fixed-"+name+">","exec",dont_inherit=True),module.__dict__)
    return module


def _parent(root,root_id):
    require(_id(root_id) and root.parent==Path(tempfile.gettempdir()).resolve(strict=True)
            and re.fullmatch(re.escape(PARENT_PREFIX)+r"[a-z0-9_]{8}",root.name) is not None,"parent_scope")
    st=_plain(root,True)
    require(_identity(st)==root_id,"parent_identity")
    if os.name!="nt":require(stat.S_IMODE(st.st_mode)&0o077==0,"parent_permissions")


def _schema_digest(db):
    rows=db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()
    require(len(rows)<=40,"schema_census")
    return sha(canonical(rows))


def _marker_bytes(body,secret):
    return canonical(dict(scope=SCOPE,capability_binding_sha256=sha(canonical(body)),mac=_mac(body,secret)))


def _create(root,root_id,secret,tx,prior):
    require(not list(root.iterdir()),"creation_parent_not_empty")
    # Only this verified private parent is a temporary-file root in the service.
    tempfile.tempdir=str(root)
    owner=tx.Sandbox().__enter__()
    try:
        prior._scoped_root(owner._root,owner._root.name,owner._root_id,owner._file_id,tx)
        with owner._db() as db:
            schema_sha=_schema_digest(db)
            require(tx._census(db)==0,"creation_not_empty")
        body=dict(schema=1,scope=SCOPE,root_id=root_id,sandbox_name=owner._root.name,
                  sandbox_root_id=list(owner._root_id),db_id=list(owner._file_id),
                  sandbox_id=owner._id,fixture_key=owner._key.hex(),schema_sha256=schema_sha)
        marker=root/MARKER;raw=_marker_bytes(body,secret)
        fd=os.open(marker,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,"O_BINARY",0),0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        cap=_signed(dict(body,marker_id=_identity(_plain(marker)),marker_sha256=sha(raw)),secret)
        # Explicit transfer of ownership to the external harness. No service
        # object survives this process, and no finalizer removes the DB.
        finalizer=owner._temp._finalizer
        require(finalizer.alive,"temporary_owner_finalizer")
        finalizer.detach()
        return cap
    except BaseException:
        owner.__exit__(None,None,None)
        raise


def _attach(root,root_id,cap,secret,tx,prior):
    data=_unsigned(cap,secret,"capability_mac")
    require(set(data)=={"schema","scope","root_id","sandbox_name","sandbox_root_id","db_id","sandbox_id",
                       "fixture_key","schema_sha256","marker_id","marker_sha256"}
            and type(data["schema"]) is int and data["schema"]==1 and data["scope"]==SCOPE
            and data["root_id"]==root_id and all(_id(data[k]) for k in ("sandbox_root_id","db_id","marker_id"))
            and all(_pin(data[k]) for k in ("sandbox_id","fixture_key","schema_sha256","marker_sha256")),
            "capability_scope")
    name=data["sandbox_name"]
    require(type(name) is str and re.fullmatch(r"lexigen-public-synthetic-v2-[a-z0-9_]{8}",name) is not None,
            "sandbox_name")
    require({p.name for p in root.iterdir()}=={name,MARKER},"parent_file_census")
    marker=root/MARKER
    require(_identity(_plain(marker))==data["marker_id"],"marker_identity")
    raw=_read(marker,SOURCE_CAP)
    body={k:v for k,v in data.items() if k not in ("marker_id","marker_sha256")}
    require(sha(raw)==data["marker_sha256"] and raw==_marker_bytes(body,secret),"marker_binding")
    tempfile.tempdir=str(root)
    sandbox=root/name
    path=prior._scoped_root(sandbox,name,data["sandbox_root_id"],data["db_id"],tx)
    owner=object.__new__(tx.Sandbox)
    owner._temp=object();owner._key=bytes.fromhex(data["fixture_key"]);owner._id=data["sandbox_id"]
    owner._root=sandbox;owner._path=path
    owner._root_id=tuple(data["sandbox_root_id"]);owner._file_id=tuple(data["db_id"])
    owner._checked()
    return owner,data["schema_sha256"]


def _checkpoint_ok(prefix,tx):
    require(type(prefix) is list and len(prefix)<=tx.MAX_EVENTS and all(
        type(x) is list and len(x)==2 and all(_pin(h) for h in x) for x in prefix),"checkpoint_schema")


def _journal(db,tx,owner,schema_sha,prefix,base_census):
    """Runs within the exact frozen transaction's read/write snapshot."""
    require(_schema_digest(db)==schema_sha,"journal_schema")
    require(not db.execute("PRAGMA foreign_key_check").fetchone(),"journal_foreign_keys")
    count=base_census(db)
    rows=db.execute("SELECT rowid,command_sha256,authorization_sha256,command FROM synthetic_commands ORDER BY rowid").fetchall()
    require(len(rows)==count,"journal_command_census")
    checkpoint=[]
    for i,(rowid,cp,ap,raw) in enumerate(rows,1):
        require(rowid==i,"journal_order")
        tx.command_check(raw,cp)
        # PR98's permit is deterministic for the same sandbox and command.
        # This is only a fixture-key consistency check, not external auth.
        _,expected=owner.permit(raw,cp)
        require(ap==expected,"journal_permit_binding")
        checkpoint.append([cp,ap])
    require(checkpoint[:len(prefix)]==prefix,"journal_observed_prefix")
    senses=db.execute("SELECT sense_id FROM approval_history UNION SELECT sense_id FROM senses ORDER BY sense_id").fetchall()
    require(len(senses)<=tx.MAX_EVENTS,"journal_sense_census")
    total=0
    for (sense,) in senses:
        require(tx.sense_ok(sense),"journal_sense_id")
        history,_=tx._state(db,sense)
        require(history,"journal_empty_history")
        total+=len(history)
    require(total==count,"journal_history_census")
    return count,checkpoint


def _child():
    envelope=dict(service_pid=os.getpid(),service_instance=secrets.token_hex(16),**FLAGS)
    try:
        require(stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode),"private_pipe_required")
        raw=sys.stdin.buffer.read(REQUEST_CAP+1)
        require(0<len(raw)<=REQUEST_CAP,"request_size")
        request=parse(raw)
        require(_pin(request.get("harness_secret")),"harness_secret")
        secret=bytes.fromhex(request["harness_secret"])
        r=_unsigned(request,secret,"request_mac")
        require(set(r)=={"schema","scope","parent_pid","root_id","harness_secret","sources",
                         "operation","capability","prefix","payload","fault"} and type(r["schema"]) is int
                and r["schema"]==1 and r["scope"]==SCOPE,"request_scope")
        require(type(r["parent_pid"]) is int and r["parent_pid"]==os.getppid(),"external_harness_binding")
        root=Path.cwd().resolve(strict=True);_parent(root,r["root_id"])
        require(type(r["sources"]) is dict and set(r["sources"])==set(PINS),"source_census")
        # Both frozen sources are verified before either is executed.
        sources={n:_decode(v,SOURCE_CAP) for n,v in r["sources"].items()}
        for n,data in sources.items():
            require((hashlib.sha1(b"blob "+str(len(data)).encode("ascii")+b"\0"+data).hexdigest(),sha(data))==PINS[n],
                    "prior_source_pin")
        tx=_load(PRIOR98,sources[PRIOR98]);prior=_load(PRIOR99,sources[PRIOR99])
        _checkpoint_ok(r["prefix"],tx)
        op=r["operation"];payload=r["payload"];fault=r["fault"]
        require(type(op) is str and type(payload) is dict and op in ("create","apply","lookup","history"),"service_operation")
        require(fault is None or (op=="apply" and type(fault) is str and fault in CRASH_CODES),"service_fault")
        if op=="create":
            require(r["capability"] is None and r["prefix"]==[] and payload=={},"create_scope")
            result=_create(root,r["root_id"],secret,tx,prior);observed=[]
        else:
            owner,schema_sha=_attach(root,r["root_id"],r["capability"],secret,tx,prior)
            observed=None;base_census=tx._census
            def checked_census(db):
                nonlocal observed
                count,observed=_journal(db,tx,owner,schema_sha,r["prefix"],base_census)
                return count
            # Fixed internal validation hook only, never an external callback.
            # In apply, both pre- and post-mutation checks run in BEGIN IMMEDIATE.
            tx._census=checked_census
            svc=owner.connect()
            if op=="apply":
                require(set(payload)=={"command","command_sha256"},"apply_payload")
                cb=_decode(payload["command"],tx.CAP);cp=payload["command_sha256"]
                ab,ap=owner.permit(cb,cp)
                if fault in ("after_history","after_fts"):
                    def checkpoint(label):
                        if label==fault:os._exit(CRASH_CODES[fault])
                    tx._checkpoint=checkpoint
                result=svc.apply(cb,cp,ab,ap)
                if fault=="after_commit":os._exit(CRASH_CODES[fault])
            elif op=="lookup":
                require(set(payload)=={"word"},"lookup_payload");result=svc.lookup(payload["word"])
            else:
                require(set(payload)=={"sense_id"},"history_payload");result=svc.history(payload["sense_id"])
            require(observed is not None,"journal_validation_missing")
        out=dict(envelope,status="completed",result=result,observed_prefix=observed)
        code=0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,AttributeError,RecursionError,sqlite3.Error) as exc:
        reason=str(exc) if type(exc) is ValueError and re.fullmatch(r"[a-zA-Z0-9_]{1,100}",str(exc)) else "service_rejected"
        out=dict(envelope,status="rejected",reason=reason);code=2
    sys.stdout.buffer.write(canonical(out)+b"\n")
    return code


class CompleteRestartProbe:
    """External trusted fixture harness, not a service/supervisor process."""
    def __init__(self):
        self._temp=None;self._used=False;self._cap=None;self._prefix=[]
        self._lock=threading.Lock()

    def __enter__(self):
        require(not self._used,"probe_reentry")
        self._used=True
        path=Path(__file__).absolute();self._source=_read(path,SOURCE_CAP)
        self._sources={n:_read(path.with_name(n),SOURCE_CAP) for n in PINS}
        for n,raw in self._sources.items():
            require((hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest(),sha(raw))==PINS[n],
                    "prior_source_pin")
        self._secret=secrets.token_bytes(32)
        self._temp=tempfile.TemporaryDirectory(prefix=PARENT_PREFIX)
        try:
            self._root=Path(self._temp.name).resolve(strict=True);self._root_id=_identity(_plain(self._root,True))
            _parent(self._root,self._root_id)
            out=self._launch(self._request("create",{}))
            require(out["status"]=="completed","service_creation")
            self._cap=out["result"]
            _unsigned(self._cap,self._secret,"capability_mac")
            self.created_service=dict(service_pid=out["service_pid"],service_instance=out["service_instance"])
            return self
        except BaseException:
            self.__exit__(None,None,None);raise

    def __exit__(self,*_):
        temp=self._temp;self._temp=None;self._cap=None;self._secret=None
        if temp is not None:temp.cleanup()

    def _request(self,op,payload,fault=None):
        require(self._temp is not None,"probe_closed")
        with self._lock:prefix=[list(x) for x in self._prefix]
        return _signed(dict(schema=1,scope=SCOPE,parent_pid=os.getpid(),root_id=self._root_id,
            harness_secret=self._secret.hex(),sources={n:_encode(raw) for n,raw in self._sources.items()},
            operation=op,capability=self._cap,prefix=prefix,payload=payload,fault=fault),self._secret)

    def _launch(self,request):
        require(self._temp is not None,"probe_closed");_parent(self._root,self._root_id)
        here=Path(__file__)
        require(_read(here,SOURCE_CAP)==self._source and all(_read(here.with_name(n),SOURCE_CAP)==v
                    for n,v in self._sources.items()),"captured_source_changed")
        raw=canonical(request);require(len(raw)<=REQUEST_CAP,"request_size")
        p=subprocess.run([sys.executable,"-I","-B","-S","-c",BOOTSTRAP,str(len(self._source)),sha(self._source)],
            cwd=self._root,input=self._source+raw,capture_output=True,timeout=30,check=False)
        require(len(p.stdout)<=RESPONSE_CAP and not p.stderr,"service_output")
        if p.returncode in CRASH_CODES.values():
            require(not p.stdout and CRASH_CODES.get(request["fault"])==p.returncode,"unexpected_service_exit")
            return dict(status="service_lost",fault=request["fault"],service_exit_code=p.returncode,
                        transaction_outcome_known=False,**FLAGS)
        require(p.returncode in (0,2) and p.stdout.endswith(b"\n"),"service_exit")
        out=parse(p.stdout[:-1])
        require(type(out["service_pid"]) is int and out["service_pid"]!=os.getpid()
                and type(out["service_instance"]) is str and re.fullmatch("[0-9a-f]{32}",out["service_instance"]) is not None
                and all(out[k] is v for k,v in FLAGS.items())
                and out["status"]==("completed" if p.returncode==0 else "rejected"),"service_response")
        if p.returncode==0:
            observed=out["observed_prefix"]
            require(type(observed) is list and len(observed)<=256 and all(
                type(x) is list and len(x)==2 and all(_pin(h) for h in x) for x in observed),"response_checkpoint")
            # Concurrent replies can arrive out of order. Never regress an
            # already observed checkpoint, or accept a divergent prefix.
            with self._lock:
                n=min(len(observed),len(self._prefix))
                require(observed[:n]==self._prefix[:n],"response_checkpoint_divergence")
                if len(observed)>len(self._prefix):self._prefix=observed
        return out

    def apply(self,command_bytes,command_sha256,*,fault=None):
        require(type(command_bytes) is bytes and 0<len(command_bytes)<=16384 and
                _pin(command_sha256) and sha(command_bytes)==command_sha256,"command_pin")
        require(fault is None or (type(fault) is str and fault in CRASH_CODES),"service_fault")
        return self._launch(self._request("apply",dict(command=_encode(command_bytes),command_sha256=command_sha256),fault))

    def lookup(self,word):
        return self._launch(self._request("lookup",dict(word=word)))

    def history(self,sense_id):
        return self._launch(self._request("history",dict(sense_id=sense_id)))

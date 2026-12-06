"""PUBLIC SYNTHETIC ONLY supervisor-owned subprocess recovery probe.

The supervisor retains the frozen PR98 Sandbox and its ephemeral permit key.
Each operation starts a fresh isolated Python process, using the same service-
created temporary database. No reopen-by-path API, durable identity, production
authorization, or recovery after supervisor loss. The private stdin channel and
trusted local supervisor/interpreter are the boundary, not OS-level isolation
against another process controlled by the same user.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import types

PRIOR_NAME="product_synthetic_transaction_v2.py"
PRIOR_BLOB="cae6d54e822d07426e1c0f2cee98ccdf06263717"
PRIOR_SHA="722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856"
SCOPE="public synthetic transaction v2 supervised worker recovery probe"
SOURCE_CAP=65536
REQUEST_CAP=196608
RESPONSE_CAP=4*2**20
CRASH_CODES={"after_history":73,"after_fts":74,"after_commit":75}
FLAGS=dict(production_authorized=False,execution_authorized=False,
           identity_authenticated=False,formal_g0_accepted=False,
           full_service_restart_verified=False,supervisor_loss_recovery_verified=False)
# No path, import lookup, or bytecode cache is used to load either child source.
# The parent passes its captured source bytes with the exact length/hash.
BOOTSTRAP=("import hashlib,sys\n"
           "n=int(sys.argv[1]); assert 0<n<=65536\n"
           "raw=sys.stdin.buffer.read(n)\n"
           "if len(raw)!=n or hashlib.sha256(raw).hexdigest()!=sys.argv[2]: raise SystemExit(91)\n"
           "g={'__name__':'_supervised_recovery_worker'}\n"
           "exec(compile(raw,'<captured-recovery-probe>','exec',dont_inherit=True),g)\n"
           "raise SystemExit(g['_child']())\n")


def require(ok,reason):
    if not ok:raise ValueError(reason)


def sha(data):return hashlib.sha256(data).hexdigest()


def canonical(doc):
    return json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf8")


def _unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,"duplicate_json")
        out[k]=v
    return out


def _reject(_):raise ValueError("nonfinite_json")


def parse(data):
    d=json.loads(data.decode("utf8"),object_pairs_hook=_unique,parse_constant=_reject)
    require(type(d) is dict and canonical(d)==data,"canonical_request")
    return d


def _pin(h):return type(h) is str and re.fullmatch("[0-9a-f]{64}",h) is not None and h!="0"*64
def _encode(data):return base64.b64encode(data).decode("ascii")


def _decode(value,limit):
    require(type(value) is str,"encoded_bytes")
    raw=base64.b64decode(value,validate=True)
    require(0<len(raw)<=limit and _encode(raw)==value,"encoded_bytes")
    return raw


def _regular(path,directory=False):
    s=path.lstat()
    require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,"st_file_attributes",0)&0x400)
            and (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1),
            "scope_file_type")
    return s


def _plain_path(path,directory=False):
    require(path.is_absolute() and path.resolve(strict=True)==path,"scope_path")
    for q in reversed(path.parents):_regular(q,True)
    return _regular(path,directory)


def _identity(st):return (st.st_dev,st.st_ino)


def _source_bytes(path):
    path=Path(path).absolute()
    before=_plain_path(path)
    require(0<before.st_size<=SOURCE_CAP,"source_size")
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        opened=os.fstat(f.fileno())
        require(_identity(opened)==_identity(before) and stat.S_ISREG(opened.st_mode),"source_identity")
        data=f.read(SOURCE_CAP+1)
        after=os.fstat(f.fileno())
        require(len(data)==before.st_size==after.st_size and opened.st_mtime_ns==after.st_mtime_ns
                and opened.st_ctime_ns==after.st_ctime_ns,"source_changed")
    final=_plain_path(path)
    require(_identity(final)==_identity(before) and before.st_mtime_ns==final.st_mtime_ns
            and before.st_ctime_ns==final.st_ctime_ns,"source_changed")
    return data


def _load_prior(raw):
    blob=hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
    require(type(raw) is bytes and 0<len(raw)<=SOURCE_CAP and sha(raw)==PRIOR_SHA and blob==PRIOR_BLOB,
            "prior_source_pin")
    module=types.ModuleType("_fixed_pr98_synthetic_transaction")
    exec(compile(raw,"<fixed-pr98-synthetic-transaction>","exec",dont_inherit=True),module.__dict__)
    return module


def _scoped_root(root,name,root_id,file_id,tx):
    """Only the child cwd, directly inside the OS temp root, is eligible.

    There is no path from request data. Validate the parent-supplied exact
    identities and synthetic SQLite header BEFORE SQLite opens the file.
    """
    require(type(name) is str and re.fullmatch(r"lexigen-public-synthetic-v2-[a-z0-9_]{8}",name) is not None,
            "sandbox_name")
    base=Path(tempfile.gettempdir()).resolve(strict=True)
    require(root.parent==base and root.name==name,"sandbox_root_scope")
    r=_plain_path(root,True)
    require(_identity(r)==tuple(root_id),"sandbox_root_identity")
    if os.name!="nt":require(stat.S_IMODE(r.st_mode)&0o077==0,"sandbox_directory_permissions")
    path=root/"synthetic.sqlite";s=_plain_path(path)
    require(_identity(s)==tuple(file_id),"sandbox_file_identity")
    require(100<=s.st_size<=16*2**20,"sandbox_database_size")
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        opened=os.fstat(f.fileno())
        require(_identity(opened)==tuple(file_id) and stat.S_ISREG(opened.st_mode),"sandbox_file_identity")
        header=f.read(100)
    require(_identity(_plain_path(path))==tuple(file_id) and len(header)==100
            and header[:16]==b"SQLite format 3\0"
            and int.from_bytes(header[60:64],"big")==tx.SCHEMA_VERSION
            and int.from_bytes(header[68:72],"big")==tx.APPLICATION_ID,"sandbox_database_header")
    return path


def _request_mac(body,key):
    return hmac.new(key,canonical(body),hashlib.sha256).hexdigest()


def _attach(request,tx):
    """Internal worker only; never a public reopen capability."""
    expected={"schema","scope","parent_pid","sandbox_name","root_id","file_id",
              "sandbox_id","key","prior_source","operation","payload","fault","mac"}
    require(set(request)==expected and type(request["schema"]) is int and request["schema"]==1
            and request["scope"]==SCOPE,"recovery_scope")
    require(type(request["parent_pid"]) is int and request["parent_pid"]>0
            and request["parent_pid"]==os.getppid(),"supervisor_binding")
    require(all(type(request[k]) is list and len(request[k])==2 and
                all(type(x) is int and x>=0 for x in request[k]) for k in ("root_id","file_id")),
            "sandbox_identity_schema")
    require(_pin(request["sandbox_id"]) and _pin(request["key"]) and _pin(request["mac"]),"recovery_capability")
    key=bytes.fromhex(request["key"])
    body=dict(request);mac=body.pop("mac")
    require(hmac.compare_digest(mac,_request_mac(body,key)),"recovery_capability_mac")
    root=Path.cwd().resolve(strict=True)
    path=_scoped_root(root,request["sandbox_name"],request["root_id"],request["file_id"],tx)
    # Reconstruct only the exact frozen private handle from the owning
    # supervisor's pipe. The worker never creates/cleans/reopens another path.
    owner=object.__new__(tx.Sandbox)
    owner._temp=object();owner._key=key;owner._id=request["sandbox_id"]
    owner._root=root;owner._path=path;owner._root_id=tuple(request["root_id"]);owner._file_id=tuple(request["file_id"])
    owner._checked()
    return owner


def _child():
    worker_id=secrets.token_hex(16)
    envelope=dict(worker_pid=os.getpid(),worker_instance=worker_id,**FLAGS)
    try:
        require(stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode),"private_pipe_required")
        raw=sys.stdin.buffer.read(REQUEST_CAP+1)
        require(0<len(raw)<=REQUEST_CAP,"request_size")
        request=parse(raw)
        tx=_load_prior(_decode(request["prior_source"],SOURCE_CAP))
        owner=_attach(request,tx);svc=owner.connect()
        op=request["operation"];payload=request["payload"];fault=request["fault"]
        require(type(payload) is dict and type(op) is str and op in ("apply","lookup","history"),"worker_operation")
        require(fault is None or (op=="apply" and type(fault) is str and fault in CRASH_CODES),"worker_fault")
        if op=="apply":
            require(set(payload)=={"command","command_sha256","permit","permit_sha256"},"apply_payload")
            cb=_decode(payload["command"],tx.CAP);ab=_decode(payload["permit"],tx.CAP)
            if fault in ("after_history","after_fts"):
                # Fixed test-only self-exit. No caller-provided callback.
                def checkpoint(label):
                    if label==fault:os._exit(CRASH_CODES[fault])
                tx._checkpoint=checkpoint
            result=svc.apply(cb,payload["command_sha256"],ab,payload["permit_sha256"])
            if fault=="after_commit":os._exit(CRASH_CODES[fault])
        elif op=="lookup":
            require(set(payload)=={"word"},"lookup_payload")
            result=svc.lookup(payload["word"])
        else:
            require(set(payload)=={"sense_id"},"history_payload")
            result=svc.history(payload["sense_id"])
        out=dict(envelope,status="completed",result=result)
        code=0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,AttributeError,RecursionError) as exc:
        # Do not echo paths, keys, commands, or raw exceptions from arbitrary input.
        reason=str(exc) if type(exc) is ValueError and re.fullmatch(r"[a-zA-Z0-9_]{1,100}",str(exc)) else "worker_rejected"
        out=dict(envelope,status="rejected",reason=reason)
        code=2
    sys.stdout.buffer.write(canonical(out)+b"\n")
    return code


class RecoveryProbe:
    """Supervisor owns one fresh sandbox; each call runs one new worker."""
    def __init__(self):
        self._owner=None
        self._used=False

    def __enter__(self):
        require(not self._used,"probe_reentry")
        self._used=True
        here=Path(__file__).absolute()
        self._source=_source_bytes(here)
        self._prior=_source_bytes(here.with_name(PRIOR_NAME))
        self._tx=_load_prior(self._prior)
        owner=self._tx.Sandbox()
        self._owner=owner.__enter__()
        try:
            _scoped_root(owner._root,owner._root.name,owner._root_id,owner._file_id,self._tx)
            return self
        except BaseException:
            self.__exit__(None,None,None)
            raise

    def __exit__(self,*exc):
        owner=self._owner;self._owner=None
        if owner is not None:owner.__exit__(*exc)

    def _request(self,op,payload,fault=None):
        owner=self._owner
        require(owner is not None,"probe_closed")
        owner._checked()
        body=dict(schema=1,scope=SCOPE,parent_pid=os.getpid(),sandbox_name=owner._root.name,
                  root_id=list(owner._root_id),file_id=list(owner._file_id),sandbox_id=owner._id,
                  key=owner._key.hex(),prior_source=_encode(self._prior),
                  operation=op,payload=payload,fault=fault)
        body["mac"]=_request_mac(body,owner._key)
        return body

    def _launch(self,request):
        """Private supervisor runner, fixed interpreter and owner cwd only."""
        owner=self._owner
        require(owner is not None,"probe_closed")
        owner._checked()
        require(_source_bytes(Path(__file__))==self._source and
                _source_bytes(Path(__file__).with_name(PRIOR_NAME))==self._prior,"probe_source_changed")
        raw=canonical(request)
        require(len(raw)<=REQUEST_CAP,"request_size")
        p=subprocess.run([sys.executable,"-I","-B","-S","-c",BOOTSTRAP,str(len(self._source)),sha(self._source)],
                         cwd=owner._root,input=self._source+raw,capture_output=True,timeout=20,check=False)
        require(len(p.stdout)<=RESPONSE_CAP and not p.stderr,"worker_output")
        if p.returncode in CRASH_CODES.values():
            require(not p.stdout and CRASH_CODES.get(request["fault"])==p.returncode,"unexpected_worker_exit")
            return dict(status="worker_lost",fault=request["fault"],worker_exit_code=p.returncode,
                        transaction_outcome_known=False,**FLAGS)
        require(p.returncode in (0,2) and p.stdout.endswith(b"\n"),"worker_exit")
        out=parse(p.stdout[:-1])
        require(out["worker_pid"]!=os.getpid() and type(out["worker_instance"]) is str
                and re.fullmatch("[0-9a-f]{32}",out["worker_instance"]) is not None
                and all(out[k] is v for k,v in FLAGS.items())
                and out["status"]==("completed" if p.returncode==0 else "rejected"),"worker_response")
        owner._checked()
        return out

    def apply(self,command_bytes,command_sha256,*,fault=None):
        require(self._owner is not None,"probe_closed")
        require(fault is None or (type(fault) is str and fault in CRASH_CODES),"worker_fault")
        permit,permit_sha=self._owner.permit(command_bytes,command_sha256)
        return self._launch(self._request("apply",dict(command=_encode(command_bytes),command_sha256=command_sha256,
                    permit=_encode(permit),permit_sha256=permit_sha),fault))

    def lookup(self,word):
        require(self._tx.word_ok(word),"lookup_word")
        return self._launch(self._request("lookup",dict(word=word)))

    def history(self,sense_id):
        require(self._tx.sense_ok(sense_id),"sense_id")
        return self._launch(self._request("history",dict(sense_id=sense_id)))

"""PUBLIC SYNTHETIC ONLY external-harness restart fixture v4.

The independent fixture custodian survives; every harness process and every
service process exits. The custodian retains a scoped capsule, checkpoint and
revocation state in memory. The frozen v3 service still validates its entire
journal. This is not recovery after custodian loss, an external identity or
authorization system, or protection against a hostile same-user process.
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
import threading
import types

SCOPE="public synthetic external harness restart fixture v4"
V3="product_synthetic_durable_restart_probe_v3.py"
PINS={
    "product_synthetic_transaction_v2.py":("cae6d54e822d07426e1c0f2cee98ccdf06263717","722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856"),
    "product_synthetic_recovery_probe_v2.py":("dd0a8029d604411457901eeac98a666ae724a714","14fb06c4d081137a622f01c8f89a462c8bebd38da30024e18e0e3c8cf363e80f"),
    V3:("c59c401abb4592886fb8229bf2886f6badd96162","309aebf3638ae010b6d92dcc065744aaa70999d575d68ca02d752be9fdea0490"),
}
SOURCE_CAP=65536
REQUEST_CAP=524288
RESPONSE_CAP=5*2**20
FLAGS=dict(production_authorized=False,execution_authorized=False,
           external_identity_authenticated=False,external_authorization_verified=False,
           formal_g0_accepted=False,custodian_loss_recovery_verified=False,
           power_loss_durability_verified=False,unobserved_rollback_protected=False)
BOOTSTRAP=("import hashlib,sys\n"
           "n=int(sys.argv[1]); assert 0<n<=65536\n"
           "raw=sys.stdin.buffer.read(n)\n"
           "if len(raw)!=n or hashlib.sha256(raw).hexdigest()!=sys.argv[2]: raise SystemExit(91)\n"
           "g={'__name__':'_external_harness_restart_v4'}\n"
           "exec(compile(raw,'<captured-external-harness-v4>','exec',dont_inherit=True),g)\n"
           "raise SystemExit(g['_child']())\n")
HARNESS_ACK_LOSS=76


def require(ok,reason):
    if not ok:raise ValueError(reason)


def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(doc):return json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf8")
def pin(h):return type(h) is str and re.fullmatch("[0-9a-f]{64}",h) is not None and h!="0"*64
def identity(v):return type(v) is list and len(v)==2 and all(type(x) is int and x>=0 for x in v)
def unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out,"duplicate_json");out[k]=v
    return out
def reject(_):raise ValueError("nonfinite_json")
def parse(raw):
    obj=json.loads(raw.decode("utf8"),object_pairs_hook=unique,parse_constant=reject)
    require(type(obj) is dict and canonical(obj)==raw,"canonical_request")
    return obj
def encode(raw):return base64.b64encode(raw).decode("ascii")
def decode(text,limit):
    require(type(text) is str,"encoded_bytes")
    raw=base64.b64decode(text,validate=True)
    require(0<len(raw)<=limit and encode(raw)==text,"encoded_bytes")
    return raw
def sign(body,key):
    return dict(body,mac=hmac.new(key,canonical(body),hashlib.sha256).hexdigest())
def unsigned(doc,key,reason):
    require(type(doc) is dict and pin(doc.get("mac")),reason)
    body=dict(doc);mac=body.pop("mac")
    require(hmac.compare_digest(mac,sign(body,key)["mac"]),reason)
    return body


def _source(path):
    path=Path(path).absolute()
    require(path.resolve(strict=True)==path,"source_path")
    for q in (*reversed(path.parents),path):
        s=q.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,"st_file_attributes",0)&0x400),"source_link")
        require(stat.S_ISDIR(s.st_mode) if q!=path else stat.S_ISREG(s.st_mode) and s.st_nlink==1,"source_type")
    before=path.lstat()
    require(0<before.st_size<=SOURCE_CAP,"source_size")
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    def ident(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns)
    with os.fdopen(os.open(path,flags),"rb") as f:
        a=os.fstat(f.fileno());require(ident(a)==ident(before),"source_identity")
        raw=f.read(SOURCE_CAP+1);b=os.fstat(f.fileno())
        require(ident(a)==ident(b) and a.st_ctime_ns==b.st_ctime_ns and len(raw)==a.st_size,"source_changed")
    end=path.lstat()
    require(ident(end)==ident(before) and end.st_ctime_ns==before.st_ctime_ns,"source_changed")
    return raw


def _check_sources(sources):
    require(type(sources) is dict and set(sources)==set(PINS),"source_census")
    for n,raw in sources.items():
        require(type(raw) is bytes and 0<len(raw)<=SOURCE_CAP,"source_size")
        blob=hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
        require((blob,sha(raw))==PINS[n],"prior_source_pin")


def _v3(sources):
    _check_sources(sources)
    module=types.ModuleType("_fixed_complete_restart_v3")
    exec(compile(sources[V3],"<fixed-complete-restart-v3>","exec",dont_inherit=True),module.__dict__)
    return module


def _prefix(p):
    require(type(p) is list and len(p)<=256 and all(
        type(x) is list and len(x)==2 and all(pin(h) for h in x) for x in p),"checkpoint_schema")


def _capsule(doc,key,root_id,fixture_id):
    body=unsigned(doc,key,"capsule_mac")
    require(set(body)=={"schema","scope","root_id","fixture_id","generation","v3_secret","v3_capability","prefix"}
            and type(body["schema"]) is int and body["schema"]==1 and body["scope"]==SCOPE
            and body["root_id"]==root_id and body["fixture_id"]==fixture_id and pin(fixture_id)
            and type(body["generation"]) is int and 0<=body["generation"]<=1024
            and pin(body["v3_secret"]) and type(body["v3_capability"]) is dict,"capsule_scope")
    _prefix(body["prefix"])
    # v3 capability is separately authenticated and checked again by the
    # actual frozen service, including marker/header/identity before attach.
    return body


def _service(v3,sources,root,root_id,secret,cap,prefix,op,payload,fault):
    """Run exact captured v3 service child; no caller path or generic command."""
    body=dict(schema=1,scope=v3.SCOPE,parent_pid=os.getpid(),root_id=root_id,
              harness_secret=secret.hex(),sources={n:encode(sources[n]) for n in v3.PINS},
              operation=op,capability=cap,prefix=prefix,payload=payload,fault=fault)
    raw=canonical(v3._signed(body,secret))
    require(len(raw)<=v3.REQUEST_CAP,"service_request_size")
    src=sources[V3]
    p=subprocess.run([sys.executable,"-I","-B","-S","-c",v3.BOOTSTRAP,str(len(src)),sha(src)],
        cwd=root,input=src+raw,capture_output=True,timeout=30,check=False)
    require(len(p.stdout)<=v3.RESPONSE_CAP and not p.stderr,"service_output")
    if p.returncode in v3.CRASH_CODES.values():
        require(not p.stdout and v3.CRASH_CODES.get(fault)==p.returncode,"unexpected_service_exit")
        return dict(status="service_lost",fault=fault,service_exit_code=p.returncode,
                    transaction_outcome_known=False,**v3.FLAGS)
    require(p.returncode in (0,2) and p.stdout.endswith(b"\n"),"service_exit")
    out=v3.parse(p.stdout[:-1])
    require(type(out["service_pid"]) is int and out["service_pid"]!=os.getpid()
            and type(out["service_instance"]) is str and re.fullmatch("[0-9a-f]{32}",out["service_instance"]) is not None
            and all(out[k] is val for k,val in v3.FLAGS.items())
            and out["status"]==("completed" if p.returncode==0 else "rejected"),"service_response")
    if p.returncode==0:
        observed=out["observed_prefix"];_prefix(observed)
        require(observed[:len(prefix)]==prefix,"service_checkpoint_regression")
    return out


def _child():
    envelope=dict(harness_pid=os.getpid(),harness_instance=secrets.token_hex(16),**FLAGS)
    try:
        require(stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode),"private_pipe_required")
        raw=sys.stdin.buffer.read(REQUEST_CAP+1)
        require(0<len(raw)<=REQUEST_CAP,"request_size")
        request=parse(raw)
        require(pin(request.get("custodian_key")),"custodian_key")
        key=bytes.fromhex(request["custodian_key"])
        r=unsigned(request,key,"request_mac")
        require(set(r)=={"schema","scope","parent_pid","root_id","fixture_id","custodian_key","sources",
                         "capsule","expected_generation","expected_capsule_sha256","operation","payload","fault","harness_ack_loss"}
                and type(r["schema"]) is int and r["schema"]==1 and r["scope"]==SCOPE
                and type(r["parent_pid"]) is int and r["parent_pid"]==os.getppid()
                and identity(r["root_id"]) and pin(r["fixture_id"]),"request_scope")
        require(type(r["sources"]) is dict and set(r["sources"])==set(PINS),"source_census")
        sources={n:decode(v,SOURCE_CAP) for n,v in r["sources"].items()}
        v3=_v3(sources)
        root=Path.cwd().resolve(strict=True);v3._parent(root,r["root_id"])
        op=r["operation"];payload=r["payload"];fault=r["fault"]
        require(type(op) is str and op in ("create","apply","lookup","history") and type(payload) is dict,"harness_operation")
        require(fault is None or (op=="apply" and type(fault) is str and fault in v3.CRASH_CODES),"service_fault")
        require(type(r["harness_ack_loss"]) is bool and (not r["harness_ack_loss"] or op=="apply"),"harness_fault")
        if op=="create":
            require(r["capsule"] is None and r["expected_generation"]==0
                    and r["expected_capsule_sha256"] is None and payload=={},"creation_scope")
            secret=secrets.token_bytes(32)
            result=_service(v3,sources,root,r["root_id"],secret,None,[],op,payload,None)
            require(result["status"]=="completed","service_creation")
            v3._unsigned(result["result"],secret,"capability_mac")
            body=dict(schema=1,scope=SCOPE,root_id=r["root_id"],fixture_id=r["fixture_id"],
                      generation=0,v3_secret=secret.hex(),v3_capability=result["result"],prefix=[])
            capsule=sign(body,key)
            # Never expose v3 capability as ordinary operation result.
            result=dict(result,result=None)
        else:
            capsule=r["capsule"]
            body=_capsule(capsule,key,r["root_id"],r["fixture_id"])
            require(type(r["expected_generation"]) is int and body["generation"]==r["expected_generation"]
                    and pin(r["expected_capsule_sha256"]) and sha(canonical(capsule))==r["expected_capsule_sha256"],
                    "stale_capsule")
            secret=bytes.fromhex(body["v3_secret"])
            result=_service(v3,sources,root,r["root_id"],secret,body["v3_capability"],body["prefix"],op,payload,fault)
            if r["harness_ack_loss"]:
                require(result["status"]=="completed","harness_fault_requires_commit")
                os._exit(HARNESS_ACK_LOSS)
            if result["status"]=="completed":body["prefix"]=result["observed_prefix"]
            # The independent custodian rotates even after an ambiguous
            # attempt. The checkpoint advances only on actual observation.
            body["generation"]+=1
            capsule=sign(body,key)
        out=dict(envelope,status="completed",service=result,capsule=capsule)
        code=0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,AttributeError,RecursionError) as e:
        reason=str(e) if type(e) is ValueError and re.fullmatch("[a-zA-Z0-9_]{1,100}",str(e)) else "harness_rejected"
        out=dict(envelope,status="rejected",reason=reason);code=2
    sys.stdout.buffer.write(canonical(out)+b"\n")
    return code


class FixtureCustodian:
    """Independent trusted fixture lifetime; no live harness/service instance.

    The capsule is private to this custodian. Revocation and stale generation
    checks are authoritative only while this trusted custodian survives.
    """
    def __init__(self):
        self._temp=None;self._used=False;self._revoked=False;self._capsule=None
        self._lock=threading.RLock();self._launch_count=0

    def __enter__(self):
        require(not self._used,"custodian_reentry");self._used=True
        path=Path(__file__).absolute()
        self._source=_source(path);self._sources={n:_source(path.with_name(n)) for n in PINS}
        v3=_v3(self._sources)
        self._key=secrets.token_bytes(32);self._fixture_id=secrets.token_hex(32)
        self._temp=tempfile.TemporaryDirectory(prefix=v3.PARENT_PREFIX)
        try:
            self._root=Path(self._temp.name).resolve(strict=True)
            self._root_id=v3._identity(v3._plain(self._root,True))
            v3._parent(self._root,self._root_id)
            response=self._launch(self._request("create",{},None,False))
            require(response["status"]=="completed" and response["service"]["status"]=="completed","harness_creation")
            self._capsule=response["capsule"]
            body=_capsule(self._capsule,self._key,self._root_id,self._fixture_id)
            require(body["generation"]==0 and body["prefix"]==[],"initial_capsule")
            self.created=dict(harness_pid=response["harness_pid"],harness_instance=response["harness_instance"],
                              service_pid=response["service"]["service_pid"],
                              service_instance=response["service"]["service_instance"])
            return self
        except BaseException:
            self.__exit__(None,None,None);raise

    def __exit__(self,*_):
        with self._lock:
            temp=self._temp;self._temp=None;self._revoked=True;self._capsule=None;self._key=None
            if temp is not None:temp.cleanup()

    def _active(self):
        require(self._temp is not None,"custodian_closed")
        require(not self._revoked,"capsule_revoked")

    def revoke(self):
        with self._lock:
            self._active();self._revoked=True

    def _request(self,op,payload,fault,ack_loss,capsule=None):
        self._active()
        current=self._capsule
        if op=="create":
            require(current is None,"creation_scope");gen=0;digest=None
        else:
            body=_capsule(current,self._key,self._root_id,self._fixture_id)
            gen=body["generation"];digest=sha(canonical(current))
        selected=current if capsule is None else capsule
        return sign(dict(schema=1,scope=SCOPE,parent_pid=os.getpid(),root_id=self._root_id,
            fixture_id=self._fixture_id,custodian_key=self._key.hex(),sources={n:encode(raw) for n,raw in self._sources.items()},
            capsule=selected,expected_generation=gen,expected_capsule_sha256=digest,
            operation=op,payload=payload,fault=fault,harness_ack_loss=ack_loss),self._key)

    def _launch(self,request):
        self._active()
        body=unsigned(request,self._key,"request_mac")
        if body["operation"]=="create":
            require(self._capsule is None,"creation_scope")
        else:
            old=_capsule(self._capsule,self._key,self._root_id,self._fixture_id)
            supplied=_capsule(body["capsule"],self._key,self._root_id,self._fixture_id)
            require(old["generation"]<1024,"capsule_generation_budget")
            require(supplied==old and body["expected_generation"]==old["generation"]
                    and body["expected_capsule_sha256"]==sha(canonical(self._capsule)),"stale_capsule")
            # Consume the lease before launch, even for ACK loss. The only
            # caller is the serialized custodian attempt (or its test).
            self._capsule=sign(dict(old,generation=old["generation"]+1),self._key)
        v3=_v3(self._sources);v3._parent(self._root,self._root_id)
        path=Path(__file__)
        require(_source(path)==self._source and all(_source(path.with_name(n))==raw for n,raw in self._sources.items()),
                "captured_source_changed")
        raw=canonical(request);require(len(raw)<=REQUEST_CAP,"request_size")
        self._launch_count+=1
        p=subprocess.run([sys.executable,"-I","-B","-S","-c",BOOTSTRAP,str(len(self._source)),sha(self._source)],
            cwd=self._root,input=self._source+raw,capture_output=True,timeout=45,check=False)
        require(len(p.stdout)<=RESPONSE_CAP and not p.stderr,"harness_output")
        if p.returncode==HARNESS_ACK_LOSS:
            require(request["harness_ack_loss"] is True and not p.stdout,"unexpected_harness_exit")
            return dict(status="harness_lost",harness_exit_code=p.returncode,transaction_outcome_known=False,**FLAGS)
        require(p.returncode in (0,2) and p.stdout.endswith(b"\n"),"harness_exit")
        out=parse(p.stdout[:-1])
        require(type(out["harness_pid"]) is int and out["harness_pid"]!=os.getpid()
                and type(out["harness_instance"]) is str and re.fullmatch("[0-9a-f]{32}",out["harness_instance"]) is not None
                and all(out[k] is v for k,v in FLAGS.items()) and
                out["status"]==("completed" if p.returncode==0 else "rejected"),"harness_response")
        return out

    def _attempt(self,op,payload,fault=None,harness_ack_loss=False):
        with self._lock:
            self._active()
            old=_capsule(self._capsule,self._key,self._root_id,self._fixture_id)
            require(old["generation"]<1024,"capsule_generation_budget")
            request=self._request(op,payload,fault,harness_ack_loss)
            next_body=dict(old,generation=old["generation"]+1)
            out=self._launch(request)
            if out["status"]=="completed":
                cap=out.pop("capsule")
                new=_capsule(cap,self._key,self._root_id,self._fixture_id)
                require(new["generation"]==next_body["generation"] and
                        all(new[k]==old[k] for k in old if k not in ("generation","prefix")) and
                        new["prefix"][:len(old["prefix"])]==old["prefix"],"capsule_successor")
                self._capsule=cap
            return out

    def apply(self,command_bytes,command_sha256,*,fault=None,harness_ack_loss=False):
        require(type(command_bytes) is bytes and 0<len(command_bytes)<=16384 and
                pin(command_sha256) and sha(command_bytes)==command_sha256,"command_pin")
        require(fault is None or fault in ("after_history","after_fts","after_commit"),"service_fault")
        require(type(harness_ack_loss) is bool and not(fault and harness_ack_loss),"harness_fault")
        return self._attempt("apply",dict(command=encode(command_bytes),command_sha256=command_sha256),fault,harness_ack_loss)

    def lookup(self,word):return self._attempt("lookup",dict(word=word))
    def history(self,sense_id):return self._attempt("history",dict(sense_id=sense_id))

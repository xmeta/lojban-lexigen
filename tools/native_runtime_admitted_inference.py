"""T: one-shot inference requiring independently pinned S and O install receipts.

External audit-v5 and local-execution-rights pins remain mandatory. A digest
binds bytes, not the identity or legal authority of the external issuer.
The historical direct O CLI is unchanged; only this entry's evidence qualifies
as T admitted inference. No acquisition, installation, retry or formal gate.
Outer WSL/shell stderr must be empty for acceptance. Native model stderr is
captured inside O and validated as a hash, not required to be empty. Thus normal
model diagnostics do not fail T; unexpected outer diagnostics are retained and
refuse acceptance. Raw retained streams are bounded prefixes, not a pipe-memory
quota on the existing subprocess runner.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import native_runtime_admitted_install as s
import native_runtime_install as o
import native_runtime_audit_receipt as receipt

ROOT=o.ROOT
require=o.require
equal=s.equal
FLAGS=dict(o.FLAGS,external_rights_authenticity_verified=False,redistribution_permission_verified=False)
PIN_FIELDS={"audit_install_sha256","install_sha256","audit_outcome_sha256","rights_sha256"}
S_FIXED={"native_runtime_admitted_install.py":"ef656e019927d2d831220e924c04743038fd75e59906a8d95eaba489a52d2a4d",
         "native_runtime_admitted_install.sh":"63a86b703cf2b3424a15f47a5e7b2f4328621c7e25c104964037df0135a9cc95"}
STREAM_LIMIT=8*1024**2
PARTIAL_LIMIT=8*1024**2


def pins_ok(p):
    require(isinstance(p,dict) and set(p)==PIN_FIELDS and all(s.hash_ok(v) for v in p.values()),"four_external_pins_required")


def sources():
    actual=s.sources()
    require(all(actual.get(k)==v for k,v in S_FIXED.items()),"S_source_pin_changed")
    return dict(actual,**{n:s.audit.digest(ROOT/"tools"/n) for n in (
        "native_runtime_admitted_inference.py","native_runtime_admitted_inference.sh")})


def validate_s_evidence(h,attempt,p):
    pins_ok(p)
    fields=set(s.FLAGS)|{"attempt","installed","audit_outcome_sha256","rights_sha256","host","disk_free_bytes",
        "admission_sha256","wrapper_admission_sha256","prerequisites","child_exit_code","stdout_sha256","stderr_sha256",
        "parent_namespace","child_sha256","audit_child_sha256","install_evidence_sha256"}
    receipt.exact(h,fields,"S_success_schema")
    s.strict_flags(h,s.FLAGS)
    require(type(h["attempt"]) is int and h["attempt"]==attempt and h["installed"] is True
        and type(h["child_exit_code"]) is int and h["child_exit_code"]==0,"S_success_required")
    require(o.bootstrap.admitted(h["host"],h["disk_free_bytes"]),"S_host_resource_refused")
    require(all(s.hash_ok(h[k]) for k in ("admission_sha256","wrapper_admission_sha256","child_sha256","audit_child_sha256","stdout_sha256","stderr_sha256")),"S_hash_schema")
    require(h["install_evidence_sha256"]==p["install_sha256"] and h["audit_outcome_sha256"]==p["audit_outcome_sha256"]
        and h["rights_sha256"]==p["rights_sha256"],"S_external_pin_binding")
    require(isinstance(h["parent_namespace"],str),"S_parent_namespace")


def verify_install(attempt,p):
    """Future operational verifier. No execution or permission issuance.

    Reads existing receipts, including S/v2 and O's exact installer validator.
    The latter checks installed interpreter and fixed original identities.
    Call only after the appropriate resource gate. No real reads in self-test.
    """
    pins_ok(p)
    runner=sources(); folder=o.out("install",attempt)
    h,_=receipt.read_json(folder/"audit-evidence.json",p["audit_install_sha256"])
    validate_s_evidence(h,attempt,p)
    # Require S before evaluating any legacy installer payload or launching O.
    prereq=s.verify_admission_inputs(p["audit_outcome_sha256"],p["rights_sha256"])
    require(equal(h["prerequisites"],prereq),"S_prerequisites_changed")
    a=o.read_pin(folder/"admission.json",h["admission_sha256"])
    source=o.sources()
    o.validate_admission(a,"install",attempt,source)
    require(a["lock_sha256"]==s.LOCK and a["rights_sha256"]==p["rights_sha256"]
        and equal(h["host"],a["host"]) and type(h["disk_free_bytes"]) is int and h["disk_free_bytes"]==a["disk_free_bytes"],"S_admission_binding")
    b=s.binding(folder,h["wrapper_admission_sha256"])
    require(equal(b,dict(attempt=attempt,install_admission_sha256=h["admission_sha256"],prerequisites=prereq)),"S_wrapper_admission_binding")
    c=o.read_pin(folder/"child.json",h["child_sha256"])
    o.validate_network(c)
    require(c["namespace"]["parent_namespace"]==h["parent_namespace"],"S_namespace_binding")
    wc,_=receipt.read_json(folder/"audit-child.json",h["audit_child_sha256"])
    require(isinstance(wc,dict) and o.receipt.strict_resources(wc.get("preflight_resources"))
        and equal(wc,dict(wrapper_admission_sha256=h["wrapper_admission_sha256"],child_sha256=h["child_sha256"],
        prerequisites=prereq,preflight_resources=wc["preflight_resources"],installed=True)),"S_child_binding")
    legacy=o.read_pin(folder/"evidence.json",p["install_sha256"])
    expected=dict(o.FLAGS,mode="install",attempt=attempt,installed=True,new_model_inference=False,host=a["host"],
        disk_free_bytes=a["disk_free_bytes"],admission_sha256=h["admission_sha256"],source_sha256=source,
        child_exit_code=0,child=c,child_sha256=h["child_sha256"])
    require(equal(legacy,expected),"S_legacy_exact_binding")
    actual_folder,actual_child=o.install_receipt(attempt,p["install_sha256"])
    require(actual_folder==folder and equal(actual_child,c),"O_install_validation_binding")
    require(sources()==runner and o.sources()==source
        and equal(s.verify_admission_inputs(p["audit_outcome_sha256"],p["rights_sha256"]),prereq)
        and equal(receipt.read_json(folder/"audit-evidence.json",p["audit_install_sha256"])[0],h)
        and equal(o.read_pin(folder/"evidence.json",p["install_sha256"]),legacy)
        and equal(o.read_pin(folder/"admission.json",h["admission_sha256"]),a)
        and equal(s.binding(folder,h["wrapper_admission_sha256"]),b)
        and equal(o.read_pin(folder/"child.json",h["child_sha256"]),c)
        and equal(receipt.read_json(folder/"audit-child.json",h["audit_child_sha256"])[0],wc),"install_receipts_changed")
    return dict(pins=p,prerequisites=prereq,runner_sources=runner,install_admission_sha256=h["admission_sha256"],
        install_child_sha256=h["child_sha256"],install_wrapper_admission_sha256=h["wrapper_admission_sha256"],
        install_audit_child_sha256=h["audit_child_sha256"],external_rights_authenticity_verified=False)


def binding(folder,h):
    b,_=receipt.read_json(folder/"audit-admission.json",h,65536)
    receipt.exact(b,{"attempt","inference_admission_sha256","install_binding"},"T_binding_schema")
    return b


def retain_raw(folder,name,raw,limit=STREAM_LIMIT,complete=True):
    require(isinstance(raw,bytes) and type(complete) is bool,"raw_stream_type")
    prefix=raw[:limit]
    with (folder/name).open("xb") as f:
        f.write(prefix); f.flush(); os.fsync(f.fileno())
    return dict(filename=name,observed_bytes=len(raw),retained_bytes=len(prefix),
        truncated=len(raw)>limit or not complete,observed_sha256=hashlib.sha256(raw).hexdigest(),
        retained_sha256=hashlib.sha256(prefix).hexdigest(),complete=complete and len(raw)<=limit)


def retain_streams(folder,result,stdout,stderr,complete=True):
    result["raw_stdout"]=retain_raw(folder,"outer-stdout.bin",stdout or b"",complete=complete)
    result["raw_stderr"]=retain_raw(folder,"outer-stderr.bin",stderr or b"",complete=complete)


def validate_outer_streams(proc):
    require(type(proc.returncode) is int and proc.returncode==0,"T_child_refused")
    require(len(proc.stdout)<=STREAM_LIMIT and len(proc.stderr)<=STREAM_LIMIT,"T_outer_stream_budget")
    require(proc.stderr==b"","T_outer_stderr_nonempty")


def retain_partial_receipts(folder,result):
    # Preserve bounded raw prefixes even if JSON is invalid or incomplete;
    # the original O/S-style child files remain untouched. No success credit.
    observed={}
    for name in ("child.json","audit-child.json"):
        path=folder/name
        if not path.exists() and not path.is_symlink(): continue
        try:
            st=o.wh.regular(path)
            with path.open("rb") as f: raw=f.read(PARTIAL_LIMIT+1)
            complete=len(raw)==st.st_size and len(raw)<=PARTIAL_LIMIT and o.wh.identity(st)==o.wh.identity(o.wh.regular(path))
            observed[name]=retain_raw(folder,"partial-"+name+".bin",raw,PARTIAL_LIMIT,complete)
        except (OSError,ValueError,TypeError) as exc:
            observed[name]=dict(failure=type(exc).__name__)
    result["partial_receipts"]=observed


def child(attempt,parent,expected,bh):
    require(sys.platform=="linux" and s.hash_ok(expected) and s.hash_ok(bh),"native_child_required")
    folder=o.out("infer",attempt)
    require({x.name for x in folder.iterdir()}=={"admission.json","audit-admission.json"},"attempt_already_used")
    b=binding(folder,bh)
    require(type(b["attempt"]) is int and b["attempt"]==attempt and b["inference_admission_sha256"]==expected,"T_binding_mismatch")
    p=b["install_binding"]["pins"]; pins_ok(p)
    a=o.read_pin(folder/"admission.json",expected)
    net=o.wh.namespace(parent); probe=o.m.route_probe(); o.validate_network(dict(namespace=net,route_probe=probe))
    pre={}; o.sample(folder,pre,"audit_inference_prerequisites",ram=o.m.MIN_RAM)
    resource=pre["wsl_stages"]["audit_inference_prerequisites"]
    o.validate_admission(a,"infer",attempt,o.sources())
    require(a["install_sha256"]==p["install_sha256"],"T_legacy_pin_binding")
    verified=verify_install(attempt,p)
    require(equal(verified,b["install_binding"]),"T_install_binding_changed")
    # Reuse O's native inference verbatim: its own per-stage gate, venv tree
    # identity, interpreter, model/DB pins, and output validation remain active.
    code=o.child("infer",attempt,parent,expected)
    require(type(code) is int and code==0,"O_inference_failed")
    c,ch=receipt.read_json(folder/"child.json")
    o.validate_success(folder,c,a,expected,o.sources())
    require(equal(c["namespace"],net) and equal(c["route_probe"],probe),"T_child_namespace_changed")
    require(equal(verify_install(attempt,p),verified) and equal(binding(folder,bh),b),"T_child_post_pins")
    o.bootstrap.write_new(folder/"audit-child.json",dict(wrapper_admission_sha256=bh,child_sha256=ch,
        install_binding=verified,preflight_resources=resource,new_model_inference=True))
    return 0


def host(attempt,p):
    require(os.name=="nt","Windows_host_required"); pins_ok(p)
    folder=o.out("infer",attempt); folder.mkdir(parents=True,exist_ok=False)
    result=dict(FLAGS,mode="admitted_inference",attempt=attempt,pins=p,new_model_inference=False)
    try:
        from openvino_reference import resource_gate
        gate=resource_gate(); disk=shutil.disk_usage(ROOT).free
        result.update(host=gate,disk_free_bytes=disk)
        require(o.bootstrap.admitted(gate,disk) and gate["available_ram_bytes"]>=o.m.MIN_RAM,"host_resource_refused")
        verified=verify_install(attempt,p); source=o.sources()
        a=dict(mode="infer",attempt=attempt,host=gate,disk_free_bytes=disk,source_sha256=source,
            lock_sha256=None,rights_sha256=None,install_sha256=p["install_sha256"])
        o.validate_admission(a,"infer",attempt,source)
        ah=o.bootstrap.write_new(folder/"admission.json",a)
        b=dict(attempt=attempt,inference_admission_sha256=ah,install_binding=verified)
        bh=o.bootstrap.write_new(folder/"audit-admission.json",b)
        result.update(admission_sha256=ah,wrapper_admission_sha256=bh,install_binding=verified)
        proc=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash","/mnt/d/Codex/lojban-lexigen/tools/native_runtime_admitted_inference.sh",
            str(attempt),ah,bh],capture_output=True,timeout=980)
        result.update(child_exit_code=proc.returncode,stdout_sha256=hashlib.sha256(proc.stdout).hexdigest(),stderr_sha256=hashlib.sha256(proc.stderr).hexdigest())
        retain_streams(folder,result,proc.stdout,proc.stderr)
        validate_outer_streams(proc)
        c,ch=receipt.read_json(folder/"child.json"); parent=s.stdout_binding(proc.stdout,c)
        wc,wch=receipt.read_json(folder/"audit-child.json")
        r=wc["preflight_resources"]
        require(o.receipt.strict_resources(r) and r["available_ram_bytes"]>=o.m.MIN_RAM and equal(wc,dict(wrapper_admission_sha256=bh,
            child_sha256=ch,install_binding=verified,preflight_resources=r,new_model_inference=True)),"T_audit_child_binding")
        o.validate_success(folder,c,a,ah,source)
        require(o.sources()==source and equal(o.read_pin(folder/"admission.json",ah),a) and equal(binding(folder,bh),b)
            and equal(verify_install(attempt,p),verified),"T_host_post_pins")
        result.update(parent_namespace=parent,child=c,child_sha256=ch,audit_child_sha256=wch,new_model_inference=True)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,ImportError,subprocess.SubprocessError) as e:
        result.update(new_model_inference=False,failure=str(e) if type(e) is ValueError and str(e).isascii() and len(str(e))<120 else type(e).__name__)
        if isinstance(e,subprocess.TimeoutExpired):
            try: retain_streams(folder,result,e.stdout,e.stderr,complete=False)
            except (OSError,ValueError,TypeError) as capture_error: result["raw_capture_failure"]=type(capture_error).__name__
        retain_partial_receipts(folder,result)
    h=o.bootstrap.write_new(folder/"audit-evidence.json",result)
    print(json.dumps(dict(new_model_inference=result["new_model_inference"],audit_evidence_sha256=h),sort_keys=True))
    return 0 if result["new_model_inference"] else 2


class Tests(unittest.TestCase):
    def fixture(self):
        p=dict(audit_install_sha256="a"*64,install_sha256="b"*64,audit_outcome_sha256="c"*64,rights_sha256="d"*64)
        gate=dict(admitted=True,cpu_percent=20,available_ram_bytes=4*1024**3,gpu_observation=[dict(total_mib=8192,used_mib=1,utilization_percent=0)])
        h=dict(s.FLAGS,attempt=1,installed=True,audit_outcome_sha256=p["audit_outcome_sha256"],rights_sha256=p["rights_sha256"],
            host=gate,disk_free_bytes=10*1024**3,admission_sha256="e"*64,wrapper_admission_sha256="f"*64,prerequisites={},
            child_exit_code=0,stdout_sha256="1"*64,stderr_sha256="2"*64,parent_namespace="net:[1]",child_sha256="3"*64,
            audit_child_sha256="4"*64,install_evidence_sha256=p["install_sha256"])
        return p,h

    def test_four_pins_and_s_schema(self):
        p,h=self.fixture(); validate_s_evidence(h,1,p)
        self.assertEqual(s.FLAGS,FLAGS)
        self.assertEqual(set(s.FLAGS)-set(o.FLAGS),{"external_rights_authenticity_verified","redistribution_permission_verified"})
        self.assertTrue(all(type(s.FLAGS[k]) is type(v) and s.FLAGS[k]==v for k,v in o.FLAGS.items()))
        self.assertFalse(set(s.FLAGS)-set(o.FLAGS) & o.COMMON)
        for k in p:
            with self.assertRaises(ValueError):pins_ok({x:y for x,y in p.items() if x!=k})
        for change in (dict(installed=False),dict(attempt=True),dict(child_exit_code=False),dict(external_rights_authenticity_verified=True),
            dict(install_evidence_sha256="0"*64),dict(audit_outcome_sha256="0"*64),dict(rights_sha256="0"*64),dict(host=dict(h["host"],available_ram_bytes=1)),dict(extra=True)):
            with self.assertRaises(ValueError):validate_s_evidence(dict(h,**change),1,p)
        with self.assertRaises(ValueError):validate_s_evidence(dict(o.FLAGS,installed=True),1,p)

    def test_missing_S_and_v2_failure_precede_legacy(self):
        p,h=self.fixture()
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t)
            with patch(__name__+".sources",return_value={}),patch.object(o,"out",return_value=folder), \
                 patch.object(o,"install_receipt",side_effect=AssertionError("legacy bypass")),patch.object(s,"verify_admission_inputs",side_effect=AssertionError("audit before S")):
                with self.assertRaises(OSError):verify_install(1,p)
                raw=(json.dumps(h,sort_keys=True)+"\n").encode(); (folder/"audit-evidence.json").write_bytes(raw)
                p["audit_install_sha256"]=hashlib.sha256(raw).hexdigest()
                with patch.object(s,"verify_admission_inputs",side_effect=ValueError("audit_v2_refused")):
                    with self.assertRaisesRegex(ValueError,"audit_v2_refused"):verify_install(1,p)
                with patch.object(s,"verify_admission_inputs",return_value={"changed":True}):
                    with self.assertRaisesRegex(ValueError,"S_prerequisites_changed"):verify_install(1,p)

    def test_inference_gate_before_payload(self):
        p,_=self.fixture()
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t); (folder/"admission.json").touch(); (folder/"audit-admission.json").touch()
            b=dict(attempt=1,inference_admission_sha256="a"*64,install_binding=dict(pins=p))
            with patch.object(sys,"platform","linux"),patch.object(o,"out",return_value=folder),patch(__name__+".binding",return_value=b), \
                patch.object(o,"read_pin",return_value={}),patch.object(o.wh,"namespace",return_value=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)), \
                patch.object(o.m,"route_probe",return_value=dict(ipv4=101,ipv6=99)),patch.object(o,"sample",side_effect=ValueError("resource_refused")), \
                patch(__name__+".verify_install",side_effect=AssertionError("must not read payload")),patch.object(o,"child",side_effect=AssertionError("must not infer")):
                with self.assertRaisesRegex(ValueError,"resource_refused"):child(1,"net:[1]","a"*64,"b"*64)

    def test_complete_synthetic_receipt_binding(self):
        p,h=self.fixture(); source={"fixture":"7"*64}; prereq={"synthetic":"only"}
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t)
            def write(name,value):
                raw=(json.dumps(value,sort_keys=True)+"\n").encode(); (folder/name).write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()
            a=dict(mode="install",attempt=1,host=h["host"],disk_free_bytes=h["disk_free_bytes"],source_sha256=source,
                lock_sha256=s.LOCK,rights_sha256=p["rights_sha256"],install_sha256=None)
            ah=write("admission.json",a); h["admission_sha256"]=ah; h["prerequisites"]=prereq
            b=dict(attempt=1,install_admission_sha256=ah,prerequisites=prereq)
            bh=write("audit-admission.json",b);h["wrapper_admission_sha256"]=bh
            c=dict(namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0),route_probe=dict(ipv4=101,ipv6=99))
            ch=write("child.json",c);h["child_sha256"]=ch
            wc=dict(wrapper_admission_sha256=bh,child_sha256=ch,prerequisites=prereq,installed=True,
                preflight_resources=dict(cpu_percent=20,available_ram_bytes=4*1024**3,disk_free_bytes=10*1024**3))
            h["audit_child_sha256"]=write("audit-child.json",wc)
            legacy=dict(o.FLAGS,mode="install",attempt=1,installed=True,new_model_inference=False,host=a["host"],disk_free_bytes=a["disk_free_bytes"],
                admission_sha256=ah,source_sha256=source,child_exit_code=0,child=c,child_sha256=ch)
            p["install_sha256"]=write("evidence.json",legacy);h["install_evidence_sha256"]=p["install_sha256"]
            p["audit_install_sha256"]=write("audit-evidence.json",h)
            # Real receipt hashing, S schema, O admission/network, and exact
            # cross-binding; mock only the heavyweight external validators.
            with patch(__name__+".sources",return_value=source),patch.object(o,"sources",return_value=source),patch.object(o,"out",return_value=folder), \
                patch.object(s,"verify_admission_inputs",return_value=prereq),patch.object(o,"install_receipt",return_value=(folder,c)) as old:
                result=verify_install(1,p); self.assertEqual(result["install_child_sha256"],ch);old.assert_called_once_with(1,p["install_sha256"])
                wrong=dict(legacy,child_exit_code=False)
                p["install_sha256"]=write("evidence.json",wrong);h["install_evidence_sha256"]=p["install_sha256"];p["audit_install_sha256"]=write("audit-evidence.json",h)
                with self.assertRaisesRegex(ValueError,"S_legacy_exact_binding"):verify_install(1,p)
                p["install_sha256"]=write("evidence.json",legacy);h["install_evidence_sha256"]=p["install_sha256"]
                h["audit_child_sha256"]=write("audit-child.json",dict(wc,preflight_resources=dict(wc["preflight_resources"],cpu_percent=99)))
                p["audit_install_sha256"]=write("audit-evidence.json",h)
                with self.assertRaisesRegex(ValueError,"S_child_binding"):verify_install(1,p)

    def test_outer_diagnostics_and_partial_raw(self):
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t); result={}
            # Outer warnings are preserved but fail closed. O's ordinary model
            # stderr is separately hashed inside the valid process receipt.
            proc=subprocess.CompletedProcess([],0,b"receipt\n",b"outer diagnostic")
            retain_streams(folder,result,proc.stdout,proc.stderr)
            with self.assertRaisesRegex(ValueError,"T_outer_stderr_nonempty"):validate_outer_streams(proc)
            self.assertEqual((folder/"outer-stderr.bin").read_bytes(),proc.stderr)
            self.assertEqual(result["raw_stderr"]["retained_sha256"],hashlib.sha256(proc.stderr).hexdigest())
            validate_outer_streams(subprocess.CompletedProcess([],0,b"receipt",b""))
            o.validate_processes(dict(processes=dict(native_model=dict(exit_code=0,stdout_sha256="a"*64,
                stderr_sha256=hashlib.sha256(b"ordinary model warning").hexdigest()))),["native_model"])
            r=retain_raw(folder,"bounded.bin",b"abcdef",3,False)
            self.assertEqual((folder/"bounded.bin").read_bytes(),b"abc"); self.assertTrue(r["truncated"]); self.assertFalse(r["complete"])
            (folder/"child.json").write_bytes(b'{"partial":')
            retain_partial_receipts(folder,result)
            self.assertEqual((folder/"partial-child.json.bin").read_bytes(),b'{"partial":')
            self.assertEqual(result["partial_receipts"]["child.json"]["retained_bytes"],11)
            self.assertNotIn("audit-child.json",result["partial_receipts"])

    def test_windows_abi_uses_linux_prefix(self):
        expected={k:"1.0" for k in o.closure.ROOTS}
        venv=ROOT/".local-slice-o/runtime-install-v1/venv"
        prefix="/mnt/d/Codex/lojban-lexigen/.local-slice-o/runtime-install-v1/venv"
        v=dict(version=[3,12,3],prefix=prefix,base="/usr",packages=[list(x) for x in sorted(dict(expected,pip="24.0").items())],
            origins_inside=True,versions=expected,cuda=None,hip=None,cpu_tensor=3.0,qwen_class="Qwen3ForCausalLM",tokenizer="AutoTokenizer")
        with patch.object(sys,"platform","win32"):
            self.assertTrue(o.validate_abi(v,expected,venv))
            with self.assertRaises(ValueError):o.validate_abi(dict(v,prefix=str(venv)),expected,venv)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False); group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test",action="store_true"); group.add_argument("--run",action="store_true"); group.add_argument("--child",nargs=4)
    parser.add_argument("--attempt",type=int)
    for k in sorted(PIN_FIELDS):parser.add_argument("--"+k.replace("_","-"))
    a=parser.parse_args()
    if a.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.child:
        i,parent,h,b=a.child;sys.exit(child(int(i),parent,h,b))
    sys.exit(host(a.attempt,{k:getattr(a,k) for k in PIN_FIELDS}))

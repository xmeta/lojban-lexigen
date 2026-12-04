"""U: read-only, externally pinned T inference receipt acceptance.

Validates saved execution evidence, not a scientific quality gate. The O
native wrapper discards the local_semantic request/result envelope and raw
model stdout/stderr after validation. Its nested summary is retained, and the
fixed wrapper serialization can be checked against its process stdout digest,
but that reconstruction is not original raw output. Full model-result replay
is therefore NOT accepted. No external authority or authenticity is inferred.
The operational API reuses O's actual artifact hashing; invoke only with
explicit authorization and sufficient resources. Self-tests use public synthetic
receipts and never read local model/data artifacts or measure resources.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

import native_runtime_admitted_inference as t
import native_runtime_admitted_install as s
import native_runtime_install as o
import native_runtime_audit_receipt as receipt

ROOT=o.ROOT
require=o.require
equal=s.equal
T_FIXED={"native_runtime_admitted_inference.py":"855cd581b6fb14a1e6da02c1c8473cf394c358b00cc0fbb1db27ed3190a62496",
         "native_runtime_admitted_inference.sh":"5d60925f614e3982a5b78472ab3a18c5c7c4d31a0a4f20042e3f018c8140fc05"}
FILES={"audit-evidence.json","admission.json","audit-admission.json","child.json","audit-child.json","outer-stdout.bin","outer-stderr.bin"}
DIRS={"home","tmp"}  # O's scratch directories; not receipt inputs
MAX_JSON=8*1024**2


def sha(raw): return hashlib.sha256(raw).hexdigest()


def canonical(doc): return (json.dumps(doc,sort_keys=True,allow_nan=False)+"\n").encode("ascii")


def sources():
    current=t.sources()
    require(all(current.get(k)==v for k,v in T_FIXED.items()),"T_source_changed")
    return current


def safe_path(path,directory=False):
    st=path.lstat()
    require(not (getattr(st,"st_file_attributes",0)&0x400) and
        (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink==1),"unsafe_evidence_path")
    require(path.resolve()==path.absolute(),"evidence_path_alias")
    return st


def raw_file(path,maximum,expected=None):
    st=safe_path(path);require(0<=st.st_size<=maximum,"evidence_size_limit")
    # Windows creation-time views can differ between lstat and fstat; bind
    # inode/device, size and mtime there, plus the externally pinned digest.
    def ident(x):return (x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns)+(() if os.name=="nt" else (x.st_ctime_ns,))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)),"rb") as f:
        require(ident(os.fstat(f.fileno()))==ident(st),"evidence_changed")
        raw=f.read(maximum+1)
        require(len(raw)==st.st_size and ident(os.fstat(f.fileno()))==ident(st),"evidence_changed")
    require(ident(safe_path(path))==ident(st),"evidence_changed")
    require(expected is None or s.hash_ok(expected) and sha(raw)==expected,"evidence_sha_mismatch")
    return raw


def json_file(folder,name,expected,maximum=MAX_JSON):
    require(s.hash_ok(expected),"external_or_bound_sha_required")
    raw=raw_file(folder/name,maximum,expected); doc=o.ls.strict_json(raw)
    require(raw==canonical(doc),"noncanonical_receipt")
    return doc,raw


def census(folder):
    safe_path(folder,True)
    require({p.name for p in folder.iterdir()}==FILES|DIRS,"T_output_census")
    for name in FILES:safe_path(folder/name)
    for name in DIRS:safe_path(folder/name,True)


def validate_header(h,attempt,p):
    t.pins_ok(p)
    fields=set(t.FLAGS)|{"mode","attempt","pins","new_model_inference","host","disk_free_bytes","admission_sha256",
        "wrapper_admission_sha256","install_binding","child_exit_code","stdout_sha256","stderr_sha256","raw_stdout","raw_stderr",
        "parent_namespace","child","child_sha256","audit_child_sha256"}
    receipt.exact(h,fields,"T_success_schema")
    s.strict_flags(h,t.FLAGS)
    require(h["mode"]=="admitted_inference" and type(h["attempt"]) is int and h["attempt"]==attempt
        and h["new_model_inference"] is True and type(h["child_exit_code"]) is int and h["child_exit_code"]==0
        and equal(h["pins"],p),"T_success_required")
    require(o.bootstrap.admitted(h["host"],h["disk_free_bytes"]) and h["host"]["available_ram_bytes"]>=o.m.MIN_RAM,"T_host_resource_receipt")
    require(all(s.hash_ok(h[k]) for k in ("admission_sha256","wrapper_admission_sha256","stdout_sha256","stderr_sha256","child_sha256","audit_child_sha256")),"T_bound_hashes")


def stream(folder,doc,name,expected):
    raw=raw_file(folder/name,t.STREAM_LIMIT,expected)
    require(equal(doc,dict(filename=name,observed_bytes=len(raw),retained_bytes=len(raw),truncated=False,
        observed_sha256=sha(raw),retained_sha256=sha(raw),complete=True)),"T_raw_stream_receipt")
    return raw


def native_receipt_hash(c):
    # offline_qwen_native.py:218 prints json.dumps(native(...),sort_keys=True)
    # plus LF. Recompute its known serialization, not claim raw preservation.
    n=c["native_result"]
    derived=sha(canonical(n))
    require(c["processes"]["native_model"]["stdout_sha256"]==derived,"O_native_wrapper_stdout_digest")
    return derived


def verify_completed_inference(attempt,expected_sha256,p):
    """Verify T's success receipt using FIVE independently supplied SHA-256s.

    p has exactly T.PIN_FIELDS; no pins are inferred from the untrusted receipt.
    Returns a bounded summary, never request text/model output/rights contents.
    Saved raw outer streams are revalidated; inner worker raw remains absent.
    No WSL launch, inference, installation, resource scan, or output writes.
    """
    require(s.hash_ok(expected_sha256),"external_T_receipt_sha_required"); t.pins_ok(p)
    require(type(attempt) is int and 1<=attempt<=999,"attempt")
    runner=sources(); folder=o.out("infer",attempt)
    census(folder)
    h,_=json_file(folder,"audit-evidence.json",expected_sha256)
    validate_header(h,attempt,p)
    ah=h["admission_sha256"]; bh=h["wrapper_admission_sha256"]; ch=h["child_sha256"]; wh=h["audit_child_sha256"]
    a,_=json_file(folder,"admission.json",ah,65536)
    b,_=json_file(folder,"audit-admission.json",bh,65536)
    c,child_raw=json_file(folder,"child.json",ch)
    wc,_=json_file(folder,"audit-child.json",wh)
    stdout=stream(folder,h["raw_stdout"],"outer-stdout.bin",h["stdout_sha256"])
    stderr=stream(folder,h["raw_stderr"],"outer-stderr.bin",h["stderr_sha256"])
    require(stderr==b"" and equal(h["child"],c),"T_outer_receipt_binding")
    parent=s.stdout_binding(stdout,c)
    require(parent==h["parent_namespace"] and stdout==parent.encode("ascii")+b"\n"+child_raw,"T_outer_raw_exact_binding")
    require(equal(a["host"],h["host"]) and type(a["disk_free_bytes"]) is int and a["disk_free_bytes"]==h["disk_free_bytes"]
        and a["install_sha256"]==p["install_sha256"],"T_host_admission_binding")
    # Only T's admitted chain is accepted. O.install_receipt is for the prior
    # INSTALL, not a nonexistent legacy inference evidence.json.
    verified=t.verify_install(attempt,p)
    require(equal(verified,h["install_binding"]) and equal(verified["runner_sources"],runner),"T_install_chain_binding")
    require(equal(b,dict(attempt=attempt,inference_admission_sha256=ah,install_binding=verified)),"T_wrapper_admission_binding")
    r=wc["preflight_resources"]
    require(o.receipt.strict_resources(r) and r["available_ram_bytes"]>=o.m.MIN_RAM and equal(wc,dict(wrapper_admission_sha256=bh,
        child_sha256=ch,install_binding=verified,preflight_resources=r,new_model_inference=True)),"T_wrapper_child_binding")
    source=o.sources()
    o.validate_success(folder,c,a,ah,source)  # real O admission, stages, process, native/model manifest validators
    derived=native_receipt_hash(c)
    require(sources()==runner and o.sources()==source and equal(t.verify_install(attempt,p),verified),"T_post_source_or_install_changed")
    for name,pin in (("audit-evidence.json",expected_sha256),("admission.json",ah),("audit-admission.json",bh),("child.json",ch),("audit-child.json",wh)):
        json_file(folder,name,pin)
    stream(folder,h["raw_stdout"],"outer-stdout.bin",h["stdout_sha256"])
    stream(folder,h["raw_stderr"],"outer-stderr.bin",h["stderr_sha256"]); census(folder)
    return dict(evidence_sha256=expected_sha256,attempt=attempt,pins=p,receipt_chain_verified=True,outer_raw_verified=True,
        native_result_receipt_verified=True,native_wrapper_stdout_serialization_sha256=derived,
        native_wrapper_raw_stdout_available=False,native_wrapper_raw_stderr_available=False,
        raw_worker_result_available=False,raw_worker_result_verified=False,full_model_result_acceptance=False,
        external_rights_authenticity_verified=False,formal_quality_gate=False,formal_offline_gate=False,formal_performance_gate=False,
        request_sha256=c["native_result"]["request_sha256"],model_status=c["native_result"]["model_status"])


class Tests(unittest.TestCase):
    def fixture(self,folder):
        p={k:chr(97+i)*64 for i,k in enumerate(sorted(t.PIN_FIELDS))}
        source={"fixture":"a"*64}; runner=dict(T_FIXED); verified=dict(pins=p,runner_sources=runner)
        host=dict(admitted=True,cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,gpu_observation=[dict(total_mib=8192,used_mib=1,utilization_percent=0)])
        resources=dict(cpu_percent=20,available_ram_bytes=o.m.MIN_RAM,disk_free_bytes=10*1024**3)
        net=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
        probe=dict(ipv4=101,ipv6=99)
        def write(name,doc):
            raw=canonical(doc);(folder/name).write_bytes(raw);return sha(raw)
        a=dict(mode="infer",attempt=1,host=host,disk_free_bytes=resources["disk_free_bytes"],source_sha256=source,lock_sha256=None,rights_sha256=None,install_sha256=p["install_sha256"])
        ah=write("admission.json",a);bh=write("audit-admission.json",dict(attempt=1,inference_admission_sha256=ah,install_binding=verified))
        versions={"torch":"2.11.0+cpu","transformers":"5.8.0"}
        manifest={name:dict(bytes=size,sha256=identity[4:] if identity.startswith("sha:") else "e"*64) for name,(size,identity) in o.ls.files("0.6b").items()}
        model,rev,_=o.ls.MODELS["0.6b"]
        metrics=dict(model=model,revision=rev,artifact_manifest=manifest,runtime=versions,device="cpu",dtype="float32",threads=4,seed=20261204,
            max_new_tokens=9,format="choice-detail",format_enforcer_version=None,input_tokens=32,output_tokens=2,load_s=1.0,tokenize_s=.1,generation_s=.2,total_s=1.5,
            rss_sampled_peak_bytes=1024,rss_sample_count=1,vram_used_by_this_backend_bytes=0,status="unvalidated_model_output")
        n=dict(net,new_model_inference=True,launch_attempted=True,formal_offline_gate=False,formal_quality_gate=False,approval=False,
            route_probe=probe,wsl_available_bytes=o.m.MIN_RAM,wsl_disk_free_bytes=resources["disk_free_bytes"],missing_dependencies=[],artifact_manifest=manifest,
            pins_unchanged=True,exit_code=0,elapsed_s=2.0,stdout_sha256="f"*64,stderr_sha256="1"*64,request_sha256="2"*64,
            model_status="untrusted_decision_validated",runner_status="unvalidated_model_output",stages_resources=metrics)
        c=dict(o.FLAGS,mode="infer",attempt=1,admission_sha256=ah,installed=False,new_model_inference=True,dependency_closure_verified=False,
            import_abi_verified=False,rights_receipt_verified=False,install_admitted=False,launch_attempted=True,namespace=net,route_probe=probe,source_sha256=source,
            wsl_stages=dict(inference_admission=resources,model_launch=resources),processes=dict(native_model=dict(exit_code=0,stdout_sha256=sha(canonical(n)),stderr_sha256="3"*64)),native_result=n)
        ch=write("child.json",c);wh=write("audit-child.json",dict(wrapper_admission_sha256=bh,child_sha256=ch,install_binding=verified,preflight_resources=resources,new_model_inference=True))
        rawout=b"net:[1]\n"+canonical(c); rawerr=b""
        result={}; t.retain_streams(folder,result,rawout,rawerr)
        h=dict(t.FLAGS,mode="admitted_inference",attempt=1,pins=p,new_model_inference=True,host=host,disk_free_bytes=a["disk_free_bytes"],
            admission_sha256=ah,wrapper_admission_sha256=bh,install_binding=verified,child_exit_code=0,stdout_sha256=sha(rawout),stderr_sha256=sha(rawerr),
            parent_namespace="net:[1]",child=c,child_sha256=ch,audit_child_sha256=wh,**result)
        hp=write("audit-evidence.json",h)
        for name in DIRS:(folder/name).mkdir()
        return p,h,hp,source,runner,verified,versions,manifest,write

    def test_chain_and_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve();p,h,hp,source,runner,verified,versions,manifest,write=self.fixture(folder)
            # Real O.validate_success/validate_native/metrics/admission/network/
            # process validators; only external/heavy artifact readers mocked.
            with patch(__name__+".sources",return_value=runner),patch.object(o,"out",return_value=folder),patch.object(o,"sources",return_value=source), \
                 patch.object(t,"verify_install",return_value=verified),patch.object(o,"install_receipt",return_value=(folder,dict(package_versions=versions))), \
                 patch.object(o.ls,"verified_files",return_value=manifest):
                r=verify_completed_inference(1,hp,p)
                self.assertTrue(r["receipt_chain_verified"]);self.assertFalse(r["full_model_result_acceptance"])
                self.assertFalse((folder/"evidence.json").exists())
                for bad in (None,"0"*64):
                    with self.assertRaises(ValueError):verify_completed_inference(1,bad,p)
                for change in (dict(new_model_inference=1),dict(failure="partial"),dict(raw_stdout=dict(h["raw_stdout"],truncated=True)),dict(parent_namespace="net:[2]"),dict(child_exit_code=False)):
                    with self.assertRaises(ValueError):verify_completed_inference(1,write("audit-evidence.json",dict(h,**change)),p)
                write("audit-evidence.json",h)
                for name in ("child.json","audit-child.json","admission.json","audit-admission.json","outer-stdout.bin","outer-stderr.bin"):
                    path=folder/name;raw=path.read_bytes();path.write_bytes(raw+b"x")
                    with self.assertRaises(ValueError):verify_completed_inference(1,hp,p)
                    path.write_bytes(raw)
                (folder/"partial-child.json.bin").write_bytes(b"partial")
                with self.assertRaises(ValueError):verify_completed_inference(1,hp,p)
                (folder/"partial-child.json.bin").unlink()
                self.assertTrue(verify_completed_inference(1,hp,p)["outer_raw_verified"])

    def test_no_native_raw_claim_and_real_validator_negatives(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp).resolve();p,h,hp,source,runner,verified,versions,manifest,write=self.fixture(folder)
            c=h["child"]; a=o.ls.strict_json((folder/"admission.json").read_bytes())
            self.assertEqual(native_receipt_hash(c),c["processes"]["native_model"]["stdout_sha256"])
            with self.assertRaises(ValueError):native_receipt_hash(dict(c,processes=dict(native_model=dict(stdout_sha256="0"*64))))
            with patch.object(o,"install_receipt",return_value=(folder,dict(package_versions=versions))),patch.object(o.ls,"verified_files",return_value=manifest):
                o.validate_success(folder,c,a,h["admission_sha256"],source)
                for n in (dict(c["native_result"],approval=True),dict(c["native_result"],model_status="fake"),dict(c["native_result"],stages_resources={})):
                    with self.assertRaises(ValueError):o.validate_success(folder,dict(c,native_result=n),a,h["admission_sha256"],source)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--self-test",action="store_true",required=True)
    parser.parse_args()
    raise SystemExit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)

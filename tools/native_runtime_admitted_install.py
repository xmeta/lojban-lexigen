"""S: explicit audited install entry, not an authorization issuer.

Legacy installer remains unchanged for historical reproducibility. This entry
requires an independently supplied audit-v5 outcome digest AND independently
authenticated external local-execution-rights digest. Revalidate the entire v2
receipt chain and exact source URLs, then reuse the existing installer gates.
Neither a hash nor an audit establishes legal permission or authenticity.
No acquisition, retries, inference or redistribution. Self-tests are synthetic.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import native_runtime_audit_resume as audit
import native_runtime_audit_receipt as receipt
import native_runtime_rights_handoff as rights
import native_runtime_install as installer

ROOT=installer.ROOT
LOCK=rights.LOCK_SHA
FLAGS=dict(installer.FLAGS,external_rights_authenticity_verified=False,redistribution_permission_verified=False)
require=installer.require
HEX=re.compile(r"[0-9a-f]{64}")
FIXED_SOURCES={
    "native_runtime_rights_handoff.py":"a72e19799d8f8727602ad820a532b0e10b901c1b5728ae037ef45bf0b07f87ac",
    "native_runtime_audit_resume.py":"9d27027917a3655a7c808c4df328cc0e98b94d62e23731f4fa086527b395d60a",
    "native_runtime_audit_resume.sh":"db57fba191af39eb6e89d934ad3eca14ac356e150167fac19bc2a0f89c8820e8",
    "native_runtime_install.py":rights.INSTALL_SHA,
    "native_runtime_install.sh":"80d7a6b996d84283ebb6bcb46521bb0d27df5eddb33dffa98b17497336c34ff6",
}


def hash_ok(h):
    return isinstance(h,str) and HEX.fullmatch(h) is not None


def token(x):
    return json.dumps(x,sort_keys=True,allow_nan=False,separators=(",",":"))


def equal(a,b):
    return token(a)==token(b)


def strict_flags(doc,flags):
    require(all(k in doc and type(doc[k]) is type(v) and doc[k]==v for k,v in flags.items()),"flag_mismatch")


def validate_outcome(o,p):
    fields=set(audit.v4.FLAGS)|{"success_verified","dependency_closure_verified","record_verified","license_inventory_complete",
        "pins","audit_admission_sha256","wrapper_admission_sha256","child_exit_code","stdout_sha256","stderr_sha256","status","validated"}
    receipt.exact(o,fields,"audit_outcome_schema")
    strict_flags(o,audit.v4.FLAGS)
    require(o["status"]=="success_receipts_verified" and type(o["child_exit_code"]) is int and o["child_exit_code"]==0
        and all(o[k] is True for k in ("success_verified","dependency_closure_verified","record_verified","license_inventory_complete"))
        and equal(o["pins"],p),"audit_outcome_refused")
    require(all(hash_ok(o[k]) for k in ("audit_admission_sha256","wrapper_admission_sha256","stdout_sha256","stderr_sha256")),"audit_outcome_pins")
    v=o["validated"]
    require(isinstance(v,dict) and v.get("success_verified") is True and v.get("status")=="success_receipts_verified"
        and v.get("admission_sha256")==o["audit_admission_sha256"] and v.get("lock_sha256")==LOCK
        and hash_ok(v.get("aggregate_sha256")) and hash_ok(v.get("private_sbom_sha256"))
        and equal(v.get("dependency_edge_census"),dict(edges=744,active_edges=43,reachable_packages=35)),"audit_v2_required")
    strict_flags(v,audit.v4.FLAGS)
    return v


def sources():
    actual={n:audit.digest(ROOT/"tools"/n) for n in ("native_runtime_admitted_install.py","native_runtime_admitted_install.sh",*FIXED_SOURCES)}
    require(all(actual[n]==h for n,h in FIXED_SOURCES.items()),"fixed_connector_source_changed")
    return actual


def verify_admission_inputs(audit_sha,rights_sha):
    """Future operational read-only prerequisite check; never installs.

    Reads fixed historical metadata and audit receipts, not wheel contents;
    reuses the v2 validator rather than trusting a reported success bit.
    Caller supplies independently authenticated pins; no default or discovery.
    """
    require(hash_ok(audit_sha) and hash_ok(rights_sha),"external_audit_and_rights_sha_required")
    runner=sources()
    require(audit.v4.LOCK==LOCK==receipt.LOCK,"fixed_lock_mismatch")
    p=audit.pins()
    o,_=receipt.read_json(audit.WRAPPER/"outcome.json",audit_sha)
    v=validate_outcome(o,p)
    require({x.name for x in audit.WRAPPER.iterdir()}=={"admission.json","outcome.json"},"audit_wrapper_census")
    w,_=receipt.read_json(audit.WRAPPER/"admission.json",o["wrapper_admission_sha256"],65536)
    require(equal(w,dict(scope="audit-v5-wrapper",audit_admission_sha256=o["audit_admission_sha256"],pins=p)),"audit_wrapper_binding")
    validated=audit.validate_success(audit.OUT,o["audit_admission_sha256"],v["aggregate_sha256"],p)
    require(equal(validated,v),"audit_v2_revalidation_mismatch")
    lock,supply,acquire=rights.originals()
    rows=rights.worksheet(lock,supply,acquire,35,241117600)
    external=rights.read_pinned(rights.RIGHTS,rights_sha,262144)
    checked=rights.check_receipt(external,lock,rows,LOCK)
    require(checked["receipt_structure_valid"] is True and checked["receipt_source_matches"] is True
        and checked["declared_local_execution_approvals"]==35 and checked["external_authenticity_verified"] is False
        and checked["local_execution_permission_verified"] is False,"external_rights_refused")
    require(sources()==runner and audit.pins()==p and receipt.read_json(audit.WRAPPER/"outcome.json",audit_sha)[0]==o
        and rights.read_pinned(rights.RIGHTS,rights_sha,262144)==external,"admission_inputs_changed")
    return dict(audit_outcome_sha256=audit_sha,audit_admission_sha256=v["admission_sha256"],aggregate_sha256=v["aggregate_sha256"],
        private_sbom_sha256=v["private_sbom_sha256"],lock_sha256=LOCK,rights_sha256=rights_sha,
        dependency_edge_census=v["dependency_edge_census"],audit_pins=p,runner_sources=runner,
        rights_receipt_structure_valid=True,external_rights_authenticity_verified=False)


def binding(folder,expected):
    b,_=receipt.read_json(folder/"audit-admission.json",expected,65536)
    receipt.exact(b,{"attempt","install_admission_sha256","prerequisites"},"wrapper_binding_schema")
    return b


def stdout_binding(raw,c):
    require(isinstance(raw,bytes) and len(raw)<=8*1024**2,"stdout_budget")
    lines=raw.splitlines()
    require(len(lines)==2,"stdout_framing")
    parent=lines[0].decode("ascii")
    require(re.fullmatch(r"net:\[\d+\]",parent) and parent==c["namespace"]["parent_namespace"]
        and equal(installer.ls.strict_json(lines[1]),c),"installer_stdout_binding")
    return parent


def child(attempt,parent,expected,wrapper_sha):
    require(sys.platform=="linux" and hash_ok(expected) and hash_ok(wrapper_sha),"native_child_required")
    folder=installer.out("install",attempt)
    require({p.name for p in folder.iterdir()}=={"admission.json","audit-admission.json"},"attempt_already_used")
    b=binding(folder,wrapper_sha)
    require(type(b["attempt"]) is int and b["attempt"]==attempt and b["install_admission_sha256"]==expected,"wrapper_binding")
    a=installer.read_pin(folder/"admission.json",expected)
    # Existing isolated child still performs its own checks and resource gates.
    net=installer.wh.namespace(parent); probe=installer.m.route_probe()
    installer.validate_network(dict(namespace=net,route_probe=probe))
    preflight={}
    installer.sample(folder,preflight,"audit_prerequisites")
    resources=preflight["wsl_stages"]["audit_prerequisites"]
    installer.validate_admission(a,"install",attempt,installer.sources())
    require(a["lock_sha256"]==LOCK and a["rights_sha256"]==b["prerequisites"]["rights_sha256"],"installer_lock_rights_binding")
    prereq=verify_admission_inputs(b["prerequisites"]["audit_outcome_sha256"],a["rights_sha256"])
    require(equal(prereq,b["prerequisites"]),"child_prerequisite_binding")
    # Do not redirect or relax installer internals. On failure there is no
    # wrapper success receipt; the exclusive attempt remains consumed.
    code=installer.child("install",attempt,parent,expected)
    require(type(code) is int and code==0,"installer_child_failed")
    c,ch=receipt.read_json(folder/"child.json")
    installer.validate_success(folder,c,a,expected,installer.sources())
    require(equal(c["namespace"],net) and equal(c["route_probe"],probe),"child_namespace_changed")
    require(equal(verify_admission_inputs(prereq["audit_outcome_sha256"],prereq["rights_sha256"]),prereq)
        and equal(binding(folder,wrapper_sha),b),"child_post_pins")
    installer.bootstrap.write_new(folder/"audit-child.json",dict(wrapper_admission_sha256=wrapper_sha,child_sha256=ch,
        prerequisites=prereq,preflight_resources=resources,installed=True))
    return 0


def host(attempt,audit_sha,rights_sha):
    require(os.name=="nt" and hash_ok(audit_sha) and hash_ok(rights_sha),"explicit_external_pins_required")
    folder=installer.out("install",attempt)
    folder.mkdir(parents=True,exist_ok=False)
    result=dict(FLAGS,attempt=attempt,installed=False,audit_outcome_sha256=audit_sha,rights_sha256=rights_sha)
    try:
        from openvino_reference import resource_gate
        gate=resource_gate(); disk=shutil.disk_usage(ROOT).free
        result.update(host=gate,disk_free_bytes=disk)
        require(installer.bootstrap.admitted(gate,disk),"host_resource_refused")
        prereq=verify_admission_inputs(audit_sha,rights_sha)
        source=installer.sources()
        a=dict(mode="install",attempt=attempt,host=gate,disk_free_bytes=disk,source_sha256=source,
            lock_sha256=LOCK,rights_sha256=rights_sha,install_sha256=None)
        installer.validate_admission(a,"install",attempt,source)
        ah=installer.bootstrap.write_new(folder/"admission.json",a)
        b=dict(attempt=attempt,install_admission_sha256=ah,prerequisites=prereq)
        bh=installer.bootstrap.write_new(folder/"audit-admission.json",b)
        result.update(admission_sha256=ah,wrapper_admission_sha256=bh,prerequisites=prereq)
        p=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash","/mnt/d/Codex/lojban-lexigen/tools/native_runtime_admitted_install.sh",str(attempt),ah,bh],capture_output=True,timeout=980)
        result.update(child_exit_code=p.returncode,stdout_sha256=hashlib.sha256(p.stdout).hexdigest(),stderr_sha256=hashlib.sha256(p.stderr).hexdigest())
        require(p.returncode==0,"child_refused")
        c,ch=receipt.read_json(folder/"child.json")
        parent=stdout_binding(p.stdout,c)
        result["parent_namespace"]=parent
        wc,wch=receipt.read_json(folder/"audit-child.json")
        require(installer.receipt.strict_resources(wc["preflight_resources"]) and
            equal(wc,dict(wrapper_admission_sha256=bh,child_sha256=ch,prerequisites=prereq,
                preflight_resources=wc["preflight_resources"],installed=True)),"audit_child_binding")
        installer.validate_success(folder,c,a,ah,source)
        require(installer.sources()==source and equal(installer.read_pin(folder/"admission.json",ah),a)
            and equal(binding(folder,bh),b) and equal(verify_admission_inputs(audit_sha,rights_sha),prereq),"host_post_pins")
        # Preserve the existing exact install_receipt schema for downstream
        # use; the new audit-evidence.json additionally binds all prerequisites.
        legacy=dict(installer.FLAGS,mode="install",attempt=attempt,installed=True,new_model_inference=False,
            host=gate,disk_free_bytes=disk,admission_sha256=ah,source_sha256=source,child_exit_code=0,child=c,child_sha256=ch)
        result.update(child_sha256=ch,audit_child_sha256=wch,install_evidence_sha256=installer.bootstrap.write_new(folder/"evidence.json",legacy),installed=True)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,ImportError,subprocess.SubprocessError) as exc:
        result.update(installed=False,failure=type(exc).__name__)
    h=installer.bootstrap.write_new(folder/"audit-evidence.json",result)
    print(json.dumps(dict(installed=result["installed"],audit_evidence_sha256=h,install_evidence_sha256=result.get("install_evidence_sha256")),sort_keys=True))
    return 0 if result["installed"] else 2


class Tests(unittest.TestCase):
    def fixture(self):
        p={"fixture":"a"*64}
        v=dict(audit.v4.FLAGS,status="success_receipts_verified",success_verified=True,admission_sha256="b"*64,
            aggregate_sha256="c"*64,private_sbom_sha256="d"*64,lock_sha256=LOCK,dependency_edge_census=dict(edges=744,active_edges=43,reachable_packages=35))
        o=dict(audit.v4.FLAGS,success_verified=True,dependency_closure_verified=True,record_verified=True,license_inventory_complete=True,
            pins=p,audit_admission_sha256="b"*64,wrapper_admission_sha256="e"*64,child_exit_code=0,stdout_sha256="f"*64,stderr_sha256="0"*64,
            status="success_receipts_verified",validated=v)
        return p,v,o

    def test_no_v1_or_refusal(self):
        p,v,o=self.fixture(); self.assertEqual(validate_outcome(o,p),v)
        for change in (dict(status="host_refused"),dict(success_verified=1),dict(child_exit_code=False),dict(pins={}),dict(validated=dict(v,dependency_edge_census={})),
                dict(validated={k:x for k,x in v.items() if k!="dependency_edge_census"}),dict(validated=dict(v,lock_sha256="0"*64)),dict(record_verified=False)):
            with self.assertRaises(ValueError):validate_outcome(dict(o,**change),p)
        for a,b in ((None,"a"*64),("a"*64,None),(True,"b"*64)):
            with patch.object(audit,"pins",side_effect=AssertionError("real reads forbidden")),self.assertRaises(ValueError):verify_admission_inputs(a,b)

    def test_revalidation_and_rights_order(self):
        p,v,o=self.fixture()
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t); (folder/"admission.json").touch();(folder/"outcome.json").touch()
            w=dict(scope="audit-v5-wrapper",audit_admission_sha256=o["audit_admission_sha256"],pins=p)
            def read(path,*args): return (o if path.name=="outcome.json" else w,"a"*64)
            with patch(__name__+".sources",return_value={"fixture":"a"*64}),patch.object(audit,"WRAPPER",folder),patch.object(audit,"pins",return_value=p),patch.object(receipt,"read_json",side_effect=read), \
                 patch.object(audit,"validate_success",return_value=dict(v,success_verified=False)),patch.object(rights,"originals",side_effect=AssertionError("rights before audit")):
                with self.assertRaises(ValueError):verify_admission_inputs("a"*64,"b"*64)
            checked=dict(receipt_structure_valid=True,receipt_source_matches=True,declared_local_execution_approvals=35,external_authenticity_verified=False,local_execution_permission_verified=False)
            with patch.object(audit,"WRAPPER",folder),patch.object(audit,"pins",return_value=p),patch.object(receipt,"read_json",side_effect=read), \
                 patch.object(audit,"validate_success",return_value=v) as strict,patch.object(rights,"originals",return_value=({}, {}, {})), \
                 patch.object(rights,"worksheet",return_value=[]),patch.object(rights,"read_pinned",return_value={}),patch.object(rights,"check_receipt",return_value=checked), \
                 patch(__name__+".sources",return_value={"fixture":"a"*64}):
                self.assertEqual(verify_admission_inputs("a"*64,"b"*64)["aggregate_sha256"],v["aggregate_sha256"]);strict.assert_called_once()
                for k,val in (("receipt_source_matches",False),("declared_local_execution_approvals",34),("external_authenticity_verified",True)):
                    with patch.object(rights,"check_receipt",return_value=dict(checked,**{k:val})),self.assertRaises(ValueError):verify_admission_inputs("a"*64,"b"*64)

    def test_stdout_parent_binding(self):
        c=dict(namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]"),installed=True)
        raw=token(c).encode()+b"\n"
        self.assertEqual(stdout_binding(b"net:[1]\n"+raw,c),"net:[1]")
        for bad in (raw,b"net:[2]\n"+raw,b"net:[1]\n"+raw+b"extra\n",b"net:[1]\n{}\n"):
            with self.assertRaises(ValueError):stdout_binding(bad,c)

    def test_child_refused_before_prerequisites(self):
        with tempfile.TemporaryDirectory() as t:
            folder=Path(t); (folder/"admission.json").touch();(folder/"audit-admission.json").touch()
            b=dict(attempt=1,install_admission_sha256="a"*64,prerequisites={})
            with patch.object(sys,"platform","linux"),patch.object(installer,"out",return_value=folder), \
                 patch(__name__+".binding",return_value=b),patch.object(installer,"read_pin",return_value={}), \
                 patch.object(installer.wh,"namespace",return_value={}),patch.object(installer.m,"route_probe",return_value={}), \
                 patch.object(installer,"validate_network"),patch.object(installer,"sample",side_effect=ValueError("resource_refused")), \
                 patch(__name__+".verify_admission_inputs",side_effect=AssertionError("must not read receipts")), \
                 patch.object(installer,"child",side_effect=AssertionError("must not install")):
                with self.assertRaisesRegex(ValueError,"resource_refused"):child(1,"net:[1]","a"*64,"b"*64)


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False);g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true");g.add_argument("--child",nargs=4)
    p.add_argument("--attempt",type=int);p.add_argument("--audit-outcome-sha256");p.add_argument("--rights-sha256")
    a=p.parse_args()
    if a.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.child:
        i,parent,h,b=a.child;sys.exit(child(int(i),parent,h,b))
    sys.exit(host(a.attempt,a.audit_outcome_sha256,a.rights_sha256))

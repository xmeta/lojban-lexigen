"""Explicit one-shot audit-v5 wrapper; never schedules or retries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import native_runtime_audit_v4 as v4
import native_runtime_audit_receipt as receipt
import native_runtime_audit_receipt_v2 as receipt_v2
import native_runtime_acquire as acquire
import native_runtime_supply as supply
import native_runtime_venv as nv
import native_runtime_wheelhouse as wh

ROOT=v4.ROOT
BASE=ROOT/".local-slice-p"
OUT=BASE/"audit-v5"
WRAPPER=BASE/"audit-v5-wrapper"
VALIDATOR_SHA="ff86b340dc93860e3718cb8eed3a0a833cb3731cda4b7c9d00a105b9f60629bf"
VALIDATOR_V2_SHA="49135e203ff4e7a521e82bf038110d7ff8717c143c0d1ad7758d76de318f1364"
REFUSAL_VALIDATION_SHA="135d49b3ad7177f1edbc6dd9da3a0937626826a0520e41388dad38c040e23250"
require=v4.require


def digest(path):
    st=wh.regular(path)
    require(0<st.st_size<=32*1024**2,"wrapper input budget")
    return wh.digest(path,st.st_size) if os.name=="posix" else hashlib.sha256(path.read_bytes()).hexdigest()


def pins():
    source=receipt.source_check()
    extra={"tools/native_runtime_audit_receipt.py":VALIDATOR_SHA,
        "tools/native_runtime_audit_receipt_v2.py":VALIDATOR_V2_SHA,
        ".local-slice-p/audit-v4/admission.json":receipt.REFUSAL,
        ".local-slice-p/audit-receipt-v1/evidence.json":REFUSAL_VALIDATION_SHA}
    for path,h in extra.items():
        require(digest(ROOT/path)==h,"historical pin changed: "+path)
    old=receipt.validate_refusal(v4.OUT,receipt.REFUSAL,source)
    prior,_=receipt.read_json(BASE/"audit-receipt-v1/evidence.json",REFUSAL_VALIDATION_SHA)
    require(prior==old,"prior validator receipt mismatch")
    require(v4.source_pins()==source,"v4 source census")
    own={p:digest(ROOT/p) for p in ("tools/native_runtime_audit_resume.py",
                                    "tools/native_runtime_audit_resume.sh")}
    return dict(v4_source=source,historical=extra,wrapper_source=own)


def bound_admission(a,p):
    return receipt.admission(a,p["v4_source"])


def validate_success(folder,ap,gp,p):
    # No caller-supplied arbitrary proposal: only the exact pinned public evidence.
    # acquire.proposal is Linux-specific; receipt data already pinned by pins().
    doc,_=receipt.read_json(ROOT/".local-slice-o/supply-v2/evidence.json",
        acquire.PINS[".local-slice-o/supply-v2/evidence.json"])
    require(doc["metadata_graph_complete"] is True and doc["wheel_download_bytes"]==0,
            "proposal not complete")
    rows=doc["rows"]
    lock=doc["lock_proposal"]
    require(lock["schema"]==2 and lock["target"]==v4.c.TARGET and
            lock["roots"]==sorted(v4.c.ROOTS) and
            sorted([{k:r[k] for k in ("name","version","filename","sha256","size")} for r in rows],
                key=lambda r:r["name"])==lock["wheels"],"proposal binding")
    return receipt_v2.validate_success(folder,gp,ap,p["v4_source"],rows)


def run_child(parent,ap,wp):
    require(sys.platform=="linux","Linux child only")
    wh.directory(OUT)
    wh.directory(WRAPPER)
    a,_=receipt.read_json(OUT/"admission.json",ap,65536)
    w,_=receipt.read_json(WRAPPER/"admission.json",wp,65536)
    p=pins()
    require(w==dict(scope="audit-v5-wrapper",audit_admission_sha256=ap,pins=p),"wrapper admission mismatch")
    require(bound_admission(a,p),"host admission refused")
    require({x.name for x in OUT.iterdir()}=={"admission.json"},"attempt already used")
    # v4 child has the identical receipt format and validates its own admission,
    # namespace, target, source pins and WSL resources before reading wheels.
    # Override only the new output location in this isolated process.
    require(v4.OUT==BASE/"audit-v4","unexpected v4 output")
    v4.OUT=OUT
    return v4.child(parent,ap)


def host():
    require(os.name=="nt","Windows host only")
    p=pins()
    wh.directory(BASE)
    require(not OUT.exists() and not OUT.is_symlink() and
            not WRAPPER.exists() and not WRAPPER.is_symlink(),"attempt already used")
    OUT.mkdir(mode=0o700)
    WRAPPER.mkdir(mode=0o700)
    result=dict(v4.FLAGS,success_verified=False,dependency_closure_verified=False,
        record_verified=False,license_inventory_complete=False,pins=p)
    try:
        gate=supply.host_gate()
        a=dict(scope="read-only-audit-v4",host=gate["host"],disk_free_bytes=gate["disk_free_bytes"],
            source_sha256=p["v4_source"],lock_sha256=v4.LOCK)
        ap=supply.write_new(OUT/"admission.json",a)
        wp=supply.write_new(WRAPPER/"admission.json",dict(scope="audit-v5-wrapper",
            audit_admission_sha256=ap,pins=p))
        result.update(audit_admission_sha256=ap,wrapper_admission_sha256=wp)
        require(bound_admission(a,p)==gate["admitted"],"host admission disagreement")
        if not gate["admitted"]:
            require({x.name for x in OUT.iterdir()}=={"admission.json"},"refusal census")
            result["status"]="host_refused"
        else:
            proc=subprocess.run(["wsl.exe","--exec","/bin/bash",
                "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_audit_resume.sh",ap,wp],
                capture_output=True,timeout=270)
            result.update(child_exit_code=proc.returncode,
                stdout_sha256=hashlib.sha256(proc.stdout).hexdigest(),
                stderr_sha256=hashlib.sha256(proc.stderr).hexdigest())
            require(proc.returncode==0,"child refused or failed")
            require(len(proc.stdout)<=65536,"child stdout budget")
            stdout=json.loads(proc.stdout,object_pairs_hook=wh.unique,parse_constant=wh.no_constant)
            gp=stdout["aggregate_sha256"]
            g,_=receipt.read_json(OUT/"aggregate.json",gp)
            require(stdout==dict(aggregate_sha256=gp,**{k:v for k,v in g.items()
                if k not in ("source_sha256","wsl_stages","namespace","route_probe")}),
                "child stdout mismatch")
            validated=validate_success(OUT,ap,gp,p)
            require(validated["success_verified"] is True,"success receipt refused")
            require(pins()==p,"post pin mismatch")
            result.update(status="success_receipts_verified",success_verified=True,
                dependency_closure_verified=True,record_verified=True,
                license_inventory_complete=True,validated=validated)
        require(pins()==p,"post pin mismatch")
    except Exception as exc:
        result.update(status="refused_or_failed",failure=type(exc).__name__+": "+str(exc)[:160],
            success_verified=False,dependency_closure_verified=False,record_verified=False,
            license_inventory_complete=False)
        result.pop("validated",None)
    h=supply.write_new(WRAPPER/"outcome.json",result)
    print(json.dumps(dict(status=result["status"],success_verified=result["success_verified"],
        outcome_sha256=h),sort_keys=True))
    return 0 if result["success_verified"] else 2


class Tests(unittest.TestCase):
    def test_refusal(self):
        # Synthetic resource observation, never call the real gate.
        p={"v4_source":receipt.FIXED}
        h=dict(admitted=False,available_ram_bytes=1929834496,total_ram_bytes=34282315776,
            cpu_percent=90.5,gpu_observation=[dict(total_mib=8192,used_mib=3483,utilization_percent=35)],
            minimum_available_bytes=3221225472,maximum_cpu_percent=50,
            scope="CPU admission snapshot, not an enforced memory cap; GPU observation only")
        a=dict(scope="read-only-audit-v4",host=h,disk_free_bytes=36010192896,
            source_sha256=receipt.FIXED,lock_sha256=v4.LOCK)
        self.assertFalse(bound_admission(a,p))
        with self.assertRaises(ValueError):
            bound_admission(dict(a,lock_sha256="0"*64),p)

    def test_empty_success_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises((ValueError,OSError)):
                receipt.validate_success(Path(tmp),"a"*64,"b"*64,receipt.FIXED,[])

    def test_no_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            out=base/"audit-v5"
            out.mkdir()
            with patch(__name__+".OUT",out),patch(__name__+".WRAPPER",base/"wrapper"), \
                 patch(__name__+".BASE",base),patch(__name__+".pins",return_value={}), \
                 patch.object(os,"name","nt"),patch.object(supply,"host_gate",side_effect=AssertionError("gate called")):
                with self.assertRaisesRegex(ValueError,"attempt already used"):
                    host()


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true")
    g.add_argument("--host",action="store_true")
    g.add_argument("--child",nargs=3)
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.host:
        return host()
    require(all(receipt.hex64(x) for x in a.child[1:]),"admission pins required")
    return run_child(*a.child)


if __name__=="__main__":
    raise SystemExit(main())

"""Read-only audit of the pinned native CPU wheelhouse; never install or import wheels."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

import native_runtime_closure_v3 as c
import native_runtime_install as install
import native_runtime_acquire as acquire
import native_runtime_venv as nv
import native_runtime_venv_v3 as receipt
import native_runtime_wheelhouse as wh
import native_runtime_supply as s
import offline_qwen_native as m

ROOT=s.ROOT
OUT=ROOT/".local-slice-p"/"audit-v4"
LOCK=c.LOCK_SHA
GIB=1024**3
MAX_INVENTORY=64*1024**2
MAX_SECONDS=240
FIXED=dict(c.OLD_PINS,**acquire.PINS)
FIXED.update({
    ".local-slice-o/closure-v3/evidence.json":"78d577eefaf04ed69567dc9774b0ccdd63ac78c3cd4f81fcc570dfc5df88e6b2",
    "tools/native_runtime_install.py":"e10e9059958d3349c5e1bdcf650c564432f0e56acc669796848bbdfc7a758e6f",
    "tools/native_runtime_closure.py":"9465d899c4082f893dab9ce2810047028ef58edaeae07d090a24878151f2ac3c",
    "tools/native_runtime_closure_v3.py":"cb7bbb27df2dffed465116985ebf0fa7a61114e8f8282c880386e1d5d3e7d1fc",
    "tools/native_runtime_wheelhouse.py":"33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e",
    "tools/native_runtime_venv.py":"5b066acbf463a7de684be70f262e18af43f709a86d8464a9b7b80edbba80e5d3",
    "tools/native_runtime_venv_v3.py":"1598785bfaef1ad55125fd5042818ddb97d539e0a26ebf4a8233ca3bf94a16d0",
    "tools/offline_qwen_native.py":"0073ad55189f34c7881b745cc00d0524f506c4d170dff6ae87b7ac6cc5a20193",
    "tools/local_semantic.py":"3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1",
})
require=c.require
FLAGS=dict(installed=False,import_abi_verified=False,install_admitted=False,
           local_execution_permission_verified=False,redistribution_permission_verified=False,
           formal_offline_gate=False,formal_quality_gate=False,formal_performance_gate=False,
           freeze_allowed=False,private_test_accessed=False,external_llm_calls=0,
           wheel_download_bytes=0)


def source_pins():
    paths=dict(FIXED)
    for name in ("native_runtime_audit_v4.py","native_runtime_audit_v4.sh"):
        paths["tools/"+name]=None
    actual={}
    for name,expected in paths.items():
        p=ROOT/name
        st=wh.regular(p)
        require(0<st.st_size<=4*1024**2,"source/evidence budget")
        h=wh.digest(p,st.st_size) if sys.platform=="linux" else hashlib.sha256(p.read_bytes()).hexdigest()
        require(expected is None or h==expected,"fixed source/evidence changed: "+name)
        actual[name]=h
    return actual


def private_write(path,value):
    raw=(json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode()
    require(len(raw)<=32*1024**2,"receipt size budget")
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return hashlib.sha256(raw).hexdigest()


def sample(report,stage,start):
    require(time.monotonic()-start<=MAX_SECONDS,"audit elapsed budget")
    r=nv.wsl_resources()
    report.setdefault("wsl_stages",{})[stage]=r
    require(receipt.strict_resources(r),"resource refused: "+stage)


def audit_one(row,path,remaining):
    require(type(remaining) is int and remaining>=0,"remaining budget")
    # Check expansion from the bounded central directory before streaming RECORD.
    before=wh.regular(path)
    require(before.st_size==row["size"],"wheel size")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as f:
        require(wh.identity(before)==wh.identity(os.fstat(f.fileno())),"wheel changed")
        count,_=c.v1.central_budget(f,row["size"])
        with zipfile.ZipFile(f) as z:
            infos=z.infolist()
            require(len(infos)==count,"archive census")
            expanded=sum(x.file_size for x in infos)
            require(expanded<=remaining,"aggregate payload budget")
            nested=[x.filename for x in infos if x.filename.endswith(".dist-info/RECORD")
                    and "/" in x.filename[:-len("/RECORD")]]
        require(wh.identity(before)==wh.identity(os.fstat(f.fileno()))==wh.identity(wh.regular(path)),"wheel changed")
    record=install.verify_record(path,row)
    require(record["unpacked_bytes"]<=expanded,"RECORD expansion mismatch")
    inv=c.inventory(path,row)
    require(inv["metadata_sha256"]==row["metadata_sha256"],"sidecar identity")
    require(wh.identity(before)==wh.identity(wh.regular(path)),"wheel changed")
    return dict(name=row["name"],version=row["version"],filename=row["filename"],sha256=row["sha256"],
                size=row["size"],source_url=row["url"],record=record,declared_unpacked_bytes=expanded,
                nested_record_paths=nested,license_inventory=inv,
                local_execution_permission_verified=False,redistribution_permission_verified=False)


def audit(report,folder,start):
    sample(report,"closure",start)
    rows,lock=acquire.proposal()
    require(len(rows)==35 and sum(r["size"] for r in rows)==acquire.TOTAL,"supply census")
    result=c.closure(acquire.OUT,LOCK)
    report["closure_sha256"]=private_write(folder/"closure.json",result)
    require(result["dependency_closure_verified"] is True and result["wheel_identity_verified"] is True
            and result["lock_sha256"]==LOCK and len(result["rows"])==35,"closure refused")
    report["dependency_closure_verified"]=True
    budget=result["budget"]["declared_unpacked_bytes"]
    require(type(budget) is int and 0<budget<=c.MAX_UNPACKED,"expansion budget")
    checked=[]
    expanded=files=license_bytes=0
    for row in sorted(rows,key=lambda r:r["name"]):
        sample(report,"record_"+row["name"],start)
        value=audit_one(row,acquire.OUT/"wheelhouse"/row["filename"],budget-expanded)
        checked.append(value)
        expanded+=value["declared_unpacked_bytes"]
        files+=value["record"]["files"]
        license_bytes+=value["license_inventory"]["license_notice_bytes"]
        require(files<=c.MAX_ENTRIES and license_bytes<=MAX_INVENTORY,"aggregate inventory budget")
        # Save progress privately before proceeding.
        private_write(folder/("wheel-"+row["name"]+".json"),value)
        report["verified_wheels"]=len(checked)
    require(expanded==budget,"aggregate expansion census")
    vendors=[x for r in checked for x in r["license_inventory"]["vendor_metadata"]]
    require(len(vendors)==12 and {x["path"] for x in vendors}==
            {x for x in c.VENDOR_PATHS if x.endswith("/METADATA")},"vendor metadata census")
    require(source_pins()==report["source_sha256"],"post source pins")
    sample(report,"post",start)
    sbom=dict(schema=1,scope="private wheel archive inventory, not a rights receipt",
        target=c.TARGET,lock_sha256=LOCK,source_sha256=report["source_sha256"],components=checked,
        dependency_rows=result["rows"],**FLAGS)
    report["private_sbom_sha256"]=private_write(folder/"private-sbom.json",sbom)
    report.update(record_verified=True,license_inventory_complete=True,
        wheel_count=len(checked),archive_bytes=acquire.TOTAL,declared_unpacked_bytes=expanded,
        record_files=files,record_unpacked_bytes=sum(x["record"]["unpacked_bytes"] for x in checked),
        nested_record_count=sum(len(x["nested_record_paths"]) for x in checked),
        vendor_metadata_count=len(vendors),license_notice_bytes=license_bytes,
        license_notice_count=sum(len(x["license_inventory"]["license_notice_entries"]) for x in checked),
        missing_root_license_declarations=sum(x["license_inventory"]["missing_declaration"] for x in checked),
        missing_vendor_license_declarations=sum(x["missing_declaration"] for x in vendors))


def child(parent,pin):
    start=time.monotonic()
    require(sys.platform=="linux","Linux only")
    wh.directory(OUT)
    raw=(OUT/"admission.json").read_bytes()
    require(len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==pin,"admission pin mismatch")
    a=json.loads(raw,object_pairs_hook=wh.unique,parse_constant=wh.no_constant)
    require(set(a)=={"scope","host","disk_free_bytes","source_sha256","lock_sha256"} and
            a["scope"]=="read-only-audit-v4" and a["lock_sha256"]==LOCK and
            nv.admitted(a["host"],a["disk_free_bytes"]),"admission rejected")
    private_write(OUT/"started.json",{"admission_sha256":pin})
    report=dict(FLAGS,admission_sha256=pin,source_sha256=a["source_sha256"],
                dependency_closure_verified=False,record_verified=False,
                license_inventory_complete=False,verified_wheels=0)
    try:
        report["namespace"]=m.namespace(parent)
        report["route_probe"]=m.route_probe()
        install.validate_network(report)
        install.target()
        require(source_pins()==a["source_sha256"],"source pins mismatch")
        audit(report,OUT,start)
    except Exception as exc:
        report["failure"]=type(exc).__name__+": "+str(exc)[:160]
    report["elapsed_seconds"]=time.monotonic()-start
    digest=private_write(OUT/"aggregate.json",report)
    print(json.dumps(dict(aggregate_sha256=digest,**{k:v for k,v in report.items()
        if k not in ("source_sha256","wsl_stages","namespace","route_probe")}),sort_keys=True))
    return 0 if report["record_verified"] and report["license_inventory_complete"] and "failure" not in report else 2


def host():
    require(os.name=="nt","Windows host only")
    source=source_pins()
    gate=s.host_gate()
    OUT.parent.mkdir(exist_ok=True)
    require(not OUT.parent.is_symlink(),"output parent refused")
    OUT.mkdir(mode=0o700)
    pin=s.write_new(OUT/"admission.json",dict(scope="read-only-audit-v4",host=gate["host"],
        disk_free_bytes=gate["disk_free_bytes"],source_sha256=source,lock_sha256=LOCK))
    if not gate["admitted"]:
        print(json.dumps({"admission_sha256":pin,"failure":"host resource refused"}))
        return 2
    proc=subprocess.run(["wsl.exe","--exec","/bin/bash",
        "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_audit_v4.sh",pin],timeout=270)
    return proc.returncode


class Tests(unittest.TestCase):
    def test_record(self):
        install.Tests("test_record").test_record()

    def test_budget_and_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture-1.0-py3-none-any.whl"
            meta=b"Metadata-Version: 2.4\nName: fixture\nVersion: 1.0\nLicense-Expression: MIT\n\n"
            notice=b"synthetic notice"
            prefix="fixture-1.0.dist-info/"
            rec=prefix+"RECORD"
            members={prefix+"METADATA":meta,prefix+"licenses/NOTICE":notice}
            lines=[]
            for name,data in members.items():
                h=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
                lines.append(name+",sha256="+h+","+str(len(data))+"\n")
            members[rec]=("".join(lines)+rec+",,\n").encode()
            with zipfile.ZipFile(p,"w") as z:
                for name,data in members.items():
                    z.writestr(name,data)
            row=dict(name="fixture",version="1.0",filename=p.name,size=p.stat().st_size,
                sha256=hashlib.sha256(p.read_bytes()).hexdigest(),url="synthetic",
                metadata_sha256=hashlib.sha256(meta).hexdigest())
            with self.assertRaisesRegex(ValueError,"aggregate payload budget"):
                audit_one(row,p,1)
            result=audit_one(row,p,1024**2)
            self.assertEqual(result["record"]["files"],3)
            self.assertEqual(result["license_inventory"]["license_notice_entries"][0]["sha256"],
                hashlib.sha256(notice).hexdigest())
            self.assertFalse(result["local_execution_permission_verified"])


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true")
    g.add_argument("--host",action="store_true")
    g.add_argument("--child",nargs=2)
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.host:
        return host()
    require(wh.HEX.fullmatch(a.child[1]),"invalid admission pin")
    return child(*a.child)


if __name__=="__main__":
    raise SystemExit(main())

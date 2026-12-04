"""Offline validation of audit-v4 receipts; no wheel reads, acquisition or execution."""
import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import unittest
import tempfile

import native_runtime_audit_v4 as audit
import native_runtime_wheelhouse as wh
import native_runtime_venv as nv
import native_runtime_venv_v3 as rv
import native_runtime_closure_v3 as c

ROOT=audit.ROOT
OUT=ROOT/".local-slice-p"/"audit-receipt-v1"
REFUSAL="4990f23d917904c7f63ee0810e19d4c53bdecfa8ea55a6e20d8eac6b42ba3a8a"
LOCK=c.LOCK_SHA
FIXED=dict(audit.FIXED,**{
    "tools/native_runtime_audit_v4.py":"195ffcb99749a930e138a0e1e32464a64ee7318297ae9a0e63cb31cdd8a0f88e",
    "tools/native_runtime_audit_v4.sh":"f93aa998289adb919a33322e8765cad8a4ba0c6e6f2812e14a4a8e5d7845c06f",
})
FLAGS=audit.FLAGS
require=c.require
HEX=wh.HEX
MAX_JSON=32*1024**2


def read_json(path,expected=None,maximum=MAX_JSON):
    st=wh.regular(path)
    require(0<st.st_size<=maximum,"receipt size")
    # Portable read-only receipt hashing; Linux strict identity when available.
    if os.name=="posix":
        h,raw=wh.digest(path,st.st_size,capture=True)
    else:
        raw=path.read_bytes()
        require(len(raw)==st.st_size and wh.identity(st)==wh.identity(wh.regular(path)),
                "receipt changed")
        h=hashlib.sha256(raw).hexdigest()
    require(expected is None or (isinstance(expected,str) and HEX.fullmatch(expected)
            and expected==h),"external receipt SHA mismatch")
    return json.loads(raw,object_pairs_hook=wh.unique,parse_constant=wh.no_constant),h


def exact(doc,fields,why):
    require(isinstance(doc,dict) and set(doc)==set(fields),why)


def number(x,minimum=0,maximum=2**63-1):
    return type(x) is int and minimum<=x<=maximum


def hex64(x):
    return isinstance(x,str) and HEX.fullmatch(x) is not None


def flags(doc):
    require(all(type(doc.get(k)) is type(v) and doc[k]==v for k,v in FLAGS.items()),"external flags")


def admission(a,source):
    exact(a,{"scope","host","disk_free_bytes","source_sha256","lock_sha256"},"admission schema")
    require(a["scope"]=="read-only-audit-v4" and a["lock_sha256"]==LOCK
            and a["source_sha256"]==source,"admission binding")
    require(set(source)==set(FIXED) and all(source[k]==h for k,h in FIXED.items()),"source pins")
    h=a["host"]
    exact(h,{"admitted","available_ram_bytes","total_ram_bytes","cpu_percent","gpu_observation",
             "minimum_available_bytes","maximum_cpu_percent","scope"},"host schema")
    require(type(h["admitted"]) is bool and number(h["available_ram_bytes"]) and
            number(h["total_ram_bytes"],h["available_ram_bytes"]) and
            type(h["cpu_percent"]) in (int,float) and math.isfinite(h["cpu_percent"]) and
            0<=h["cpu_percent"]<=100 and h["minimum_available_bytes"]==3*1024**3 and
            h["maximum_cpu_percent"]==50 and number(a["disk_free_bytes"]) and
            h["scope"]=="CPU admission snapshot, not an enforced memory cap; GPU observation only",
            "host fields")
    require(h["admitted"]==(h["available_ram_bytes"]>=3*1024**3 and h["cpu_percent"]<=50),
            "host flag inconsistent")
    gpu=h["gpu_observation"]
    require(isinstance(gpu,list) and 0<len(gpu)<=16,"GPU observation")
    for x in gpu:
        exact(x,{"total_mib","used_mib","utilization_percent"},"GPU schema")
        require(number(x["total_mib"],1) and number(x["used_mib"],0,x["total_mib"]-1)
                and number(x["utilization_percent"],0,100),"GPU fields")
    return nv.admitted(h,a["disk_free_bytes"])


def source_check():
    for name,h in FIXED.items():
        p=ROOT/name
        st=wh.regular(p)
        require(0<st.st_size<=4*1024**2,"source budget")
        if os.name=="posix":
            actual=wh.digest(p,st.st_size)
        else:
            actual=hashlib.sha256(p.read_bytes()).hexdigest()
        require(actual==h,"fixed input mismatch: "+name)
    return dict(FIXED)


def validate_refusal(folder,expected,source):
    require(expected==REFUSAL,"not the fixed refusal")
    wh.directory(folder)
    require({p.name for p in folder.iterdir()}=={"admission.json"},"refusal output census")
    a,h=read_json(folder/"admission.json",expected,65536)
    require(not admission(a,source),"not a host refusal")
    require(a["host"]["admitted"] is False and a["host"]["cpu_percent"]==90.5 and
            a["host"]["available_ram_bytes"]==1929834496,"fixed refusal observations")
    return dict(status="host_refusal_verified",admission_sha256=h,
                host=a["host"],lock_sha256=LOCK,success_verified=False,
                dependency_closure_verified=False,record_verified=False,
                license_inventory_complete=False,**FLAGS)


def network(doc):
    n=doc["namespace"]
    exact(n,{"parent_namespace","child_namespace","interfaces","ipv4_routes",
             "ipv6_nonloopback_usable_routes"},"namespace schema")
    require(all(isinstance(n[k],str) and re.fullmatch(r"net:\[\d+\]",n[k])
                for k in ("parent_namespace","child_namespace")) and
            n["parent_namespace"]!=n["child_namespace"] and n["interfaces"]==["lo"] and
            all(type(n[k]) is int and n[k]==0 for k in
                ("ipv4_routes","ipv6_nonloopback_usable_routes")),"namespace fields")
    p=doc["route_probe"]
    exact(p,{"ipv4","ipv6"},"route probe schema")
    require(all(type(x) is int and x in {99,101,113} for x in p.values()),"Linux route errno")


DECL={"license","license_expression","license_classifiers","license_files","missing_declaration"}
def declaration(d):
    require(isinstance(d["license"],str) and len(d["license"])<=8192 and
            isinstance(d["license_expression"],str) and len(d["license_expression"])<=1024,
            "license declaration")
    for key in ("license_classifiers","license_files"):
        require(isinstance(d[key],list) and len(d[key])<=2048 and
                all(isinstance(x,str) and 0<len(x)<=8192 for x in d[key]),"license list")
    require(all(x.startswith("License ::") for x in d["license_classifiers"]) and
            d["missing_declaration"] is (not any(d[k] for k in
            ("license","license_expression","license_classifiers"))),"missing declaration flag")


def inventory(d,row):
    exact(d,DECL|{"name","metadata_sha256","vendor_metadata","license_notice_entries",
                  "permission_verified","license_notice_bytes"},"inventory schema")
    require(d["name"]==row["name"] and d["metadata_sha256"]==row["metadata_sha256"]
            and d["permission_verified"] is False,"inventory binding")
    declaration(d)
    vendors=d["vendor_metadata"]
    require(isinstance(vendors,list),"vendor list")
    expected={x for x in c.VENDOR_PATHS if x.endswith("/METADATA")} if c.pinned_setuptools(row) else set()
    require(len(vendors)==len(expected) and {x["path"] for x in vendors}==expected,"vendor census")
    for x in vendors:
        exact(x,DECL|{"path","sha256"},"vendor schema")
        require(hex64(x["sha256"]),"vendor metadata SHA")
        declaration(x)
    entries=d["license_notice_entries"]
    require(isinstance(entries,list) and len(entries)<=2048,"license entry census")
    seen=set()
    for e in entries:
        exact(e,{"path","size","sha256"},"license entry schema")
        path=e["path"]
        require(isinstance(path,str) and path.isascii() and 0<len(path)<=1024 and
                all(32<=ord(x)<127 for x in path) and "\\" not in path and ":" not in path and
                all(p not in ("",".","..") for p in path.split("/")) and path not in seen and
                hex64(e["sha256"]) and number(e["size"],0,2*1024**2),"license file identity")
        require(path.rsplit("/",1)[-1].upper().startswith(
            ("LICENSE","LICENCE","NOTICE","COPYING","COPYRIGHT")) or
            ".dist-info/licenses/" in path,"license file scope")
        seen.add(path)
    require(number(d["license_notice_bytes"],0,16*1024**2) and
            sum(e["size"] for e in entries)==d["license_notice_bytes"],"license byte census")


def component(x,row):
    exact(x,{"name","version","filename","sha256","size","source_url","record",
             "declared_unpacked_bytes","nested_record_paths","license_inventory",
             "local_execution_permission_verified","redistribution_permission_verified"},"component schema")
    require(all(x[k]==row[k] for k in ("name","version","filename","sha256","size")) and
            x["source_url"]==row["url"] and x["local_execution_permission_verified"] is False
            and x["redistribution_permission_verified"] is False,"component binding")
    rec=x["record"]
    exact(rec,{"files","unpacked_bytes","record_sha256"},"RECORD schema")
    require(number(rec["files"],1,c.MAX_ENTRIES) and
            number(x["declared_unpacked_bytes"],1,c.MAX_UNPACKED) and
            number(rec["unpacked_bytes"],1,x["declared_unpacked_bytes"]) and
            hex64(rec["record_sha256"]),"RECORD fields")
    paths=x["nested_record_paths"]
    expected={p.rsplit("/",1)[0]+"/RECORD" for p in c.VENDOR_PATHS} if c.pinned_setuptools(row) else set()
    require(isinstance(paths,list) and len(paths)==len(expected) and set(paths)==expected,"nested RECORD census")
    inventory(x["license_inventory"],row)


def validate_success(folder,aggregate_pin,admission_pin,source,proposal):
    """Validate cross-bound saved receipts, not independently rehash wheel payloads."""
    require(hex64(aggregate_pin) and hex64(admission_pin),"external aggregate/admission pins")
    wh.directory(folder)
    a,ah=read_json(folder/"admission.json",admission_pin,65536)
    require(admission(a,source),"admission refused")
    p={r["name"]:r for r in proposal}
    require(len(proposal)==len(p)==35 and sum(r["size"] for r in proposal)==241117600,"proposal census")
    exact_names={"admission.json","started.json","aggregate.json","closure.json","private-sbom.json"}|{
        "wheel-"+name+".json" for name in p}
    require({x.name for x in folder.iterdir()}==exact_names,"success receipt census")
    started,_=read_json(folder/"started.json")
    require(started=={"admission_sha256":ah},"start binding")
    g,gh=read_json(folder/"aggregate.json",aggregate_pin)
    counts={"wheel_count","archive_bytes","declared_unpacked_bytes","record_files","record_unpacked_bytes",
            "nested_record_count","vendor_metadata_count","license_notice_bytes","license_notice_count",
            "missing_root_license_declarations","missing_vendor_license_declarations"}
    exact(g,set(FLAGS)|counts|{"admission_sha256","source_sha256","namespace","route_probe","wsl_stages",
        "closure_sha256","dependency_closure_verified","record_verified","license_inventory_complete",
        "verified_wheels","private_sbom_sha256","elapsed_seconds"},"aggregate schema")
    flags(g)
    require(g["admission_sha256"]==ah and g["source_sha256"]==source and
            all(g[k] is True for k in ("dependency_closure_verified","record_verified","license_inventory_complete")) and
            type(g["verified_wheels"]) is int and g["verified_wheels"]==35 and
            type(g["elapsed_seconds"]) in (int,float) and math.isfinite(g["elapsed_seconds"]) and
            0<g["elapsed_seconds"]<=audit.MAX_SECONDS,"aggregate fields")
    network(g)
    stages=g["wsl_stages"]
    require(isinstance(stages,dict) and set(stages)=={"closure","post"}|{"record_"+k for k in p}
            and all(rv.strict_resources(x) for x in stages.values()),"stage resource census")
    cl,_=read_json(folder/"closure.json",g["closure_sha256"])
    require(cl["dependency_closure_verified"] is True and cl["wheel_identity_verified"] is True and
            cl["lock_sha256"]==LOCK and cl["target"]==c.TARGET and cl["roots"]==sorted(c.ROOTS) and
            cl["problems"]==[] and cl["unreachable_packages"]==[] and cl["reachable_packages"]==sorted(p) and
            all(cl[k] is False for k in ("installed","install_admitted","import_abi_verified",
                "formal_offline_gate","formal_quality_gate")),"closure fields")
    require(cl["parser_sha256"]==c.PIP_SHA and
            cl["vendor_exception"]=={"wheel_sha256":c.SETUPTOOLS_SHA,"exact_paths":sorted(c.VENDOR_PATHS),
                                    "scope":"nested metadata excluded from root graph"},"closure source binding")
    deps=cl["rows"]
    require(isinstance(deps,list) and len(deps)==35 and {x["name"] for x in deps}==set(p),"closure census")
    for x in deps:
        row=p[x["name"]]
        exact(x,{"name","version","filename","sha256","size","metadata_sha256","provides_extra","requirements"},"closure row schema")
        require(all(x[k]==row[k] for k in ("name","version","filename","sha256","size")),"closure wheel binding")
        prefix=row["name"]+"-"+row["version"]+".dist-info/"
        require(set(x["metadata_sha256"])=={prefix+"METADATA",prefix+"WHEEL"} and
                x["metadata_sha256"][prefix+"METADATA"]==row["metadata_sha256"] and
                all(hex64(h) for h in x["metadata_sha256"].values()),"closure metadata binding")
        for e in x["requirements"]:
            exact(e,{"requirement","name","context_extra","requested_extras","active","locked_version","satisfied"},
                  "closure edge schema")
            require(type(e["active"]) is bool and type(e["satisfied"]) is bool and
                    (not e["active"] or (e["name"] in p and e["satisfied"] and
                    e["locked_version"]==p[e["name"]]["version"])),"closure active edge")
    sbom,_=read_json(folder/"private-sbom.json",g["private_sbom_sha256"])
    exact(sbom,set(FLAGS)|{"schema","scope","target","lock_sha256","source_sha256",
        "components","dependency_rows"},"SBOM schema")
    flags(sbom)
    require(type(sbom["schema"]) is int and sbom["schema"]==1 and
        sbom["scope"]=="private wheel archive inventory, not a rights receipt" and
        sbom["target"]==c.TARGET and sbom["lock_sha256"]==LOCK and
        sbom["source_sha256"]==source and sbom["dependency_rows"]==deps,"SBOM binding")
    rows=sbom["components"]
    require(isinstance(rows,list) and len(rows)==35 and {x["name"] for x in rows}==set(p),"SBOM census")
    for x in rows:
        component(x,p[x["name"]])
        other,_=read_json(folder/("wheel-"+x["name"]+".json"))
        require(other==x,"individual receipt mismatch")
    vendors=[v for x in rows for v in x["license_inventory"]["vendor_metadata"]]
    calculated=dict(wheel_count=len(rows),archive_bytes=sum(x["size"] for x in rows),
        declared_unpacked_bytes=sum(x["declared_unpacked_bytes"] for x in rows),
        record_files=sum(x["record"]["files"] for x in rows),
        record_unpacked_bytes=sum(x["record"]["unpacked_bytes"] for x in rows),
        nested_record_count=sum(len(x["nested_record_paths"]) for x in rows),
        vendor_metadata_count=len(vendors),
        license_notice_bytes=sum(x["license_inventory"]["license_notice_bytes"] for x in rows),
        license_notice_count=sum(len(x["license_inventory"]["license_notice_entries"]) for x in rows),
        missing_root_license_declarations=sum(x["license_inventory"]["missing_declaration"] for x in rows),
        missing_vendor_license_declarations=sum(x["missing_declaration"] for x in vendors))
    require(all(type(g[k]) is int and g[k]==x for k,x in calculated.items()) and
            calculated["vendor_metadata_count"]==12 and calculated["nested_record_count"]==12 and
            calculated["archive_bytes"]==cl["budget"]["archive_bytes"]==241117600 and
            calculated["declared_unpacked_bytes"]==cl["budget"]["declared_unpacked_bytes"]<=c.MAX_UNPACKED and
            calculated["record_files"]<=c.MAX_ENTRIES and calculated["license_notice_bytes"]<=audit.MAX_INVENTORY,
            "summary census")
    return dict(status="success_receipts_verified",success_verified=True,aggregate_sha256=gh,
        admission_sha256=ah,private_sbom_sha256=g["private_sbom_sha256"],lock_sha256=LOCK,
        **calculated,**FLAGS)


class Tests(unittest.TestCase):
    def test_network(self):
        d=dict(namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]",
            interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0),
            route_probe=dict(ipv4=101,ipv6=99))
        network(d)
        for bad in (False,0,10051):
            with self.assertRaises(ValueError):
                network(dict(d,route_probe=dict(ipv4=bad,ipv6=99)))
    def test_declaration(self):
        d=dict(license="",license_expression="MIT",license_classifiers=[],license_files=[],missing_declaration=False)
        declaration(d)
        with self.assertRaises(ValueError):
            declaration(dict(d,missing_declaration=True))
    def test_fake_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises((OSError,ValueError)):
                validate_success(Path(tmp),"a"*64,"b"*64,FIXED,[])
        with self.assertRaises(ValueError):
            flags(dict(FLAGS,installed=True))


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true")
    g.add_argument("--verify-fixed-refusal",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    source=source_check()
    report=validate_refusal(audit.OUT,REFUSAL,source)
    require(source_check()==source,"post source pins")
    OUT.mkdir(mode=0o700)
    digest=audit.private_write(OUT/"evidence.json",report)
    print(json.dumps(dict(report,evidence_sha256=digest),sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())

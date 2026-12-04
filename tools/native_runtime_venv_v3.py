"""Fresh pinned Linux bootstrap plus actual exposed-dev CLI fallback, no inference."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest
import native_runtime_venv as v1
import native_runtime_wheelhouse as wh
import offline_qwen_native as m
import local_semantic as ls
from offline_slice_k_semantic import INDEX, VECTOR
from lexical_latency import snapshot

ROOT = ls.ROOT
OUT = ROOT / ".local-slice-o" / "venv-bootstrap-v3"
V2 = ROOT / ".local-slice-o" / "venv-bootstrap-v2"
AUDIT = ROOT / ".local-slice-o" / "venv-bootstrap-v2-receipt-audit"
V2_PINS = {"evidence.json":"fd7265ba954e398caf52416f75b18a54785a9c64454405a3b5fb5c0dbb21460d",
           "child.json":"712f6eec45dc8e68e8f0f17970a5b0ea56236cf7cbc2f766ae4a16c7e1b1d738",
           "admission.json":"9be2fbcecb3a21058614d6a1788775b1416abcfd010ad984508a80bf3e6eb02f"}
# Receipt values originate in Linux, even when validated on Windows.
LINUX_ROUTE_ERRORS = frozenset({99,101,113})
OLD = ROOT / ".local-slice-o" / "venv-bootstrap-v1"
GIB = 1024**3
PY_SHA = "6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410"
PIP_SHA = "e995a37590643450898cfa5bd5113831a547506cd545c335a409339d0c1e87ab"
OLD_PINS = {
    "evidence.json": "acac455c4587b4785e011cd0303fb750645c9431a4d9684c9614a52be9da00c9",
    "child.json": "dbec16017ad6ef610884eba9843ea28f3e28b802429ba0b7731d668680bcfa0a",
}
SOURCE_PINS = {
    "native_runtime_venv_v2.py": "2bb289d9d6fb1955c39af24e2e72aa06eace199f3a805bede94411c89829d2fc",
    "native_runtime_venv_v2.sh": "0ac94113aa36add1f0466b02515e5476c0f3ec06b3ddc68cc272fbb578f01043",
    "native_runtime_venv.py": "5b066acbf463a7de684be70f262e18af43f709a86d8464a9b7b80edbba80e5d3",
    "native_runtime_venv.sh": "1d42969a480f07c1a61de54eeb9f7481f3a862b9461d883dfda9f735b19245dd",
    "native_runtime_wheelhouse.py": v1.N_PIN,
    "offline_qwen_native.py": "0073ad55189f34c7881b745cc00d0524f506c4d170dff6ae87b7ac6cc5a20193",
    "local_semantic.py": "3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1",
    "native_lexical_cold.py": "7ed63bec7e7f358157e7b9fe168b435330caa203ab7eb40f6565b9a6be3b8023",
}
STATES = {
    "lexical": "not_requested",
    "saved_hybrid": "not_requested",
    "missing_4b": "model_unavailable_or_failed",
    "missing_runtime_06b": "insufficient_memory_or_unmeasured",
    "invalid_index": "retrieval_failed_non_llm_fallback",
}
FLAGS = dict(third_party_installed=False, dependency_closure_verified=False,
             import_abi_verified=False, model_inference=False, formal_offline_gate=False,
             formal_quality_gate=False, formal_performance_gate=False, freeze_allowed=False,
             private_test_accessed=False)

def require(ok, why):
    if not ok:
        raise ValueError(why)

def sha(p):
    return m.digest(p)

def hex64(x):
    return isinstance(x,str) and re.fullmatch(r"[0-9a-f]{64}",x) is not None

def strict_resources(r):
    return (isinstance(r,dict) and set(r)=={"cpu_percent","available_ram_bytes","disk_free_bytes"}
            and type(r["cpu_percent"]) in (float,int) and math.isfinite(r["cpu_percent"])
            and 0<=r["cpu_percent"]<=50 and type(r["available_ram_bytes"]) is int
            and r["available_ram_bytes"]>=3*GIB and type(r["disk_free_bytes"]) is int
            and r["disk_free_bytes"]>=GIB)

def pins():
    require(all(sha(OLD/k)==h for k,h in OLD_PINS.items()),"historical_evidence_changed")
    require(sha(OLD/"venv/bin/python")==PY_SHA,"old_interpreter_changed")
    actual={k:sha(ROOT/"tools"/k) for k in (*SOURCE_PINS,
            "native_runtime_venv_v3.py","native_runtime_venv_v3.sh",
            "lexical_latency.py","offline_slice_k_semantic.py","openvino_reference.py","bekko_reference.py")}
    require(all(actual[k]==h for k,h in SOURCE_PINS.items()),"historical_source_changed")
    m.verify_pins()
    require(sha(ROOT/".local-slice-n/native-lexical-cold-v3/evidence.json")==
            "8dc7546871ff2619da5cdefd84d335b566832a56b2116c1d498625de243a1979","N_evidence_changed")
    return actual

def validate_child(c, expected, source):
    fields=set(FLAGS)|{"bootstrap_verified","admission_sha256","source_sha256","namespace",
        "route_probe","wsl_resources","python_version","bootstrap_packages","interpreter_sha256",
        "system_pip_wheel_sha256","bootstrap_pip_check","corpus_rows","backup_sha256","checks",
        "originals_unchanged","external_llm_calls","new_exposures"}
    require(isinstance(c,dict) and set(c)==fields,"child_fields")
    require(all(c[k] is v for k,v in FLAGS.items()) and c["bootstrap_verified"] is True
            and c["originals_unchanged"] is True and c["bootstrap_pip_check"] is True,"child_flags")
    require(hex64(expected) and c["admission_sha256"]==expected and c["source_sha256"]==source,"receipt_binding")
    require(c["python_version"]==[3,12,3] and all(type(x) is int for x in c["python_version"])
            and c["bootstrap_packages"]==[["pip","24.0"]] and c["interpreter_sha256"]==PY_SHA
            and c["system_pip_wheel_sha256"]==PIP_SHA,"bootstrap_identity")
    net=c["namespace"];probe=c["route_probe"]
    require(isinstance(net,dict) and set(net)=={"parent_namespace","child_namespace","interfaces","ipv4_routes","ipv6_nonloopback_usable_routes"}
            and all(isinstance(net[k],str) and re.fullmatch(r"net:\[\d+\]",net[k]) for k in ("parent_namespace","child_namespace"))
            and net["parent_namespace"]!=net["child_namespace"] and net["interfaces"]==["lo"]
            and all(type(net[k]) is int and net[k]==0 for k in ("ipv4_routes","ipv6_nonloopback_usable_routes")),"namespace")
    require(isinstance(probe,dict) and set(probe)=={"ipv4","ipv6"}
            and all(type(x) is int and x in LINUX_ROUTE_ERRORS for x in probe.values()),"route_probe")
    require(strict_resources(c["wsl_resources"]),"wsl_resources")
    require(type(c["corpus_rows"]) is int and c["corpus_rows"]==15685 and hex64(c["backup_sha256"])
            and all(type(c[k]) is int and c[k]==0 for k in ("new_exposures","external_llm_calls")),"corpus_scope")
    checks=c["checks"]
    require(isinstance(checks,dict) and set(checks)==set(STATES),"checks")
    for name,r in checks.items():
        require(isinstance(r,dict) and set(r)=={"status","request_sha256","stdout_sha256","elapsed_s","resources","candidate_count"}
                and r["status"]==STATES[name] and hex64(r["request_sha256"]) and hex64(r["stdout_sha256"])
                and type(r["elapsed_s"]) in (float,int) and math.isfinite(r["elapsed_s"]) and 0<r["elapsed_s"]<=46
                and strict_resources(r["resources"]) and type(r["candidate_count"]) is int and 0<r["candidate_count"]<=26,"check_receipt")
    require(all(checks[n]["request_sha256"]==checks["lexical"]["request_sha256"]
                for n in ("missing_4b","missing_runtime_06b","invalid_index")),"fallback_request_changed")
    return c

def child(parent, expected):
    report=dict(FLAGS,bootstrap_verified=False,admission_sha256=expected)
    try:
        report["namespace"]=wh.namespace(parent)
        report["route_probe"]=m.route_probe()
        receipt=OUT/"admission.json"
        require(hex64(expected) and sha(receipt)==expected,"admission_digest")
        a=ls.strict_json(receipt.read_bytes())
        require(set(a)=={"host","disk_free_bytes","source_sha256"} and v1.admitted(a["host"],a["disk_free_bytes"]),"host_gate")
        source=pins()
        require(a["source_sha256"]==source,"source_changed")
        report["source_sha256"]=source
        require(sys.platform=="linux" and sys.version_info[:3]==(3,12,3) and os.uname().machine=="x86_64","target")
        require(os.confstr("CS_GNU_LIBC_VERSION")=="glibc 2.39","glibc")
        require(sha(Path("/usr/bin/python3.12"))==PY_SHA,"system_python_changed")
        wheel=Path("/usr/share/python-wheels/pip-24.0-py3-none-any.whl")
        require(wh.digest(wheel,1756974)==PIP_SHA,"system_pip_changed")
        report["system_pip_wheel_sha256"]=PIP_SHA
        # v1 samples OUT, whose historical path exists; new path is same filesystem.
        require(shutil.disk_usage(OUT).free>=GIB,"new_disk")
        report["wsl_resources"]=v1.wsl_resources()
        require(strict_resources(report["wsl_resources"]),"wsl_resource_refused")
        venv=OUT/"venv"
        venv.mkdir(mode=0o700)
        home=OUT/"home";home.mkdir(mode=0o700)
        temp=OUT/"tmp";temp.mkdir(mode=0o700)
        env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HOME":str(home),"TMPDIR":str(temp),
             "PYTHONDONTWRITEBYTECODE":"1","PYTHONNOUSERSITE":"1","PIP_CONFIG_FILE":"/dev/null"}
        def call(cmd, timeout):
            p=subprocess.run(cmd,cwd=ROOT,env=env,capture_output=True,timeout=timeout)
            require(p.returncode==0,"subprocess_refused")
            return p
        call(["/usr/bin/python3","-I","-m","venv","--copies",str(venv)],70)
        exe=venv/"bin/python"
        require(not exe.is_symlink() and sha(exe)==PY_SHA,"copied_interpreter_mismatch")
        probe="import sys,json,importlib.metadata as m,importlib.util as u; print(json.dumps(dict(prefix=sys.prefix,base=sys.base_prefix,version=list(sys.version_info[:3]),packages=sorted((d.metadata['Name'].lower(),d.version) for d in m.distributions()),missing=[n for n in ('psutil','torch','transformers','safetensors') if u.find_spec(n) is None])))"
        p=call([str(exe),"-I","-B","-c",probe],15)
        v=ls.strict_json(p.stdout)
        require(v["version"]==[3,12,3] and v["packages"]==[["pip","24.0"]]
                and v["missing"]==["psutil","torch","transformers","safetensors"]
                and Path(v["prefix"]).resolve()==venv.resolve()
                and Path(v["base"]).resolve()!=venv.resolve(),"bootstrap_probe")
        call([str(exe),"-I","-B","-m","pip","--isolated","--disable-pip-version-check","check"],15)
        report.update(bootstrap_pip_check=True,python_version=v["version"],
                      bootstrap_packages=v["packages"],interpreter_sha256=sha(exe))
        require(not ls.model_path("4b").exists() and ls.model_path("0.6b").is_dir(),"model_fixture_changed")
        q=ls.read_local_json(m.QUERY)[0]
        require(q in ls.read_local_json(m.EXPOSURE),"unexposed_query")
        db=OUT/"fixture.sqlite"
        report["corpus_rows"]=snapshot(ROOT/m.DB,db)
        report["backup_sha256"]=sha(db)
        base=[str(exe),"-B","-s",str(ROOT/"tools/local_semantic.py"),"run","--native-elf",m.ELF,
              "--native-elf-sha256",m.ELF_SHA,"--db",str(db),"--query",q]
        checks={}
        import time
        for name,args in (
            ("lexical",["--model","none"]),
            ("saved_hybrid",["--model","none","--index",INDEX,"--query-embedding",VECTOR]),
            ("missing_4b",["--model","4b"]),
            ("missing_runtime_06b",["--model","0.6b"]),
            ("invalid_index",["--model","4b","--index",str(OUT/"missing.sqlite"),"--query-embedding",VECTOR])):
            resource=v1.wsl_resources()
            require(strict_resources(resource),"wsl_trial_refused")
            start=time.perf_counter()
            p=call(base+args,45)
            elapsed=time.perf_counter()-start
            value=ls.strict_json(p.stdout)
            request=ls.validate_worker_request(value)
            result=value["result"]
            require(request["query"]==q and request["hints"]==[] and result["approval_status"]=="unapproved"
                    and result["semantic_status"]==result["syntax_status"]==result["place_status"]=="unknown"
                    and value["runner"]["status"]==STATES[name],"CLI_result_contract")
            require(name!="saved_hybrid" or (value["index_status"]=="validated_index" and value["embedding_runner"]["status"]=="precomputed"),"saved_hybrid_not_validated")
            require(name!="missing_runtime_06b" or value.get("memory_admission")=={"admitted":False,"scope":"memory_observation_unavailable"},"missing_runtime_not_proven")
            checks[name]=dict(status=value["runner"]["status"],request_sha256=value["request_sha256"],
                stdout_sha256=hashlib.sha256(p.stdout).hexdigest(),elapsed_s=elapsed,resources=resource,
                candidate_count=len(request["existing"]))
            report["checks"]=checks
        require(source==pins() and sha(receipt)==expected and sha(db)==report["backup_sha256"]
                and sha(exe)==PY_SHA and wh.digest(wheel,1756974)==PIP_SHA,"post_pins_changed")
        report.update(originals_unchanged=True,external_llm_calls=0,new_exposures=0,bootstrap_verified=True)
        validate_child(report,expected,source)
    except (ValueError,OSError,KeyError,TypeError,StopIteration,subprocess.SubprocessError) as e:
        report["bootstrap_verified"]=False
        report["failure"]=str(e) if type(e) is ValueError and str(e).isascii() and len(str(e))<120 else type(e).__name__
    v1.write_new(OUT/"child.json",report)
    print(json.dumps(report,sort_keys=True,allow_nan=False))
    return 0 if report["bootstrap_verified"] else 2

def host():
    from openvino_reference import resource_gate
    OUT.mkdir(parents=True,exist_ok=False)
    report=dict(FLAGS,bootstrap_verified=False)
    try:
        g=resource_gate();disk=shutil.disk_usage(ROOT).free
        report.update(host=g,disk_free_bytes=disk)
        require(v1.admitted(g,disk),"host_resource_refused")
        source=pins()
        expected=v1.write_new(OUT/"admission.json",dict(host=g,disk_free_bytes=disk,source_sha256=source))
        report.update(source_sha256=source,admission_sha256=expected)
        p=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash",
            "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_venv_v3.sh",expected],capture_output=True,timeout=345)
        report["child_exit_code"]=p.returncode
        c=ls.strict_json(p.stdout)
        receipt=OUT/"child.json"
        require(c==ls.strict_json(receipt.read_bytes()),"child_receipt_mismatch")
        report.update(child=c,child_sha256=sha(receipt))
        require(p.returncode==0,"child_refused")
        validate_child(c,expected,source)
        require(source==pins() and sha(OUT/"admission.json")==expected
                and sha(OUT/"venv/bin/python")==PY_SHA and sha(OUT/"fixture.sqlite")==c["backup_sha256"],"host_post_pins")
        report["bootstrap_verified"]=True
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        report["failure"]=str(e) if type(e) is ValueError and str(e).isascii() and len(str(e))<120 else type(e).__name__
    h=v1.write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(report,evidence_sha256=h),sort_keys=True,allow_nan=False))
    return 0 if report["bootstrap_verified"] else 2

class Tests(unittest.TestCase):
    def test_receipt(self):
        import copy
        h="a"*64;source={"runner":h}
        r=dict(cpu_percent=20,available_ram_bytes=3*GIB,disk_free_bytes=GIB)
        c=dict(FLAGS,bootstrap_verified=True,admission_sha256=h,source_sha256=source,
            namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0),
            route_probe=dict(ipv4=101,ipv6=99),wsl_resources=r,
            python_version=[3,12,3],bootstrap_packages=[["pip","24.0"]],interpreter_sha256=PY_SHA,
            system_pip_wheel_sha256=PIP_SHA,bootstrap_pip_check=True,corpus_rows=15685,backup_sha256=h,
            checks={n:dict(status=s,request_sha256=h,stdout_sha256=h,elapsed_s=1,resources=r,candidate_count=12) for n,s in STATES.items()},
            originals_unchanged=True,external_llm_calls=0,new_exposures=0)
        self.assertEqual(validate_child(c,h,source),c)
        for changes in (dict(admission_sha256="b"*64),dict(source_sha256={}),dict(bootstrap_packages=[]),
                        dict(interpreter_sha256=h),dict(bootstrap_pip_check=1),dict(wsl_resources={}),
                        dict(corpus_rows=True),dict(checks={}),dict(new_exposures=False)):
            with self.assertRaises(ValueError):
                validate_child(dict(c,**changes),h,source)
        for key,value in (("ipv4_routes",False),("child_namespace","random"),("child_namespace","net:[1]")):
            bad=copy.deepcopy(c);bad["namespace"][key]=value
            with self.assertRaises(ValueError):validate_child(bad,h,source)
        for bad_code in (False,0,10051,10065,10049):
            bad=copy.deepcopy(c);bad["route_probe"]["ipv4"]=bad_code
            with self.assertRaises(ValueError):validate_child(bad,h,source)
        bad=copy.deepcopy(c);bad["checks"]["missing_4b"]["request_sha256"]="b"*64
        with self.assertRaises(ValueError):validate_child(bad,h,source)
        with self.assertRaises(ValueError):validate_child({"bootstrap_verified":True},h,source)

def audit_v2():
    """Revalidate saved child receipt, not a rerun or a replacement of v2 failure."""
    AUDIT.mkdir(parents=True,exist_ok=False)
    report=dict(FLAGS,receipt_verified=False,new_execution=False,historical_host_success=False)
    try:
        import native_runtime_venv_v2 as old
        require(all(sha(V2/k)==h for k,h in V2_PINS.items()),"v2_receipt_pin")
        source=old.pins()
        a=ls.strict_json((V2/"admission.json").read_bytes())
        h=ls.strict_json((V2/"evidence.json").read_bytes())
        c=ls.strict_json((V2/"child.json").read_bytes())
        require(set(a)=={"host","disk_free_bytes","source_sha256"} and a["source_sha256"]==source
                and v1.admitted(a["host"],a["disk_free_bytes"]),"v2_admission")
        require(h["bootstrap_verified"] is False and h["failure"]=="route_probe"
                and type(h["child_exit_code"]) is int and h["child_exit_code"]==0
                and h["child"]==c and h["child_sha256"]==V2_PINS["child.json"]
                and h["admission_sha256"]==V2_PINS["admission.json"] and h["source_sha256"]==source
                and h["host"]==a["host"] and h["disk_free_bytes"]==a["disk_free_bytes"],"v2_host_scope")
        validate_child(c,V2_PINS["admission.json"],source)
        require(sha(V2/"venv/bin/python")==PY_SHA and sha(V2/"fixture.sqlite")==c["backup_sha256"],"v2_post_pins")
        require(all(sha(V2/k)==x for k,x in V2_PINS.items()) and old.pins()==source,"v2_originals_changed")
        report.update(receipt_verified=True,source_sha256=source,receipt_pins=V2_PINS,
                      checks=c["checks"],route_probe=c["route_probe"],namespace=c["namespace"],
                      corpus_rows=c["corpus_rows"],originals_unchanged=True,
                      validator_sha256=sha(Path(__file__)),historical_failure="route_probe")
    except (ValueError,OSError,KeyError,TypeError) as exc:
        report["failure"]=str(exc) if type(exc) is ValueError else type(exc).__name__
    digest=v1.write_new(AUDIT/"evidence.json",report)
    print(json.dumps(dict(report,evidence_sha256=digest),sort_keys=True,allow_nan=False))
    return 0 if report["receipt_verified"] else 2

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true")
    g.add_argument("--run",action="store_true")
    g.add_argument("--audit-v2",action="store_true")
    g.add_argument("--native-child",nargs=2)
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.audit_v2:
        return audit_v2()
    if a.native_child:
        require(sys.platform=="linux","Linux only")
        return child(*a.native_child)
    require(os.name=="nt","Windows host required")
    return host()

if __name__=="__main__":
    sys.exit(main())

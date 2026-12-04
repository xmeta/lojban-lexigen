"""One-shot native WSL Qwen 0.6B reference; no acquisition or conversion."""
import argparse
import errno
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
import unittest
import local_semantic as ls
from offline_slice_k_semantic import PINS as K_PINS, ELF, ELF_SHA, DB, QUERY, EXPOSURE, digest

ROOT=ls.ROOT
OUT=".local-slice-m/qwen-native-v2"
PINS={**K_PINS,
      ".local-slice-j/source-sha256.txt":"797d9ebcdcf1da80c92790831629cad82e76447a9f13d2150c355b92c9b2f6ed",
      "tools/local_semantic.py":"3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1",
      "tools/bekko_reference.py":"8b75aec7c32e9a0ea66aa672708f6bcf6b0e773a1b7690efb7765379c492b081",
      ".local-slice-e/semantic-1.7b.json":"e6d5bcc1532783a3f10d5bee3274159a01a6efd090e80fcb6cd0fa47b9d7bcb9",
      ".local-slice-h/lexical-latency.json":"470fe67d8bd7409e78f68b1603ac6c70e6ee7c55419e0f0ffda38add2dd4ad43",
      ".local-slice-k/semantic-v1/evidence.json":"14cd25c7676836a0991684bc3d564fda53ae5230d44a4de7653ef92fda7b0096"}
MIN_RAM=max(3*1024**3,ls.memory_admission("0.6b",0)["estimated_required_bytes"])

def require(ok,reason):
    if not ok:raise ValueError(reason)

def admission(r,disk):
    gpu=r.get("gpu_observation")
    return (r.get("admitted") is True and r["cpu_percent"]<=50
            and r["available_ram_bytes"]>=MIN_RAM and disk>=1024**3
            and isinstance(gpu,list) and bool(gpu)
            and all(type(x.get("total_mib")) is int and type(x.get("used_mib")) is int
                    and type(x.get("utilization_percent")) is int
                    and 0<=x["used_mib"]<x["total_mib"] and 0<=x["utilization_percent"]<=100 for x in gpu))

def verify_pins():
    require(all(digest(ROOT/k)==v for k,v in PINS.items()),"input_pin_mismatch")
    for line in (ROOT/".local-slice-j/source-sha256.txt").read_text().splitlines():
        h,name=line.split(None,1)
        require(digest(ROOT/name)==h,"J_source_pin_mismatch")

def namespace(parent):
    net=os.readlink("/proc/self/ns/net")
    interfaces=sorted(n for _,n in socket.if_nameindex())
    v4=[x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")]
    # Linux can expose unreachable default routes even in an empty namespace.
    # Require no usable IPv6 route on any interface.
    v6=[x.split() for x in Path("/proc/net/ipv6_route").read_text().splitlines() if x.strip()]
    usable=[x for x in v6 if not int(x[8],16)&0x200 and x[-1]!="lo"]
    require(net!=parent and parent.startswith("net:[") and interfaces==["lo"] and not v4 and not usable,"namespace_not_isolated")
    return dict(parent_namespace=parent,child_namespace=net,interfaces=interfaces,ipv4_routes=len(v4),
                ipv6_nonloopback_usable_routes=len(usable))

def route_probe():
    # Documentation-only numeric destinations; called only AFTER namespace()
    # verifies there is no external interface or route. No DNS or HTTP.
    results={}
    for name,family,address in (("ipv4",socket.AF_INET,("192.0.2.1",443)),
                                ("ipv6",socket.AF_INET6,("2001:db8::1",443,0,0))):
        with socket.socket(family,socket.SOCK_STREAM) as s:
            s.settimeout(1)
            result=s.connect_ex(address)
        require(result in (errno.ENETUNREACH,errno.EHOSTUNREACH,errno.EADDRNOTAVAIL),"route_probe_failed")
        results[name]=result
    return results

def validated(value,manifest):
    try:
        ls.validate_worker_request(value)
        r=value["result"];m=value["runner"]
        if r["model_status"]!="untrusted_decision_validated" or r["approval_status"]!="unapproved":return False
        ls.validate_worker_metrics(m,"0.6b","choice-detail")
        return (m["artifact_manifest"]==manifest and r.get("semantic_status")=="unknown"
                and r.get("syntax_status")=="unknown" and r.get("place_status")=="unknown")
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError):return False

def child_success(child):
    """A boolean from the subprocess is insufficient for success credit."""
    try:
        m=child["stages_resources"]
        ls.validate_worker_metrics(m,"0.6b","choice-detail")
        return (child["new_model_inference"] is True and child["launch_attempted"] is True
                and child["pins_unchanged"] is True and child["approval"] is False
                and child["formal_offline_gate"] is False and child["formal_quality_gate"] is False
                and "failure" not in child and type(child["exit_code"]) is int and child["exit_code"]==0
                and child["parent_namespace"].startswith("net:[") and child["child_namespace"].startswith("net:[")
                and child["parent_namespace"]!=child["child_namespace"] and child["interfaces"]==["lo"]
                and type(child["ipv4_routes"]) is int and child["ipv4_routes"]==0
                and type(child["ipv6_nonloopback_usable_routes"]) is int and child["ipv6_nonloopback_usable_routes"]==0
                and set(child["route_probe"])=={"ipv4","ipv6"}
                and all(type(v) is int and v in (errno.ENETUNREACH,errno.EHOSTUNREACH,errno.EADDRNOTAVAIL) for v in child["route_probe"].values())
                and child["model_status"]=="untrusted_decision_validated" and child["runner_status"]=="unvalidated_model_output"
                and isinstance(child["request_sha256"],str) and len(child["request_sha256"])==64
                and all(c in "0123456789abcdef" for c in child["request_sha256"])
                and child["artifact_manifest"]==m["artifact_manifest"]
                and child["wsl_available_bytes"]>=MIN_RAM and child["wsl_disk_free_bytes"]>=1024**3
                and child["missing_dependencies"]==[])
    except (ValueError,KeyError,TypeError,AttributeError,OverflowError):return False

def native(parent):
    report=dict(new_model_inference=False,launch_attempted=False,formal_offline_gate=False,formal_quality_gate=False,approval=False)
    try:
        report.update(namespace(parent))
        report["route_probe"]=route_probe()
        ram=int(next(x.split()[1] for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:")))*1024
        report.update(wsl_available_bytes=ram,wsl_disk_free_bytes=shutil.disk_usage(ROOT).free)
        require(ram>=MIN_RAM,"wsl_memory_refused")
        require(report["wsl_disk_free_bytes"]>=1024**3,"wsl_disk_refused")
        # find_spec checks availability without importing the model runtimes.
        missing=[x for x in ("torch","transformers","psutil","safetensors") if importlib.util.find_spec(x) is None]
        report["missing_dependencies"]=missing
        require(not missing,"native_dependencies_missing")
        verify_pins()
        deps=subprocess.run(["ldd",str(ROOT/ELF)],capture_output=True,timeout=10)
        require(deps.returncode==0 and b"not found" not in deps.stdout,"native_elf_dependencies_missing")
        manifest=ls.verified_files("0.6b")
        report["artifact_manifest"]=manifest
        q=json.loads((ROOT/QUERY).read_bytes())[0]
        require(q in json.loads((ROOT/EXPOSURE).read_bytes()),"unexposed_query")
        require(not ls.model_path("4b").exists(),"prior_missing_model_changed")
        report["launch_attempted"]=True
        # Linux timeout controls the whole subprocess group, including worker.
        # Internal worker deadline leaves room for baseline and validation.
        cmd=["timeout","--kill-after=5","235",sys.executable,"-B",str(ROOT/"tools/local_semantic.py"),
             "run","--native-elf",ELF,"--native-elf-sha256",ELF_SHA,"--db",DB,
             "--query",q,"--model","0.6b","--format","choice-detail","--timeout","180"]
        t=time.perf_counter()
        try:
            proc=subprocess.run(cmd,capture_output=True,cwd=ROOT,timeout=245)
        finally:
            verify_pins()
            require(ls.verified_files("0.6b")==manifest,"model_changed")
            report["pins_unchanged"]=True
        report.update(exit_code=proc.returncode,elapsed_s=time.perf_counter()-t,
                      stdout_sha256=hashlib.sha256(proc.stdout).hexdigest(),stderr_sha256=hashlib.sha256(proc.stderr).hexdigest())
        require(proc.returncode==0,"native_run_failed")
        v=ls.strict_json(proc.stdout)
        ls.validate_worker_request(v)
        require(v["request"]["query"]==q and v["request"]["hints"]==[],"request_changed")
        report.update(request_sha256=v["request_sha256"],model_status=v["result"]["model_status"],
                      runner_status=v["runner"]["status"])
        require(validated(v,manifest),"no_validated_model_result")
        report["stages_resources"]=v["runner"]
        report["new_model_inference"]=True
    except (ValueError,OSError,KeyError,TypeError,StopIteration,subprocess.SubprocessError) as e:
        report["failure"]=str(e) if type(e) is ValueError and str(e) in {
            "wsl_memory_refused","wsl_disk_refused","native_dependencies_missing","native_elf_dependencies_missing",
            "input_pin_mismatch","J_source_pin_mismatch","namespace_not_isolated","unexposed_query","prior_missing_model_changed",
            "model_changed","native_run_failed","request_changed","no_validated_model_result","route_probe_failed"} else type(e).__name__
    return report

def host():
    from openvino_reference import resource_gate
    out=ROOT/OUT
    out.mkdir(parents=True,exist_ok=False)
    report=dict(new_model_inference=False,native_child_launched=False,formal_offline_gate=False,formal_quality_gate=False,approval=False,
                minimum_ram_bytes=MIN_RAM,new_exposures=0,private_test_accessed=False)
    try:
        gate=resource_gate();disk=shutil.disk_usage(ROOT).free
        report.update(host_resources=gate,host_disk_free_bytes=disk)
        require(admission(gate,disk),"host_resource_refused")
        verify_pins()
        report["input_pins_verified"]=True
        shell_sha=digest(ROOT/"tools/offline_qwen_native.sh")
        runner_sha=digest(ROOT/"tools/offline_qwen_native.py")
        report.update(native_shell_sha256=shell_sha,native_runner_sha256=runner_sha,native_child_launched=True)
        # Fixed script in a fresh Linux user/network namespace. No shell data
        # from the query or model enters this command.
        proc=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash",
            "/mnt/d/Codex/lojban-lexigen/tools/offline_qwen_native.sh"],
            cwd=ROOT,capture_output=True,timeout=375)
        report["native_exit_code"]=proc.returncode
        require(proc.returncode==0,"native_namespace_or_runner_failed")
        child=ls.strict_json(proc.stdout)
        report["native"]=child
        verify_pins();report["input_pins_unchanged"]=True
        require(digest(ROOT/"tools/offline_qwen_native.sh")==shell_sha and digest(ROOT/"tools/offline_qwen_native.py")==runner_sha,"native_source_changed")
        if child.get("new_model_inference") is True:
            require(child_success(child),"native_result_contract_failed")
            report["new_model_inference"]=True
        else:
            report["failure"]="native_result_not_validated"
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e:
        report["failure"]=str(e) if type(e) is ValueError and str(e) in {"host_resource_refused","native_namespace_or_runner_failed","input_pin_mismatch","J_source_pin_mismatch","native_source_changed","native_result_contract_failed"} else type(e).__name__
    raw=(json.dumps(report,sort_keys=True,allow_nan=False)+"\n").encode()
    with (out/"evidence.json").open("xb") as f:f.write(raw)
    print(json.dumps(dict(report,evidence_sha256=hashlib.sha256(raw).hexdigest()),sort_keys=True))
    return 0 if report["new_model_inference"] else 2

class Tests(unittest.TestCase):
    def test_admission(self):
        r=dict(admitted=True,cpu_percent=50,available_ram_bytes=MIN_RAM,gpu_observation=[dict(total_mib=8192,used_mib=1,utilization_percent=0)])
        self.assertTrue(admission(r,1024**3))
        for changes in (dict(cpu_percent=50.1),dict(available_ram_bytes=MIN_RAM-1),dict(gpu_observation=None)):
            self.assertFalse(admission(dict(r,**changes),1024**3))
        self.assertFalse(admission(r,1024**3-1))
    def test_false_success(self):
        self.assertFalse(validated({},{}))
        self.assertFalse(validated(dict(result=dict(model_status="untrusted_decision_validated",approval_status="unapproved")),{}))
        self.assertFalse(child_success(dict(new_model_inference=True)))

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true")
    g.add_argument("--run",action="store_true")
    g.add_argument("--native-child")
    a=p.parse_args()
    if a.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.native_child:
        if sys.platform!="linux":sys.exit(1)
        print(json.dumps(native(a.native_child),sort_keys=True));sys.exit(0)
    if os.name!="nt":sys.exit(1)
    sys.exit(host())

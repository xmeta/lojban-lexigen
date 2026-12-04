"""Isolated, bounded CPython bootstrap; no third-party wheel installation."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import unittest

import native_runtime_wheelhouse as wh

ROOT = wh.ROOT.parent
OUT = ROOT / ".local-slice-o" / "venv-bootstrap-v1"
GIB = 1024**3
N_PIN = "33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e"

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def source_pins():
    p = {name: sha(ROOT / "tools" / name) for name in (
        "native_runtime_venv.py", "native_runtime_venv.sh", "native_runtime_wheelhouse.py")}
    require(p["native_runtime_wheelhouse.py"] == N_PIN, "N_source_changed")
    return p

def admitted(g, disk):
    cpu, ram, gpu = g.get("cpu_percent"), g.get("available_ram_bytes"), g.get("gpu_observation")
    return (g.get("admitted") is True and type(cpu) in (int, float)
            and math.isfinite(cpu) and 0 <= cpu <= 50
            and type(ram) is int and ram >= 3*GIB
            and type(disk) is int and disk >= GIB
            and isinstance(gpu, list) and bool(gpu)
            and all(isinstance(x, dict) and all(type(x.get(k)) is int for k in
                ("total_mib", "used_mib", "utilization_percent"))
                and 0 <= x["used_mib"] < x["total_mib"]
                and 0 <= x["utilization_percent"] <= 100 for x in gpu))

def write_new(p, value):
    raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()
    with p.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return hashlib.sha256(raw).hexdigest()

def cpu_sample():
    fields = Path("/proc/stat").read_text().splitlines()[0].split()
    require(fields[0] == "cpu" and len(fields) >= 9, "cpu_unavailable")
    v = list(map(int, fields[1:9]))
    return sum(v), v[3] + v[4]

def wsl_resources():
    a, b = cpu_sample()
    time.sleep(0.5)
    c, d = cpu_sample()
    require(c > a and 0 <= d-b <= c-a, "cpu_unavailable")
    ram = int(next(x.split()[1] for x in Path("/proc/meminfo").read_text().splitlines()
                   if x.startswith("MemAvailable:"))) * 1024
    return dict(cpu_percent=100*(1-(d-b)/(c-a)), available_ram_bytes=ram,
                disk_free_bytes=shutil.disk_usage(OUT).free)

def child(parent, expected):
    report = dict(bootstrap_verified=False, third_party_installed=False,
                  dependency_closure_verified=False, import_abi_verified=False,
                  model_inference=False, formal_offline_gate=False,
                  formal_quality_gate=False, formal_performance_gate=False)
    try:
        report.update(wh.namespace(parent))
        raw = (OUT / "admission.json").read_bytes()
        require(hashlib.sha256(raw).hexdigest() == expected, "admission_digest_mismatch")
        receipt = json.loads(raw, object_pairs_hook=wh.unique, parse_constant=wh.no_constant)
        require(admitted(receipt["host"], receipt["disk_free_bytes"]), "host_resource_refused")
        require(receipt["source_sha256"] == source_pins(), "source_changed")
        require(sys.platform == "linux" and sys.version_info[:2] == (3, 12)
                and os.uname().machine == "x86_64", "wrong_runtime")
        r = wsl_resources()
        report["wsl_resources"] = r
        require(r["cpu_percent"] <= 50 and r["available_ram_bytes"] >= 3*GIB
                and r["disk_free_bytes"] >= GIB, "wsl_resource_refused")
        venv = OUT / "venv"
        require(not venv.exists() and not venv.is_symlink(), "venv_exists")
        venv.mkdir(mode=0o700)
        # Bootstrap only, with system-bundled ensurepip. No external wheels.
        cmd = ["/usr/bin/python3", "-I", "-m", "venv", "--copies", str(venv)]
        p = subprocess.run(cmd, capture_output=True, timeout=70)
        report["venv_exit_code"] = p.returncode
        report["venv_stdout_sha256"] = hashlib.sha256(p.stdout).hexdigest()
        report["venv_stderr_sha256"] = hashlib.sha256(p.stderr).hexdigest()
        require(p.returncode == 0, "venv_creation_failed")
        exe = venv / "bin" / "python"
        require(exe.is_file() and not exe.is_symlink(), "interpreter_not_copy")
        probe = "import sys,json,importlib.metadata as m; print(json.dumps(dict(prefix=sys.prefix,base=sys.base_prefix,version=list(sys.version_info[:3]),packages=sorted((d.metadata['Name'].lower(),d.version) for d in m.distributions()))))"
        p = subprocess.run([str(exe), "-I", "-c", probe], capture_output=True, timeout=10, check=True)
        value = json.loads(p.stdout, object_pairs_hook=wh.unique)
        require(Path(value["prefix"]).resolve() == venv.resolve()
                and Path(value["base"]).resolve() != venv.resolve()
                and value["version"][:2] == [3,12], "venv_prefix_mismatch")
        require(len(value["packages"]) == 1 and value["packages"][0][0] == "pip",
                "unexpected_bootstrap_packages")
        p = subprocess.run([str(exe), "-I", "-m", "pip", "--isolated",
                            "--disable-pip-version-check", "check"],
                           capture_output=True, timeout=15)
        require(p.returncode == 0, "bootstrap_pip_check_failed")
        require(receipt["source_sha256"] == source_pins(), "source_changed")
        require(sha(OUT / "admission.json") == expected, "admission_changed")
        report.update(bootstrap_verified=True, python_version=value["version"],
                      bootstrap_packages=value["packages"], interpreter_sha256=sha(exe),
                      bootstrap_pip_check=True, source_sha256=source_pins())
    except (OSError, ValueError, KeyError, TypeError, StopIteration, subprocess.SubprocessError) as e:
        report["failure"] = str(e) if type(e) is ValueError else type(e).__name__
    write_new(OUT / "child.json", report)
    return report

def host():
    from openvino_reference import resource_gate
    OUT.mkdir(parents=True, exist_ok=False)
    report = dict(bootstrap_verified=False, third_party_installed=False, model_inference=False,
                  dependency_closure_verified=False, import_abi_verified=False,
                  formal_offline_gate=False, formal_quality_gate=False, formal_performance_gate=False)
    try:
        g = resource_gate()
        disk = shutil.disk_usage(ROOT).free
        report.update(host=g, disk_free_bytes=disk, source_sha256=source_pins())
        require(admitted(g, disk), "host_resource_refused")
        expected = write_new(OUT / "admission.json", dict(host=g, disk_free_bytes=disk,
                                                        source_sha256=source_pins()))
        p = subprocess.run(["wsl.exe", "-d", "Ubuntu", "--", "bash",
            "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_venv.sh", expected],
            capture_output=True, timeout=150)
        report["child_exit_code"] = p.returncode
        require(p.returncode == 0, "native_bootstrap_failed")
        c = json.loads(p.stdout, object_pairs_hook=wh.unique, parse_constant=wh.no_constant)
        require(c == json.loads((OUT / "child.json").read_bytes()), "child_receipt_mismatch")
        require(report["source_sha256"] == source_pins(), "source_changed")
        report["child"] = c
        report["child_sha256"] = sha(OUT / "child.json")
        report["bootstrap_verified"] = (c.get("bootstrap_verified") is True
            and c.get("bootstrap_pip_check") is True and c.get("third_party_installed") is False
            and c.get("interfaces") == ["lo"] and c.get("parent_namespace") != c.get("child_namespace")
            and c.get("ipv4_routes") == c.get("ipv6_nonloopback_usable_routes") == 0)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as e:
        report["failure"] = str(e) if type(e) is ValueError else type(e).__name__
    h = write_new(OUT / "evidence.json", report)
    print(json.dumps(dict(report, evidence_sha256=h), sort_keys=True))
    return 0 if report["bootstrap_verified"] else 2

class Tests(unittest.TestCase):
    def test_admission(self):
        g = dict(admitted=True, cpu_percent=50, available_ram_bytes=3*GIB,
                 gpu_observation=[dict(total_mib=8192, used_mib=1, utilization_percent=0)])
        self.assertTrue(admitted(g, GIB))
        for bad in (dict(cpu_percent=True), dict(cpu_percent=float("nan")),
                    dict(cpu_percent=50.01), dict(available_ram_bytes=3*GIB-1),
                    dict(gpu_observation=[]), dict(gpu_observation=[{}])):
            self.assertFalse(admitted(dict(g, **bad), GIB))
        self.assertFalse(admitted(g, GIB-1))

def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test", action="store_true")
    g.add_argument("--run", action="store_true")
    g.add_argument("--native-child", nargs=2)
    a = p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.native_child:
        require(sys.platform == "linux", "linux_only")
        print(json.dumps(child(*a.native_child), sort_keys=True))
        return 0
    require(os.name == "nt", "windows_host_only")
    return host()

if __name__ == "__main__":
    sys.exit(main())

"""R: explicit one-shot, isolated offline Q product build (not a test run).

Only the externally pinned 17-file current Q source set in the current public
checkout is copied into an exclusive R staging tree and compiled. The
historical J build-source snapshot, manifest and ELF remain separately pinned;
the old Q staging tree is not overwritten or reused. A bounded private copy
of the existing J Cargo registry is used, never J's writable Cargo home/target.
Missing cache/toolchain, resource or namespace failures are terminal; no fetch,
retry, installation, model/data access, or formal quality/performance credit.
The resource thresholds are admission snapshots, not hard process quotas.
The namespace isolates native network routes, not every WSL interop facility.
The toolchain and cached dependencies are locally available inputs, not an
independently authenticated supply-chain closure. CI handles tests/lints.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parent.parent
J = ROOT / ".local-slice-j"
OUT = ROOT / ".local-slice-r" / "native-product-build-v1"
Q_MANIFEST = "tools/native_product_q_source.sha256"
Q_SHA = "10adc07c7fc833ef757f01d0a98fac9dee23d6bc2c4da1506401e41226931d72"
J_SHA = "797d9ebcdcf1da80c92790831629cad82e76447a9f13d2150c355b92c9b2f6ed"
J_ELF = "5c1eeef62c269720e6e63c31af7d8c7792dbd802925ed938645c2cd0c3f19726"
J_NAMES = {"Cargo.toml", "Cargo.lock", "tests/cli.rs"} | {"src/"+x+".rs" for x in (
    "context_search", "dev_retrieval", "eval", "lib", "main", "model_retrieval", "morph", "retrieval", "semantic", "semantic_detail", "sqlite_vectors", "store")}
Q_NAMES = J_NAMES | {"src/embedding_pool.rs", "tests/resident_lookup.rs"}
GIB = 1024**3
MIN_DISK = 4*GIB  # J's 3 GiB floor + at most 1 GiB registry copy
MAX_CACHE = GIB
MAX_FILES = 50000
MAX_SOURCE = 2**20
HEX = re.compile(r"[0-9a-f]{64}")
NET = re.compile(r"net:\[\d+\]")


def require(ok, code):
    if not ok: raise ValueError(code)


def checked(path, directory=False):
    s = path.lstat()
    require(not (getattr(s,"st_file_attributes",0) & 0x400)
            and (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1), "unsafe_path_type")
    require(path.resolve() == path.absolute(), "path_alias")
    return s


def safe_under(base, rel, directory=False):
    require(isinstance(rel,str) and re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",rel)
            and all(x not in (".","..") for x in rel.split("/")), "unsafe_relative_path")
    checked(base,True)
    p=base
    for i,name in enumerate(rel.split("/")):
        p=p/name; checked(p, directory or i<len(rel.split("/"))-1)
    return p


def digest(path, cap, capture=False):
    s=checked(path); require(0 <= s.st_size <= cap,"file_size_limit")
    # Windows lstat can return a cached creation time differing from fstat
    # after a newly created file is opened. File ID, size and mtime still bind
    # the handle, and both platforms require the pinned content digest.
    identity=lambda t:(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns)+( () if os.name=="nt" else (t.st_ctime_ns,) )
    h=hashlib.sha256(); raw=bytearray(); remaining=s.st_size
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)),"rb") as f:
        require(identity(os.fstat(f.fileno()))==identity(s),"file_changed")
        while remaining:
            b=f.read(min(remaining,2**20)); require(bool(b),"short_read")
            h.update(b); remaining-=len(b)
            if capture: raw.extend(b)
        require(not f.read(1) and identity(os.fstat(f.fileno()))==identity(s),"file_changed")
    require(identity(checked(path))==identity(s),"file_changed")
    return (h.hexdigest(),bytes(raw)) if capture else h.hexdigest()


def manifest(path, expected, names):
    h,raw=digest(path,8192,True); require(h==expected,"manifest_pin")
    result={}
    for line in raw.decode("ascii").splitlines():
        m=re.fullmatch(r"([a-f0-9]{64})  (.+)",line)
        require(m is not None,"manifest_format")
        h,name=m.groups(); require(name in names and name not in result,"manifest_census")
        result[name]=h
    require(set(result)==names,"manifest_census")
    return result


def verify_tree(base, pins, exact=True):
    checked(base,True)
    if exact:
        require({p.name for p in base.iterdir()}=={"Cargo.toml","Cargo.lock","src","tests"},"source_root_census")
        for folder in ("src","tests"):
            d=safe_under(base,folder,True)
            require({folder+"/"+p.name for p in d.iterdir()}=={n for n in pins if n.startswith(folder+"/")},"source_file_census")
    for name,h in pins.items(): require(digest(safe_under(base,name),MAX_SOURCE)==h,"source_pin_mismatch")


def historical_j_pins():
    j=manifest(safe_under(J,"source-sha256.txt"),J_SHA,J_NAMES)
    verify_tree(safe_under(J,"build-source",True),j)
    require(digest(safe_under(J,"linux-target/debug/lexigen"),512*2**20)==J_ELF,"historical_elf_pin")
    return j


def pins():
    q=manifest(safe_under(ROOT,Q_MANIFEST),Q_SHA,Q_NAMES)
    verify_tree(ROOT,q,False)
    historical_j_pins()
    return q


def runner_pins():
    return {n:digest(safe_under(ROOT,"tools/"+n),MAX_SOURCE) for n in ("native_product_build.py","native_product_build.sh")}


def write_new(path,value):
    raw=(json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode()
    with path.open("xb") as f: f.write(raw); f.flush(); os.fsync(f.fileno())
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result={}
    for k,v in pairs:
        require(k not in result,"duplicate_json_key"); result[k]=v
    return result


def read_json(path,sha=None):
    h,raw=digest(path,65536,True)
    require(sha is None or h==sha,"receipt_pin")
    def reject(_): raise ValueError("nonfinite_json")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=reject)


def resources_ok(r,host=False,disk_min=MIN_DISK):
    fields={"cpu_percent","available_ram_bytes","disk_free_bytes"}|({"gpu"} if host else set())
    return (isinstance(r,dict) and set(r)==fields and type(r["cpu_percent"]) in (int,float)
            and 0<=r["cpu_percent"]<=50 and type(r["available_ram_bytes"]) is int and r["available_ram_bytes"]>=3*GIB
            and type(r["disk_free_bytes"]) is int and r["disk_free_bytes"]>=disk_min
            and (not host or isinstance(r["gpu"],list) and bool(r["gpu"]) and all(isinstance(x,dict) and set(x)=={"total_mib","used_mib","utilization_percent"}
                and all(type(y) is int for y in x.values()) and 0<=x["used_mib"]<x["total_mib"] and 0<=x["utilization_percent"]<=100 for x in r["gpu"])))


def host_resources():
    import psutil
    cpu=psutil.cpu_percent(interval=1); ram=psutil.virtual_memory().available
    p=subprocess.run(["nvidia-smi","--query-gpu=memory.total,memory.used,utilization.gpu","--format=csv,noheader,nounits"],capture_output=True,text=True,timeout=5,check=True)
    gpu=[]
    for line in p.stdout.splitlines():
        if line.strip():
            vals=list(map(int,line.split(","))); require(len(vals)==3,"gpu_schema")
            gpu.append(dict(zip(("total_mib","used_mib","utilization_percent"),vals)))
    return dict(cpu_percent=cpu,available_ram_bytes=ram,disk_free_bytes=shutil.disk_usage(ROOT).free,gpu=gpu)


def linux_resources():
    def cpu():
        v=Path("/proc/stat").read_text().splitlines()[0].split(); require(v[0]=="cpu" and len(v)>=9,"cpu_unavailable")
        n=list(map(int,v[1:9])); return sum(n),n[3]+n[4]
    a,b=cpu(); time.sleep(.5); c,d=cpu(); require(c>a and 0<=d-b<=c-a,"cpu_unavailable")
    ram=int(next(x.split()[1] for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:")))*1024
    return dict(cpu_percent=100*(1-(d-b)/(c-a)),available_ram_bytes=ram,disk_free_bytes=shutil.disk_usage(OUT).free)


def namespace_ok(n,parent):
    return (isinstance(n,dict) and set(n)=={"parent","child","interfaces","ipv4_routes","ipv6_nonloopback_usable_routes"}
            and isinstance(parent,str) and NET.fullmatch(parent) and n["parent"]==parent and isinstance(n["child"],str) and NET.fullmatch(n["child"])
            and n["child"]!=parent and n["interfaces"]==["lo"] and type(n["ipv4_routes"]) is int and n["ipv4_routes"]==0
            and type(n["ipv6_nonloopback_usable_routes"]) is int and n["ipv6_nonloopback_usable_routes"]==0)


def namespace(parent):
    v4=[x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")]
    v6=[x.split() for x in Path("/proc/net/ipv6_route").read_text().splitlines() if x.strip()]
    require(all(len(x)==10 for x in v6),"ipv6_schema")
    n=dict(parent=parent,child=os.readlink("/proc/self/ns/net"),interfaces=sorted(x for _,x in socket.if_nameindex()),
           ipv4_routes=len(v4),ipv6_nonloopback_usable_routes=sum(x[-1]!="lo" and not int(x[8],16)&0x200 for x in v6))
    require(namespace_ok(n,parent),"network_namespace_refused"); return n


def copy_source(q):
    dest=OUT/"source"; dest.mkdir(); (dest/"src").mkdir(); (dest/"tests").mkdir()
    for n,h in q.items():
        actual,raw=digest(safe_under(ROOT,n),MAX_SOURCE,True); require(actual==h,"copy_source_pin")
        with (dest/n).open("xb") as f: f.write(raw)
    verify_tree(dest,q)


def copy_registry(src,dst):
    """Copy only regular local cache files with bounded count/bytes; no links."""
    checked(src,True); dst.mkdir()
    count=0; total=0
    def visit(a,b,depth):
        nonlocal count,total
        require(depth<=32,"cache_depth")
        for p in a.iterdir():
            count+=1; require(count<=MAX_FILES,"cache_count")
            require(p.name not in (".","..") and "/" not in p.name and "\\" not in p.name,"cache_path")
            s=p.lstat(); target=b/p.name
            if stat.S_ISDIR(s.st_mode):
                checked(p,True); target.mkdir(); visit(p,target,depth+1)
            else:
                s=checked(p); total+=s.st_size; require(total<=MAX_CACHE,"cache_size")
                h=digest(p,MAX_CACHE)
                with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)),"rb") as f, target.open("xb") as dest:
                    remaining=s.st_size
                    while remaining:
                        chunk=f.read(min(remaining,2**20)); require(bool(chunk),"cache_short_read")
                        dest.write(chunk); remaining-=len(chunk)
                    require(not f.read(1),"cache_grew")
                require(digest(target,MAX_CACHE)==h and digest(p,MAX_CACHE)==h,"cache_copy_mismatch")
    visit(src,dst,0)
    require(count>0 and total>0,"cache_empty")
    return dict(entries=count,bytes=total)


def verify_no_config(source):
    # Cargo searches cwd ancestors for configuration; fail closed on overrides.
    for p in (source,*source.parents):
        for name in ("config","config.toml"):
            candidate=p/".cargo"/name
            require(not candidate.exists() and not candidate.is_symlink(),"ancestor_cargo_config")


def elf_identity(path):
    checked(path)
    with path.open("rb") as f: header=f.read(20)
    require(header[:7]==b"\x7fELF\x02\x01\x01" and header[18:20]==b"\x3e\x00","linux_x86_64_elf_required")
    return digest(path,512*2**20)


def native(parent,admission_sha):
    report=dict(admission_sha256=admission_sha,q_manifest_sha256=Q_SHA,j_manifest_sha256=J_SHA,j_elf_sha256=J_ELF,
                complete_build=False,build_attempted=False,formal_performance_gate=False,formal_quality_gate=False,model_inference=False)
    q=None; a=None
    try:
        require(sys.platform=="linux","native_required")
        safe_under(ROOT,".local-slice-r/native-product-build-v1",True)
        require({p.name for p in OUT.iterdir()}=={"admission.json"},"exclusive_output_required")
        report["namespace"]=namespace(parent)
        a=read_json(OUT/"admission.json",admission_sha)
        require(set(a)=={"host","runner","q_manifest_sha256","j_manifest_sha256","j_elf_sha256"} and resources_ok(a["host"],True)
                and a["runner"]==runner_pins() and a["q_manifest_sha256"]==Q_SHA and a["j_manifest_sha256"]==J_SHA and a["j_elf_sha256"]==J_ELF,"admission_invalid")
        report["runner"]=a["runner"]
        report["initial_resources"]=linux_resources(); require(resources_ok(report["initial_resources"]),"native_resource_refused")
        q=pins(); report["source_before"]=q
        copy_source(q); verify_no_config(OUT/"source")
        home=OUT/"cargo-home"; home.mkdir(); (OUT/"home").mkdir(); (OUT/"target").mkdir(); (OUT/"tmp").mkdir()
        report["registry_copy"]=copy_registry(safe_under(J,"cargo-linux-home/registry",True),home/"registry")
        toolchain=Path(os.environ["PRODUCT_TOOLCHAIN_BIN"])
        # The shell selects only the native stable toolchain, never rustup shims.
        require(toolchain.is_absolute() and toolchain.name=="bin" and toolchain.parent.name=="stable-x86_64-unknown-linux-gnu","toolchain_path")
        cargo=toolchain/"cargo"; rustc=toolchain/"rustc"
        report["toolchain_sha256"]={"cargo":elf_identity(cargo),"rustc":elf_identity(rustc)}
        env=dict(HOME=str(OUT/"home"),PATH=str(toolchain)+":/usr/bin:/bin",LANG="C.UTF-8",CARGO_HOME=str(home),
                 CARGO_TARGET_DIR=str(OUT/"target"),CARGO_BUILD_JOBS="1",CARGO_NET_OFFLINE="true",RUSTC=str(rustc),TMPDIR=str(OUT/"tmp"))
        report["build_resources"]=linux_resources(); require(resources_ok(report["build_resources"],disk_min=3*GIB),"build_resource_refused")
        require(namespace(parent)==report["namespace"],"namespace_changed")
        cmd=[str(cargo),"build","--locked","--offline","--jobs","1","--bin","lexigen"]
        report["build_attempted"]=True
        with (OUT/"build.log").open("xb") as log:
            p=subprocess.run(cmd,cwd=OUT/"source",env=env,stdout=log,stderr=subprocess.STDOUT,timeout=360)
        report["build_exit_code"]=p.returncode; require(p.returncode==0,"cargo_failed")
        report["elf_sha256"]=elf_identity(safe_under(OUT,"target/debug/lexigen"))
        report["complete_build"]=True
    except (ValueError,OSError,KeyError,TypeError,IndexError,StopIteration,subprocess.SubprocessError) as e:
        report["failure"]=str(e) if type(e) is ValueError and re.fullmatch(r"[a-z_]{1,80}",str(e)) else type(e).__name__
    finally:
        try:
            if (OUT/"build.log").exists(): report["build_log_sha256"]=digest(OUT/"build.log",64*2**20)
            if q is not None:
                require(pins()==q and runner_pins()==a["runner"] and digest(OUT/"admission.json",65536)==admission_sha,"post_pin_failure")
                if report["complete_build"]:
                    verify_tree(OUT/"source",q); require(namespace(parent)==report["namespace"],"namespace_changed")
                report["source_after"]=q
        except (ValueError,OSError,KeyError,TypeError): report.update(failure="post_pin_failure",complete_build=False)
        if "failure" in report: report["complete_build"]=False
        write_new(OUT/"native-evidence.json",report)
    return 0 if report["complete_build"] else 2


def validate_success(r,parent,a,h,q,final=False):
    fields={"admission_sha256","q_manifest_sha256","j_manifest_sha256","j_elf_sha256","complete_build","build_attempted","formal_performance_gate",
            "formal_quality_gate","model_inference","namespace","runner","initial_resources","source_before","registry_copy","toolchain_sha256",
            "build_resources","build_exit_code","elf_sha256","build_log_sha256","source_after"}
    require(isinstance(r,dict) and set(r)==fields and r["complete_build"] is True and r["build_attempted"] is True
            and all(r[x] is False for x in ("formal_performance_gate","formal_quality_gate","model_inference")) and type(r["build_exit_code"]) is int and r["build_exit_code"]==0,"native_receipt_schema")
    require(r["admission_sha256"]==h and r["runner"]==a["runner"] and r["q_manifest_sha256"]==Q_SHA and r["j_manifest_sha256"]==J_SHA
            and r["j_elf_sha256"]==J_ELF and r["source_before"]==r["source_after"]==q,"native_receipt_binding")
    require(namespace_ok(r["namespace"],parent) and resources_ok(r["initial_resources"]) and resources_ok(r["build_resources"],disk_min=3*GIB),"native_receipt_gate")
    cache=r["registry_copy"]; tool=r["toolchain_sha256"]
    require(isinstance(cache,dict) and set(cache)=={"entries","bytes"} and type(cache["entries"]) is int and 0<cache["entries"]<=MAX_FILES
            and type(cache["bytes"]) is int and 0<cache["bytes"]<=MAX_CACHE and isinstance(tool,dict) and set(tool)=={"cargo","rustc"}
            and all(isinstance(v,str) and HEX.fullmatch(v) for v in tool.values()),"native_receipt_inputs")
    directories={"source","cargo-home","home","target","tmp"}
    files={"admission.json","build.log","native-evidence.json"}|({"evidence.json"} if final else set())
    require({p.name for p in OUT.iterdir()}==directories|files,"output_census")
    for name in directories: safe_under(OUT,name,True)
    for name in files: safe_under(OUT,name)
    verify_tree(OUT/"source",q)
    require(r["elf_sha256"]==elf_identity(safe_under(OUT,"target/debug/lexigen")) and r["build_log_sha256"]==digest(OUT/"build.log",64*2**20),"build_artifact_pin")


def canonical_json(value):
    return (json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode()


def verify_completed_build(expected_sha256):
    """Read-only acceptance of a completed build, bound to an external SHA.

    Returns only the five stable handoff fields. Rechecks recorded admission
    and isolation evidence, not live resources or a running namespace. Does
    not execute the ELF, inspect the dependency cache, or establish independent
    toolchain provenance. Raises on absent, malformed or changed evidence.
    """
    require(isinstance(expected_sha256,str) and HEX.fullmatch(expected_sha256),"external_evidence_sha_required")
    safe_under(ROOT,".local-slice-r/native-product-build-v1",True)
    host_path=safe_under(OUT,"evidence.json")
    report=read_json(host_path,expected_sha256)
    fields={"complete_build","formal_performance_gate","formal_quality_gate","model_inference","native_attempted",
            "host_resources","admission_sha256","native_exit_code","native","native_evidence_sha256",
            "historical_and_source_pins_unchanged","parent_namespace"}
    require(isinstance(report,dict) and set(report)==fields,"host_receipt_schema")
    require(all(report[k] is True for k in ("complete_build","native_attempted","historical_and_source_pins_unchanged"))
            and all(report[k] is False for k in ("formal_performance_gate","formal_quality_gate","model_inference"))
            and type(report["native_exit_code"]) is int and report["native_exit_code"]==0,"host_receipt_status")
    require(resources_ok(report["host_resources"],True),"host_resource_receipt_invalid")
    h=report["admission_sha256"]; nh=report["native_evidence_sha256"]
    require(all(isinstance(v,str) and HEX.fullmatch(v) for v in (h,nh)),"child_receipt_hash_invalid")
    a=read_json(safe_under(OUT,"admission.json"),h)
    expected_admission=dict(host=report["host_resources"],runner=runner_pins(),q_manifest_sha256=Q_SHA,j_manifest_sha256=J_SHA,j_elf_sha256=J_ELF)
    require(canonical_json(a)==canonical_json(expected_admission),"admission_binding_invalid")
    child_path=safe_under(OUT,"native-evidence.json")
    child=read_json(child_path,nh)
    actual_hash,raw=digest(child_path,65536,True)
    require(actual_hash==nh and raw==canonical_json(report["native"])==canonical_json(child),"native_receipt_raw_mismatch")
    q=pins()
    validate_success(child,report["parent_namespace"],a,h,q,final=True)
    require(digest(host_path,65536)==expected_sha256 and digest(OUT/"admission.json",65536)==h
            and digest(child_path,65536)==nh,"receipt_changed")
    return dict(evidence_sha256=expected_sha256,elf_sha256=child["elf_sha256"],q_manifest_sha256=Q_SHA,
                source_sha256=q,elf_path=".local-slice-r/native-product-build-v1/target/debug/lexigen")


def host():
    require(not OUT.exists() and not OUT.is_symlink(),"exclusive_output_required")
    OUT.parent.mkdir(exist_ok=True); checked(OUT.parent,True); OUT.mkdir()
    report=dict(complete_build=False,formal_performance_gate=False,formal_quality_gate=False,model_inference=False,native_attempted=False)
    q=None; a=None
    try:
        r=host_resources(); report["host_resources"]=r; require(resources_ok(r,True),"host_resource_refused")
        q=pins(); a=dict(host=r,runner=runner_pins(),q_manifest_sha256=Q_SHA,j_manifest_sha256=J_SHA,j_elf_sha256=J_ELF)
        h=write_new(OUT/"admission.json",a); report["admission_sha256"]=h; report["native_attempted"]=True
        p=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash","/mnt/d/Codex/lojban-lexigen/tools/native_product_build.sh",h],cwd=ROOT,capture_output=True,timeout=450)
        report["native_exit_code"]=p.returncode
        if (OUT/"native-evidence.json").exists():
            report["native"]=read_json(OUT/"native-evidence.json"); report["native_evidence_sha256"]=digest(OUT/"native-evidence.json",65536)
        require(p.returncode==0 and not p.stderr,"native_build_failed")
        parent=p.stdout.decode("ascii").strip(); validate_success(report["native"],parent,a,h,q)
        report["parent_namespace"]=parent
        report["complete_build"]=True
    except (ValueError,OSError,KeyError,TypeError,IndexError,ImportError,subprocess.SubprocessError) as e:
        report["failure"]=str(e) if type(e) is ValueError and re.fullmatch(r"[a-z_]{1,80}",str(e)) else type(e).__name__
    finally:
        if q is not None:
            try:
                require(pins()==q and runner_pins()==a["runner"] and read_json(OUT/"admission.json",h)==a,"post_pin_failure")
                report["historical_and_source_pins_unchanged"]=True
                if report["complete_build"]:
                    require(digest(OUT/"native-evidence.json",65536)==report["native_evidence_sha256"],"child_receipt_changed")
                    validate_success(report["native"],parent,a,h,q)
            except (ValueError,OSError,KeyError,TypeError,UnboundLocalError): report.update(failure="post_pin_failure",complete_build=False)
        h=write_new(OUT/"evidence.json",report)
        print(json.dumps(dict(complete_build=report["complete_build"],evidence_sha256=h,failure=report.get("failure"))))
    return 0 if report["complete_build"] else 2


class Tests(unittest.TestCase):
    def test_resources_namespace(self):
        r=dict(cpu_percent=50,available_ram_bytes=3*GIB,disk_free_bytes=MIN_DISK)
        self.assertTrue(resources_ok(r)); self.assertFalse(resources_ok(dict(r,cpu_percent=50.01)))
        self.assertFalse(resources_ok(dict(r,available_ram_bytes=True))); self.assertFalse(resources_ok(dict(r,disk_free_bytes=MIN_DISK-1)))
        self.assertFalse(resources_ok(dict(r,gpu=[]),True)); self.assertTrue(resources_ok(dict(r,gpu=[dict(total_mib=8,used_mib=1,utilization_percent=0)]),True))
        n=dict(parent="net:[1]",child="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0)
        self.assertTrue(namespace_ok(n,"net:[1]")); self.assertFalse(namespace_ok(dict(n,child="net:[1]"),"net:[1]")); self.assertFalse(namespace_ok(dict(n,ipv4_routes=False),"net:[1]"))

    def test_manifest_tree(self):
        with tempfile.TemporaryDirectory() as t:
            base=Path(t).resolve(); source=base/"source"; source.mkdir(); (source/"src").mkdir(); (source/"tests").mkdir()
            names={"Cargo.toml","Cargo.lock","src/a.rs","tests/a.rs"}; p={}
            for n in names: (source/n).write_bytes(n.encode()); p[n]=hashlib.sha256(n.encode()).hexdigest()
            m=base/"manifest"; m.write_bytes("".join(f"{h}  {n}\n" for n,h in sorted(p.items())).encode())
            self.assertEqual(manifest(m,digest(m,8192),names),p); verify_tree(source,p)
            with self.assertRaises(ValueError): safe_under(source,"../manifest")
            (source/"src/extra.rs").write_bytes(b"extra")
            with self.assertRaises(ValueError): verify_tree(source,p)
            (source/"src/extra.rs").unlink(); (source/"src/a.rs").write_bytes(b"bad")
            with self.assertRaises(ValueError): verify_tree(source,p)
            m.write_bytes(("a"*64+"  ../manifest\n").encode())
            with self.assertRaises(ValueError): manifest(m,digest(m,8192),names)

    def test_current_q_source_manifest_matches_checkout(self):
        q=manifest(safe_under(ROOT,Q_MANIFEST),Q_SHA,Q_NAMES)
        self.assertEqual(list(q),sorted(Q_NAMES))
        verify_tree(ROOT,q,False)

    def test_copy_current_q_source(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve(); out=root/"out"; out.mkdir(); pins={}
            for name in Q_NAMES:
                path=root/name; path.parent.mkdir(parents=True,exist_ok=True)
                raw=("synthetic:"+name).encode(); path.write_bytes(raw)
                pins[name]=hashlib.sha256(raw).hexdigest()
            with patch.multiple(sys.modules[__name__],ROOT=root,OUT=out):
                copy_source(pins)
            verify_tree(out/"source",pins)

    def test_historical_j_snapshot_is_independent_of_current_root(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve(); jroot=root/".local-slice-j"; source=jroot/"build-source"
            (source/"src").mkdir(parents=True); (source/"tests").mkdir()
            pins={}
            for name in J_NAMES:
                path=source/name; path.parent.mkdir(parents=True,exist_ok=True)
                raw=("historical:"+name).encode(); path.write_bytes(raw)
                pins[name]=hashlib.sha256(raw).hexdigest()
            manifest_raw="".join("%s  %s\n"%(pins[name],name) for name in sorted(pins)).encode("ascii")
            (jroot/"source-sha256.txt").write_bytes(manifest_raw)
            elf=jroot/"linux-target/debug/lexigen"; elf.parent.mkdir(parents=True)
            elf_raw=b"historical J ELF"; elf.write_bytes(elf_raw)
            with patch.multiple(sys.modules[__name__],ROOT=root,J=jroot,
                                J_SHA=hashlib.sha256(manifest_raw).hexdigest(),
                                J_ELF=hashlib.sha256(elf_raw).hexdigest()):
                self.assertEqual(historical_j_pins(),pins)
            self.assertFalse((root/"src/main.rs").exists())

    def test_cache_copy(self):
        with tempfile.TemporaryDirectory() as t:
            base=Path(t).resolve(); src=base/"registry"; src.mkdir(); (src/"cache").mkdir(); (src/"cache/a").write_bytes(b"abc")
            self.assertEqual(copy_registry(src,base/"copy"),dict(entries=2,bytes=3)); self.assertEqual((base/"copy/cache/a").read_bytes(),b"abc")
            with self.assertRaises(FileExistsError): copy_registry(src,base/"copy")

    def test_completed_build_api(self):
        from unittest.mock import patch
        from copy import deepcopy
        with tempfile.TemporaryDirectory() as t:
            root=Path(t).resolve(); out=root/".local-slice-r/native-product-build-v1"; out.mkdir(parents=True)
            for name in ("source/src","source/tests","cargo-home","home","target/debug","tmp"): (out/name).mkdir(parents=True)
            q={}
            for name in Q_NAMES:
                raw=name.encode(); (out/"source"/name).write_bytes(raw); q[name]=hashlib.sha256(raw).hexdigest()
            elf=out/"target/debug/lexigen"; elf.write_bytes(b"\x7fELF\x02\x01\x01"+b"\0"*11+b"\x3e\x00synthetic")
            log=out/"build.log"; log.write_bytes(b"synthetic build receipt")
            runner={"native_product_build.py":"a"*64,"native_product_build.sh":"b"*64}
            r=dict(cpu_percent=50,available_ram_bytes=3*GIB,disk_free_bytes=MIN_DISK)
            host_r=dict(r,gpu=[dict(total_mib=8,used_mib=1,utilization_percent=0)])
            a=dict(host=host_r,runner=runner,q_manifest_sha256=Q_SHA,j_manifest_sha256=J_SHA,j_elf_sha256=J_ELF)
            ah=write_new(out/"admission.json",a)
            child=dict(admission_sha256=ah,q_manifest_sha256=Q_SHA,j_manifest_sha256=J_SHA,j_elf_sha256=J_ELF,
                complete_build=True,build_attempted=True,formal_performance_gate=False,formal_quality_gate=False,model_inference=False,
                namespace=dict(parent="net:[1]",child="net:[2]",interfaces=["lo"],ipv4_routes=0,ipv6_nonloopback_usable_routes=0),
                runner=runner,initial_resources=r,source_before=q,registry_copy=dict(entries=2,bytes=3),toolchain_sha256=dict(cargo="c"*64,rustc="d"*64),
                build_resources=r,build_exit_code=0,elf_sha256=elf_identity(elf),build_log_sha256=digest(log,64*2**20),source_after=q)
            nh=write_new(out/"native-evidence.json",child)
            report=dict(complete_build=True,formal_performance_gate=False,formal_quality_gate=False,model_inference=False,native_attempted=True,
                host_resources=host_r,admission_sha256=ah,native_exit_code=0,native=child,native_evidence_sha256=nh,
                historical_and_source_pins_unchanged=True,parent_namespace="net:[1]")
            hp=out/"evidence.json"
            def replace(p,value):
                raw=canonical_json(value); p.write_bytes(raw); return hashlib.sha256(raw).hexdigest()
            def check(doc=report): return verify_completed_build(replace(hp,doc))
            with patch.multiple(sys.modules[__name__],ROOT=root,OUT=out,pins=lambda:q,runner_pins=lambda:runner):
                actual=check(); self.assertEqual(actual,dict(evidence_sha256=digest(hp,65536),elf_sha256=child["elf_sha256"],q_manifest_sha256=Q_SHA,
                    source_sha256=q,elf_path=".local-slice-r/native-product-build-v1/target/debug/lexigen"))
                for bad in (None,"",True,"0"*64):
                    with self.assertRaises(ValueError): verify_completed_build(bad)
                for key,value in (("complete_build",1),("native_exit_code",False),("parent_namespace","net:[9]"),("host_resources",dict(host_r,cpu_percent=51)),
                                  ("admission_sha256","0"*64),("native_evidence_sha256","0"*64),("native",dict(child,build_exit_code=1)),("extra",True)):
                    with self.subTest(key=key),self.assertRaises(ValueError): check(dict(report,**{key:value}))
                for key,value in (("source_after",{}),("runner",{}),("build_resources",dict(r,cpu_percent=51)),("namespace",dict(child["namespace"],child="net:[1]")),("elf_sha256","0"*64)):
                    bad=deepcopy(child); bad[key]=value; bad_sha=replace(out/"native-evidence.json",bad)
                    with self.subTest(child_key=key),self.assertRaises(ValueError): check(dict(report,native=bad,native_evidence_sha256=bad_sha))
                replace(out/"native-evidence.json",child)
                for file in (elf,log,out/"source/src/main.rs",out/"admission.json"):
                    original=file.read_bytes(); file.write_bytes(original+b"tampered")
                    with self.subTest(file=file.name),self.assertRaises(ValueError): check()
                    file.write_bytes(original)
                (out/"extra").write_bytes(b"unexpected")
                with self.assertRaises(ValueError): check()
                (out/"extra").unlink(); self.assertEqual(check()["elf_sha256"],child["elf_sha256"])


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False); g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--run",action="store_true"); g.add_argument("--self-test",action="store_true"); g.add_argument("--native",nargs=2)
    a=p.parse_args()
    if a.self_test: sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.native:
        require(NET.fullmatch(a.native[0]) and HEX.fullmatch(a.native[1]),"native_arguments"); sys.exit(native(*a.native))
    require(os.name=="nt","windows_host_required"); sys.exit(host())

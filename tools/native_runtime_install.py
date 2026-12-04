"""One-shot isolated native Qwen installation and verified venv inference entry.
No acquisition. External lock/rights receipt pins are prerequisites, not inferred rights.
"""
import argparse
import base64
import csv
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
import zipfile

import native_runtime_closure_v3 as closure
import native_runtime_wheelhouse as wh
import native_runtime_venv as bootstrap
import native_runtime_venv_v3 as receipt
import offline_qwen_native as m
import local_semantic as ls

ROOT=ls.ROOT
BASE=ROOT/".local-slice-o"
GIB=1024**3
FIXED={"native_runtime_closure.py":"9465d899c4082f893dab9ce2810047028ef58edaeae07d090a24878151f2ac3c",
       "native_runtime_closure_v2.py":"1941a6a2653fc992c84dc518a777f5224ca488093412ce2609b403ad286c9a3c",
       "native_runtime_closure_v3.py":"cb7bbb27df2dffed465116985ebf0fa7a61114e8f8282c880386e1d5d3e7d1fc",
       "native_runtime_acquire.py":"7c29bc2b158b1b5124e0b4ffb94285153fc20275303e86082b19887674795eb3",
       "native_runtime_supply.py":"efd550ed0ff2ea33d35dcc70d83793d8855178a184413fdedbc697c3aa398ccd",
       "native_runtime_supply_v2.py":"e2edc2189d77d43a41c220fec100842997ed432e9d160397635e128666c1f3da",
       "native_runtime_venv_v3.py":"1598785bfaef1ad55125fd5042818ddb97d539e0a26ebf4a8233ca3bf94a16d0"}
FLAGS=dict(formal_offline_gate=False,formal_quality_gate=False,formal_performance_gate=False,
           freeze_allowed=False,private_test_accessed=False,external_llm_calls=0)
require=receipt.require
sha=receipt.sha
hex64=receipt.hex64

def out(mode, attempt):
    require(mode in ("install","infer") and type(attempt) is int and 1<=attempt<=999,"attempt")
    return BASE/("runtime-"+mode+"-v"+str(attempt))

def sources():
    source=receipt.pins()
    for name in (*FIXED,"native_runtime_install.py","native_runtime_install.sh"):
        source[name]=sha(ROOT/"tools"/name)
    require(all(source[k]==v for k,v in FIXED.items()),"fixed_source_changed")
    return source

def read_pin(path, expected, maximum=8*1024**2):
    require(hex64(expected) and path.is_file() and not path.is_symlink()
            and 0<path.stat().st_size<=maximum,"pinned_input_missing")
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==expected,"pinned_input_changed")
    return ls.strict_json(raw)

def versions(rows):
    result={r["name"]:r["version"] for r in rows}
    require(len(result)==len(rows) and closure.ROOTS<=set(result)
            and result["torch"]=="2.11.0+cpu" and result["transformers"]=="5.8.0","fixed_Qwen_runtime")
    return result

def validate_rights(doc, rows, lock_sha):
    require(isinstance(doc,dict) and set(doc)=={"schema","scope","lock_sha256","rows"}
            and type(doc["schema"]) is int and doc["schema"]==1
            and doc["scope"]=="local-install-only" and doc["lock_sha256"]==lock_sha,"rights_schema")
    lookup={r["filename"]:r for r in rows}
    require(isinstance(doc["rows"],list) and len(doc["rows"])==len(lookup),"rights_census")
    seen=set()
    for row in doc["rows"]:
        require(isinstance(row,dict) and set(row)=={"filename","sha256","source_url","license_expression",
                "local_execution_authorized","redistribution_authorized","approval_reference"},"rights_row")
        name=row["filename"]
        require(isinstance(name,str) and name in lookup and name not in seen
                and row["sha256"]==lookup[name]["sha256"] and row["local_execution_authorized"] is True
                and type(row["redistribution_authorized"]) is bool,"rights_identity")
        seen.add(name)
        for field in ("license_expression","approval_reference"):
            require(isinstance(row[field],str) and 0<len(row[field])<=2048 and bool(row[field].strip()),"rights_reference")
        require(isinstance(row["source_url"],str) and len(row["source_url"])<=2048,"source_url")
        u=urllib.parse.urlsplit(row["source_url"])
        require(u.scheme=="https" and u.netloc in {"files.pythonhosted.org","download.pytorch.org","download-r2.pytorch.org"}
                and not u.query and not u.fragment and urllib.parse.unquote(u.path.rsplit("/",1)[-1])==name
                and ".." not in urllib.parse.unquote(u.path).split("/"),"source_url")
        require((lookup[name]["name"]=="torch" and u.netloc in {"download.pytorch.org","download-r2.pytorch.org"})
                or (lookup[name]["name"]!="torch" and u.netloc=="files.pythonhosted.org" and u.path.startswith("/packages/")),"source_origin")
    return True

def requirements(rows):
    versions(rows)
    lines=[]
    for r in sorted(rows,key=lambda r:r["name"]):
        require(r["name"] in closure.ALLOWED and re.fullmatch(r"[a-zA-Z0-9.!+]+",r["version"])
                and hex64(r["sha256"]),"requirements_identity")
        lines.append(r["name"]+"=="+r["version"]+" --hash=sha256:"+r["sha256"])
    return ("\n".join(lines)+"\n").encode("ascii")

def verify_record(path,row):
    before=wh.regular(path)
    require(before.st_size==row["size"],"wheel_size")
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)),"rb") as f:
        require(wh.identity(os.fstat(f.fileno()))==wh.identity(before),"wheel_changed")
        h=hashlib.sha256()
        remaining=row["size"]
        while remaining:
            block=f.read(min(1024**2,remaining))
            require(bool(block),"wheel_short")
            h.update(block);remaining-=len(block)
        require(not f.read(1) and h.hexdigest()==row["sha256"],"wheel_hash")
        count,_=closure.v1.central_budget(f,row["size"])
        with zipfile.ZipFile(f) as z:
            infos=z.infolist()
            require(len(infos)==count,"zip_census")
            keys={};folded={}
            for entry in infos:
                name=entry.orig_filename
                require(name==entry.filename and name.isascii() and 0<len(name)<=1024
                        and all(32<=ord(c)<127 for c in name) and "\\" not in name and ":" not in name
                        and all(p not in ("",".","..") for p in name.rstrip("/").split("/")),"wheel_path")
                require(name not in keys and (entry.external_attr>>16)&0o170000 in
                        (0,stat.S_IFREG,stat.S_IFDIR) and not entry.flag_bits&1,"wheel_member")
                for i in range(1,len(name.rstrip("/").split("/"))+1):
                    part="/".join(name.rstrip("/").split("/")[:i])
                    require(folded.setdefault(part.casefold(),part)==part,"case_collision")
                keys[name]=entry
            rec=row["name"]+"-"+row["version"]+".dist-info/RECORD"
            require(rec in keys and 0<keys[rec].file_size<=8*1024**2,"RECORD_missing_or_large")
            with z.open(keys[rec]) as rf:
                raw=rf.read(keys[rec].file_size+1)
            require(len(raw)==keys[rec].file_size,"RECORD_size")
            records={}
            for vals in csv.reader(io.StringIO(raw.decode("utf-8"),newline="")):
                require(len(vals)==3 and vals[0] not in records and len(records)<count,"RECORD_row")
                records[vals[0]]=vals[1:]
            files={k:e for k,e in keys.items() if not e.is_dir()}
            require(set(records)==set(files) and records[rec]==["",""],"RECORD_census")
            total=0
            for name,e in files.items():
                total+=e.file_size
                require(total<=closure.MAX_UNPACKED,"wheel_expansion")
                if name==rec:
                    continue
                value,size=records[name]
                require(size.isdecimal() and int(size)==e.file_size,"RECORD_size_mismatch")
                algo,sep,encoded=value.partition("=")
                require(sep and algo in ("sha256","sha384","sha512"),"RECORD_hash_algorithm")
                digest=hashlib.new(algo);remaining=e.file_size
                with z.open(e) as member:
                    while remaining:
                        chunk=member.read(min(1024**2,remaining))
                        require(bool(chunk),"RECORD_short")
                        digest.update(chunk);remaining-=len(chunk)
                    require(not member.read(1),"RECORD_growth")
                require(base64.urlsafe_b64encode(digest.digest()).rstrip(b"=").decode()==encoded,"RECORD_hash_mismatch")
        require(wh.identity(before)==wh.identity(os.fstat(f.fileno()))==wh.identity(wh.regular(path)),"wheel_changed")
    return dict(files=len(files),unpacked_bytes=total,record_sha256=hashlib.sha256(raw).hexdigest())

def tree_identity(root):
    wh.directory(root)
    h=hashlib.sha256();count=0;size=0;links=0
    def add(row):
        h.update((json.dumps(row,sort_keys=True,allow_nan=False,separators=(",",":"))+"\n").encode())
    for folder,dirs,files in os.walk(root,topdown=True,followlinks=False):
        dirs.sort();files.sort()
        d=Path(folder)
        for name in list(dirs):
            p=d/name;rel=p.relative_to(root).as_posix()
            if p.is_symlink():
                require(rel=="lib64" and os.readlink(p)=="lib","venv_symlink")
                dirs.remove(name);links+=1;add([rel,"link","lib"])
            else:
                wh.directory(p);add([rel,"dir"])
        for name in files:
            p=d/name;st=wh.regular(p);count+=1;size+=st.st_size
            require(count<=closure.MAX_ENTRIES and size<=closure.MAX_UNPACKED+256*1024**2
                    and 0<=st.st_size<=2**30,"venv_tree_budget")
            if st.st_size:
                digest=wh.digest(p,st.st_size)
            else:
                with os.fdopen(os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)),"rb") as f:
                    require(wh.identity(st)==wh.identity(os.fstat(f.fileno())) and not f.read(1),"venv_empty_changed")
                require(wh.identity(st)==wh.identity(wh.regular(p)),"venv_empty_changed")
                digest=hashlib.sha256(b"").hexdigest()
            add([p.relative_to(root).as_posix(),"file",st.st_size,stat.S_IMODE(st.st_mode),digest])
    require(count>0,"venv_empty")
    return dict(files=count,bytes=size,symlinks=links,tree_sha256=h.hexdigest())

def target():
    require(sys.platform=="linux" and sys.version_info[:3]==(3,12,3)
            and os.uname().machine=="x86_64" and os.confstr("CS_GNU_LIBC_VERSION")=="glibc 2.39","target")
    require(sha(Path("/usr/bin/python3.12"))==receipt.PY_SHA
            and wh.digest(closure.v2.PIP,closure.PIP_SIZE)==closure.PIP_SHA,"system_bootstrap_pin")

def sample(folder,report,stage,ram=3*GIB,disk=GIB):
    r=bootstrap.wsl_resources()
    r["disk_free_bytes"]=shutil.disk_usage(folder).free
    report.setdefault("wsl_stages",{})[stage]=r
    require(receipt.strict_resources(r) and r["available_ram_bytes"]>=ram and r["disk_free_bytes"]>=disk,"resource_refused_"+stage)

def env_for(folder):
    home=folder/"home";tmp=folder/"tmp"
    home.mkdir(mode=0o700);tmp.mkdir(mode=0o700)
    return dict(PATH="/usr/bin:/bin",LANG="C.UTF-8",HOME=str(home),TMPDIR=str(tmp),
                PYTHONNOUSERSITE="1",PYTHONDONTWRITEBYTECODE="1",PIP_CONFIG_FILE="/dev/null",
                HF_HUB_OFFLINE="1",TRANSFORMERS_OFFLINE="1",HF_HUB_DISABLE_TELEMETRY="1")

def call(cmd, env, seconds, report, stage):
    p=subprocess.run(cmd,cwd=ROOT,env=env,capture_output=True,timeout=seconds)
    report.setdefault("processes",{})[stage]=dict(exit_code=p.returncode,
          stdout_sha256=hashlib.sha256(p.stdout).hexdigest(),stderr_sha256=hashlib.sha256(p.stderr).hexdigest())
    require(p.returncode==0,"process_failed_"+stage)
    return p.stdout

ABI_PROBE="""import json,sys,re,pathlib,importlib.metadata as md
import torch,transformers,psutil,safetensors
from transformers.models.qwen3.modeling_qwen3 import Qwen3ForCausalLM
from transformers import AutoTokenizer
from safetensors.torch import save,load
mods=(torch,transformers,psutil,safetensors)
prefix=pathlib.Path(sys.prefix).resolve()
x=torch.tensor([1.,2.],dtype=torch.float32,device='cpu')
roundtrip=load(save({'x':x}))['x']
print(json.dumps(dict(version=list(sys.version_info[:3]),prefix=str(prefix),base=sys.base_prefix,
 packages=sorted((re.sub(r'[-_.]+','_',d.metadata['Name']).lower(),d.version) for d in md.distributions()),
 origins_inside=all(pathlib.Path(m.__file__).resolve().is_relative_to(prefix) for m in mods),
 versions={m.__name__:m.__version__ for m in mods},cuda=torch.version.cuda,hip=torch.version.hip,
 cpu_tensor=float(roundtrip.sum().item()),qwen_class=Qwen3ForCausalLM.__name__,tokenizer=AutoTokenizer.__name__)))
"""

def validate_abi(v,expected,venv):
    # The receipt originates in WSL, not the Windows host's path namespace.
    prefix=str(venv.resolve()) if sys.platform=="linux" else "/mnt/d/Codex/lojban-lexigen/"+venv.relative_to(ROOT).as_posix()
    require(set(v)=={"version","prefix","base","packages","origins_inside","versions","cuda","hip","cpu_tensor","qwen_class","tokenizer"}
            and v["version"]==[3,12,3] and v["origins_inside"] is True and v["cuda"] is None and v["hip"] is None
            and type(v["cpu_tensor"]) is float and v["cpu_tensor"]==3.0
            and v["qwen_class"]=="Qwen3ForCausalLM" and v["tokenizer"]=="AutoTokenizer"
            and v["prefix"]==prefix and v["base"]=="/usr","ABI_probe")
    require(v["packages"]==[list(x) for x in sorted(dict(expected,pip="24.0").items())]
            and v["versions"]=={n:expected[n] for n in closure.ROOTS},"installed_package_census")
    return True

def install(folder,a,report):
    require(hex64(a["lock_sha256"]) and hex64(a["rights_sha256"]),"external_lock_and_rights_required")
    require(wh.ROOT.is_dir() and not wh.ROOT.is_symlink(),"wheelhouse_missing")
    sample(folder,report,"closure")
    c=closure.closure(wh.ROOT,a["lock_sha256"])
    report["closure_sha256"]=bootstrap.write_new(folder/"closure.json",c)
    require(c["dependency_closure_verified"] is True and c["wheel_identity_verified"] is True
            and c["lock_sha256"]==a["lock_sha256"],"closure_refused")
    rows=c["rows"];expected=versions(rows)
    report.update(dependency_closure_verified=True,lock_sha256=a["lock_sha256"])
    rights=read_pin(wh.ROOT/"local-execution-rights.json",a["rights_sha256"],262144)
    validate_rights(rights,rows,a["lock_sha256"])
    report.update(rights_receipt_verified=True,rights_sha256=a["rights_sha256"],redistribution_permission_verified=False)
    budget=c["budget"]["declared_unpacked_bytes"]*2+c["budget"]["archive_bytes"]+GIB
    require(type(budget) is int and GIB<budget<=20*GIB,"disk_budget")
    sample(folder,report,"record",disk=budget)
    records={}
    for row in rows:
        records[row["filename"]]=verify_record(wh.ROOT/"wheelhouse"/row["filename"],row)
    require(sum(x["unpacked_bytes"] for x in records.values())<=c["budget"]["declared_unpacked_bytes"],"record_budget")
    report["records"]=records
    sample(folder,report,"bootstrap",disk=budget)
    env=env_for(folder);venv=folder/"venv";venv.mkdir(mode=0o700)
    call(["/usr/bin/python3","-I","-B","-m","venv","--copies",str(venv)],env,90,report,"bootstrap")
    exe=venv/"bin/python"
    require(not exe.is_symlink() and sha(exe)==receipt.PY_SHA,"interpreter_pin")
    req=folder/"requirements.txt"
    with req.open("xb") as f:
        f.write(requirements(rows));f.flush();os.fsync(f.fileno())
    report["requirements_sha256"]=sha(req)
    sample(folder,report,"pip",disk=budget)
    pip=[str(exe),"-I","-B","-m","pip","--isolated","--disable-pip-version-check"]
    call(pip+["install","--no-index","--require-hashes","--only-binary=:all:","--no-deps",
              "--no-compile","--no-cache-dir","--find-links",str(wh.ROOT/"wheelhouse"),"-r",str(req)],
         env,300,report,"pip")
    sample(folder,report,"pip_check")
    call(pip+["check"],env,60,report,"pip_check")
    sample(folder,report,"abi")
    abi=ls.strict_json(call([str(exe),"-I","-B","-c",ABI_PROBE],env,90,report,"abi"))
    validate_abi(abi,expected,venv)
    report.update(abi=abi,import_abi_verified=True,interpreter_sha256=sha(exe),package_versions=expected)
    sample(folder,report,"inventory")
    report["venv_identity"]=tree_identity(venv)
    require(sha(req)==report["requirements_sha256"] and sources()==a["source_sha256"]
            and sha(wh.ROOT/"wheelhouse.lock.json")==a["lock_sha256"]
            and sha(wh.ROOT/"local-execution-rights.json")==a["rights_sha256"],"post_pins")
    target()
    report.update(installed=True,install_admitted=True)

COMMON=set(FLAGS)|{"mode","attempt","admission_sha256","installed","new_model_inference",
        "dependency_closure_verified","import_abi_verified","rights_receipt_verified",
        "install_admitted","launch_attempted","namespace","route_probe","source_sha256",
        "wsl_stages","processes"}
INSTALL_FIELDS={"closure_sha256","lock_sha256","rights_sha256","redistribution_permission_verified",
                "records","requirements_sha256","abi","interpreter_sha256","package_versions","venv_identity"}
NET_FIELDS={"parent_namespace","child_namespace","interfaces","ipv4_routes","ipv6_nonloopback_usable_routes"}

def validate_admission(a,mode,attempt,source):
    require(isinstance(a,dict) and set(a)=={"mode","attempt","host","disk_free_bytes","source_sha256",
                "lock_sha256","rights_sha256","install_sha256"}
            and a["mode"]==mode and type(a["attempt"]) is int and a["attempt"]==attempt
            and a["source_sha256"]==source and bootstrap.admitted(a["host"],a["disk_free_bytes"]),"admission")
    require((hex64(a["lock_sha256"]) and hex64(a["rights_sha256"]) and a["install_sha256"] is None)
            if mode=="install" else (a["lock_sha256"] is None and a["rights_sha256"] is None
            and hex64(a["install_sha256"]) and a["host"]["available_ram_bytes"]>=m.MIN_RAM),"admission_mode")

def validate_processes(c,names):
    require(isinstance(c["processes"],dict) and set(c["processes"])==set(names),"process_census")
    for x in c["processes"].values():
        require(isinstance(x,dict) and set(x)=={"exit_code","stdout_sha256","stderr_sha256"}
                and type(x["exit_code"]) is int and x["exit_code"]==0
                and hex64(x["stdout_sha256"]) and hex64(x["stderr_sha256"]),"process_receipt")

def validate_stages(c,names,ram=3*GIB,large_disk=None):
    require(isinstance(c["wsl_stages"],dict) and set(c["wsl_stages"])==set(names),"stage_census")
    for name,r in c["wsl_stages"].items():
        require(receipt.strict_resources(r) and r["available_ram_bytes"]>=ram,"stage_resource")
        if large_disk is not None and name in ("record","bootstrap","pip"):
            require(r["disk_free_bytes"]>=large_disk,"stage_disk")

def validate_native(n,outer,versions):
    fields=NET_FIELDS|{"new_model_inference","launch_attempted","formal_offline_gate","formal_quality_gate",
        "approval","route_probe","wsl_available_bytes","wsl_disk_free_bytes","missing_dependencies",
        "artifact_manifest","pins_unchanged","exit_code","elapsed_s","stdout_sha256","stderr_sha256",
        "request_sha256","model_status","runner_status","stages_resources"}
    require(isinstance(n,dict) and set(n)==fields,"native_fields")
    validate_network(dict(namespace={k:n[k] for k in NET_FIELDS},route_probe=n["route_probe"]))
    require(all(n[k]==outer["namespace"][k] for k in NET_FIELDS),"native_namespace_binding")
    require(all(n[k] is True for k in ("new_model_inference","launch_attempted","pins_unchanged"))
            and all(n[k] is False for k in ("approval","formal_offline_gate","formal_quality_gate"))
            and type(n["exit_code"]) is int and n["exit_code"]==0
            and type(n["wsl_available_bytes"]) is int and n["wsl_available_bytes"]>=m.MIN_RAM
            and type(n["wsl_disk_free_bytes"]) is int and n["wsl_disk_free_bytes"]>=GIB
            and type(n["elapsed_s"]) in (int,float) and math.isfinite(n["elapsed_s"]) and n["elapsed_s"]>0
            and all(hex64(n[k]) for k in ("stdout_sha256","stderr_sha256","request_sha256"))
            and n["missing_dependencies"]==[] and n["model_status"]=="untrusted_decision_validated"
            and n["runner_status"]=="unvalidated_model_output","native_result")
    ls.validate_worker_metrics(n["stages_resources"],"0.6b","choice-detail")
    require(n["artifact_manifest"]==n["stages_resources"]["artifact_manifest"]==ls.verified_files("0.6b")
            and n["stages_resources"]["runtime"]=={k:versions[k] for k in ("torch","transformers")},"native_runtime_binding")

def validate_success(folder,c,a,expected,source):
    mode=a["mode"];attempt=a["attempt"]
    validate_admission(a,mode,attempt,source)
    require(isinstance(c,dict) and set(c)==COMMON|(INSTALL_FIELDS if mode=="install" else {"native_result"}),
            "success_fields")
    require(c["mode"]==mode and type(c["attempt"]) is int and c["attempt"]==attempt
            and c["source_sha256"]==source and c["admission_sha256"]==expected
            and all(type(c[k]) is type(v) and c[k]==v for k,v in FLAGS.items()),"success_binding")
    validate_network(c)
    for k in ("installed","dependency_closure_verified","import_abi_verified","rights_receipt_verified","install_admitted"):
        require(c[k] is (mode=="install"),"success_flags")
    require(c["new_model_inference"] is (mode=="infer") and c["launch_attempted"] is (mode=="infer"),"launch_flags")
    if mode=="infer":
        _,prior=install_receipt(attempt,a["install_sha256"])
        validate_stages(c,("inference_admission","model_launch"),m.MIN_RAM)
        validate_processes(c,("native_model",))
        validate_native(c["native_result"],c,prior["package_versions"])
        return
    require(c["lock_sha256"]==a["lock_sha256"] and c["rights_sha256"]==a["rights_sha256"]
            and c["redistribution_permission_verified"] is False,"authorization_binding")
    lock=read_pin(wh.ROOT/"wheelhouse.lock.json",a["lock_sha256"],65536)
    require(set(lock)=={"schema","target","roots","wheels"} and type(lock["schema"]) is int
            and lock["schema"]==2 and lock["target"]==closure.TARGET and lock["roots"]==sorted(closure.ROOTS),"lock_schema")
    rows=lock["wheels"];v=versions(rows)
    require(c["package_versions"]==v,"package_versions")
    cl=read_pin(folder/"closure.json",c["closure_sha256"])
    require(cl["lock_sha256"]==a["lock_sha256"] and cl["dependency_closure_verified"] is True
            and cl["wheel_identity_verified"] is True and cl["install_admitted"] is False
            and cl["installed"] is False and cl["import_abi_verified"] is False
            and cl["formal_offline_gate"] is False and cl["formal_quality_gate"] is False
            and [{k:r[k] for k in ("name","version","filename","sha256","size")} for r in cl["rows"]]
            ==sorted(rows,key=lambda r:r["name"]),"closure_binding")
    validate_rights(read_pin(wh.ROOT/"local-execution-rights.json",a["rights_sha256"],262144),rows,a["lock_sha256"])
    require(c["requirements_sha256"]==hashlib.sha256(requirements(rows)).hexdigest()
            and sha(folder/"requirements.txt")==c["requirements_sha256"],"requirements_binding")
    require(set(c["records"])=={r["filename"] for r in rows},"record_census")
    for r in c["records"].values():
        require(set(r)=={"files","unpacked_bytes","record_sha256"} and type(r["files"]) is int
                and 0<r["files"]<=closure.MAX_ENTRIES and type(r["unpacked_bytes"]) is int
                and 0<r["unpacked_bytes"]<=closure.MAX_UNPACKED and hex64(r["record_sha256"]),"record_receipt")
    b=cl["budget"]
    require(type(b["archive_bytes"]) is int and b["archive_bytes"]==sum(r["size"] for r in rows)
            and type(b["declared_unpacked_bytes"]) is int and 0<b["declared_unpacked_bytes"]<=closure.MAX_UNPACKED
            and sum(r["unpacked_bytes"] for r in c["records"].values())<=b["declared_unpacked_bytes"],"closure_budget")
    validate_stages(c,("closure","record","bootstrap","pip","pip_check","abi","inventory"),
                    large_disk=b["declared_unpacked_bytes"]*2+b["archive_bytes"]+GIB)
    validate_processes(c,("bootstrap","pip","pip_check","abi"))
    validate_abi(c["abi"],v,folder/"venv")
    t=c["venv_identity"]
    require(set(t)=={"files","bytes","symlinks","tree_sha256"} and type(t["files"]) is int
            and 0<t["files"]<=closure.MAX_ENTRIES and type(t["bytes"]) is int
            and 0<t["bytes"]<=closure.MAX_UNPACKED+256*1024**2
            and type(t["symlinks"]) is int and 0<=t["symlinks"]<=1 and hex64(t["tree_sha256"])
            and c["interpreter_sha256"]==receipt.PY_SHA
            and sha(folder/"venv/bin/python")==receipt.PY_SHA,"venv_receipt")

def install_receipt(attempt,expected):
    folder=out("install",attempt)
    h=read_pin(folder/"evidence.json",expected)
    require(set(h)==set(FLAGS)|{"mode","attempt","installed","new_model_inference","host","disk_free_bytes",
            "admission_sha256","source_sha256","child_exit_code","child","child_sha256"}
            and all(type(h[k]) is type(v) and h[k]==v for k,v in FLAGS.items())
            and h["installed"] is True and h["new_model_inference"] is False
            and type(h["child_exit_code"]) is int and h["child_exit_code"]==0
            and h["mode"]=="install" and type(h["attempt"]) is int and h["attempt"]==attempt,"install_receipt")
    source=sources()
    a=read_pin(folder/"admission.json",h["admission_sha256"])
    require(h["source_sha256"]==source and h["host"]==a["host"] and h["disk_free_bytes"]==a["disk_free_bytes"],"install_host_binding")
    c=read_pin(folder/"child.json",h["child_sha256"])
    require(h["child"]==c,"install_child_binding")
    validate_success(folder,c,a,h["admission_sha256"],source)
    return folder,c

def infer(folder,a,report):
    sample(folder,report,"inference_admission",ram=m.MIN_RAM)
    installed,c=install_receipt(a["attempt"],a["install_sha256"])
    venv=installed/"venv";exe=venv/"bin/python"
    require(tree_identity(venv)==c["venv_identity"] and sha(exe)==receipt.PY_SHA,"installed_venv_changed")
    target()
    env=env_for(folder)
    sample(folder,report,"model_launch",ram=m.MIN_RAM)
    report["launch_attempted"]=True
    child=ls.strict_json(call([str(exe),"-B","-s",str(ROOT/"tools/offline_qwen_native.py"),
                             "--native-child",report["namespace"]["parent_namespace"]],env,370,report,"native_model"))
    report["native_result"]=child
    validate_native(child,report,c["package_versions"])
    require(tree_identity(venv)==c["venv_identity"] and sources()==a["source_sha256"],"inference_post_pins")
    report["new_model_inference"]=True

def validate_network(c):
    net=c["namespace"];probe=c["route_probe"]
    require(set(net)=={"parent_namespace","child_namespace","interfaces","ipv4_routes","ipv6_nonloopback_usable_routes"}
            and all(isinstance(net[k],str) and re.fullmatch(r"net:\[\d+\]",net[k]) for k in ("parent_namespace","child_namespace"))
            and net["parent_namespace"]!=net["child_namespace"] and net["interfaces"]==["lo"]
            and all(type(net[k]) is int and net[k]==0 for k in ("ipv4_routes","ipv6_nonloopback_usable_routes"))
            and set(probe)=={"ipv4","ipv6"} and all(type(v) is int and v in receipt.LINUX_ROUTE_ERRORS for v in probe.values()),"network_receipt")

def child(mode,attempt,parent,expected):
    folder=out(mode,attempt)
    report=dict(FLAGS,mode=mode,attempt=attempt,admission_sha256=expected,installed=False,
                new_model_inference=False,dependency_closure_verified=False,import_abi_verified=False,
                rights_receipt_verified=False,install_admitted=False,launch_attempted=False)
    try:
        report.update(namespace=wh.namespace(parent),route_probe=m.route_probe())
        a=read_pin(folder/"admission.json",expected)
        validate_admission(a,mode,attempt,sources())
        report["source_sha256"]=a["source_sha256"]
        target()
        if mode=="install":
            install(folder,a,report)
        else:
            require(a["host"]["available_ram_bytes"]>=m.MIN_RAM,"host_model_ram")
            infer(folder,a,report)
        validate_success(folder,report,a,expected,sources())
        require(sha(folder/"admission.json")==expected,"admission_changed")
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError,zipfile.BadZipFile,csv.Error) as e:
        report.update(installed=False,new_model_inference=False,install_admitted=False)
        report["failure"]=str(e) if type(e) is ValueError and str(e).isascii() and len(str(e))<120 else type(e).__name__
    bootstrap.write_new(folder/"child.json",report)
    print(json.dumps(report,sort_keys=True,allow_nan=False))
    return 0 if (report["installed"] if mode=="install" else report["new_model_inference"]) else 2

def host(mode,attempt,lock_sha,rights_sha,install_sha):
    from openvino_reference import resource_gate
    folder=out(mode,attempt);folder.mkdir(parents=True,exist_ok=False)
    report=dict(FLAGS,mode=mode,attempt=attempt,installed=False,new_model_inference=False)
    try:
        g=resource_gate();disk=shutil.disk_usage(ROOT).free
        report.update(host=g,disk_free_bytes=disk)
        require(bootstrap.admitted(g,disk),"host_resource_refused")
        if mode=="infer":
            require(g["available_ram_bytes"]>=m.MIN_RAM,"host_model_ram")
        source=sources()
        a=dict(mode=mode,attempt=attempt,host=g,disk_free_bytes=disk,source_sha256=source,
               lock_sha256=lock_sha,rights_sha256=rights_sha,install_sha256=install_sha)
        expected=bootstrap.write_new(folder/"admission.json",a)
        report.update(admission_sha256=expected,source_sha256=source)
        p=subprocess.run(["wsl.exe","-d","Ubuntu","--","bash",
            "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_install.sh",mode,str(attempt),expected],
            capture_output=True,timeout=920)
        report["child_exit_code"]=p.returncode
        c=ls.strict_json(p.stdout)
        require(c==ls.strict_json((folder/"child.json").read_bytes()),"child_receipt_mismatch")
        report.update(child=c,child_sha256=sha(folder/"child.json"))
        require(p.returncode==0 and c["mode"]==mode and c["attempt"]==attempt and type(c["attempt"]) is int
                and c["admission_sha256"]==expected and c["source_sha256"]==source
                and all(c[k] is v for k,v in FLAGS.items() if type(v) is bool)
                and type(c["external_llm_calls"]) is int and c["external_llm_calls"]==0,"child_refused")
        require(read_pin(folder/"admission.json",expected)==a,"host_admission_changed")
        validate_success(folder,c,a,expected,source)
        require(sources()==source and sha(folder/"admission.json")==expected,"host_post_pins")
        if mode=="install":
            require(all(c.get(k) is True for k in ("installed","install_admitted","rights_receipt_verified",
                    "dependency_closure_verified","import_abi_verified")) and c["new_model_inference"] is False
                    and c["lock_sha256"]==lock_sha and c["rights_sha256"]==rights_sha
                    and sha(folder/"venv/bin/python")==receipt.PY_SHA
                    and hex64(c["venv_identity"]["tree_sha256"]),"install_receipt_invalid")
            report["installed"]=True
        else:
            require(c["new_model_inference"] is True and c["launch_attempted"] is True
                    and c["native_result"]["new_model_inference"] is True,"native_receipt_invalid")
            ls.validate_worker_metrics(c["native_result"]["stages_resources"],"0.6b","choice-detail")
            report["new_model_inference"]=True
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as e:
        report["failure"]=str(e) if type(e) is ValueError and str(e).isascii() and len(str(e))<120 else type(e).__name__
    digest=bootstrap.write_new(folder/"evidence.json",report)
    print(json.dumps(dict(report,evidence_sha256=digest),sort_keys=True,allow_nan=False))
    return 0 if (report["installed"] if mode=="install" else report["new_model_inference"]) else 2

class Tests(unittest.TestCase):
    def test_receipt_rejects_sparse_success(self):
        source={"fixture":"a"*64}
        a=dict(mode="install",attempt=1,host=dict(admitted=True,cpu_percent=10,available_ram_bytes=4*GIB,
                gpu_observation=[dict(total_mib=8192,used_mib=1,utilization_percent=0)]),
                disk_free_bytes=20*GIB,source_sha256=source,lock_sha256="b"*64,rights_sha256="c"*64,install_sha256=None)
        validate_admission(a,"install",1,source)
        with self.assertRaises(ValueError):
            validate_success(ROOT,{"installed":True},a,"d"*64,source)
        for k,v in (("attempt",True),("rights_sha256",None),("install_sha256","e"*64)):
            with self.assertRaises(ValueError):
                validate_admission(dict(a,**{k:v}),"install",1,source)
        with self.assertRaises(ValueError):
            validate_native({"new_model_inference":True},{},{})

    def test_rights_and_requirements(self):
        rows=[dict(name=n,version={"torch":"2.11.0+cpu","transformers":"5.8.0"}.get(n,"1.0"),
                   filename=n+".whl",sha256="a"*64) for n in sorted(closure.ROOTS)]
        h="b"*64
        r=[dict(filename=x["filename"],sha256=x["sha256"],source_url=
            ("https://download.pytorch.org/whl/cpu/" if x["name"]=="torch" else "https://files.pythonhosted.org/packages/a/")
            +x["filename"],license_expression="fixture",local_execution_authorized=True,
            redistribution_authorized=False,approval_reference="synthetic") for x in rows]
        doc=dict(schema=1,scope="local-install-only",lock_sha256=h,rows=r)
        self.assertTrue(validate_rights(doc,rows,h))
        self.assertIn(b"torch==2.11.0+cpu --hash=sha256:",requirements(rows))
        import copy
        for change in (dict(local_execution_authorized=1),dict(source_url="https://example.test/x.whl"),
                       dict(sha256="c"*64),dict(approval_reference="")):
            bad=copy.deepcopy(doc);bad["rows"][0].update(change)
            with self.assertRaises(ValueError):validate_rights(bad,rows,h)
        with self.assertRaises(ValueError):validate_rights(doc,rows,"c"*64)
    @unittest.skipUnless(sys.platform=="linux","Linux filesystem contract")
    def test_record(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fixture.whl";name="fixture-1.0.dist-info/RECORD";data=b"hello"
            digest=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            def make(record):
                with zipfile.ZipFile(p,"w") as z:
                    z.writestr("fixture.py",data);z.writestr(name,record)
                return dict(name="fixture",version="1.0",size=p.stat().st_size,sha256=sha(p))
            self.assertEqual(verify_record(p,make("fixture.py,sha256="+digest+",5\n"+name+",,\n"))["files"],2)
            with self.assertRaises(ValueError):verify_record(p,make("fixture.py,sha256="+digest+",4\n"+name+",,\n"))
            with self.assertRaises(ValueError):verify_record(p,make(name+",,\n"))
    def test_network(self):
        c=dict(namespace=dict(parent_namespace="net:[1]",child_namespace="net:[2]",interfaces=["lo"],ipv4_routes=0,
            ipv6_nonloopback_usable_routes=0),route_probe=dict(ipv4=101,ipv6=99))
        validate_network(c)
        for bad in (0,False,10051):
            with self.assertRaises(ValueError):validate_network(dict(c,route_probe=dict(ipv4=bad,ipv6=99)))

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true")
    g.add_argument("--infer",action="store_true");g.add_argument("--native-child",nargs=4)
    p.add_argument("--attempt",type=int,default=1);p.add_argument("--lock-sha256")
    p.add_argument("--rights-sha256");p.add_argument("--install-sha256")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.native_child:
        mode,i,parent,h=a.native_child
        require(sys.platform=="linux","Linux only")
        return child(mode,int(i),parent,h)
    require(os.name=="nt","Windows host only")
    return host("infer" if a.infer else "install",a.attempt,a.lock_sha256,a.rights_sha256,a.install_sha256)

if __name__=="__main__":
    sys.exit(main())

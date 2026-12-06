#!/usr/bin/env python3
"""Structural preflight for externally resolved dependency claims, not a solver.
Only fixed public evidence and caller-provided metadata bytes are accepted.
No wheel, environment, native binary or model access.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

BASE = "8c2bbbcbe9f700051ed3023ec47e8ac477e5af32"
ROOT = Path(__file__).resolve().parents[1]
PINS = {
 "docs/evidence/g0-fixed-wheel-lock-projection.json": ("ad47128799ef401dd03431ccbf57529a9d7ee4b2","861c570fa84bfe2fd6100f8aeb376472ccc391f963c4df2403c629245484bf48"),
 "docs/evidence/g0-pep658-dependency-declarations-20261206.json": ("74162d93dcf4cbe3db7ae5476053849633708e1a","d200e75ed23c019a9a3ec5248949cb839690b6d17fc53afb016e060f39ef50a0"),
 "docs/evidence/g0-runtime-configuration-20261206.json": ("4864af07d72fd3701af7e0b37b27c146ca3eeed8","7adb3dc9c5882d1d4283b10d824313b2cb484e79bc561a548643672d7f0c75c8"),
 "docs/evidence/g0-selected-dependency-graph-20261206.json": ("bf020a851546a1d230b188eb21c6aff5d7a84b41","1f7743e6b55b511ac7abb1087d8a45aab4d3ca3adfbeb52de7dae81500240beb"),
 "tools/g0_selected_dependency_graph.py": ("0f47aa148034371bde84c9c9b620640042710dbb","4921e4e7e8e117374ea16aef533b861b1ed0e34237e4d1742a2ff452b78b7a1d"),
 "tools/g0_pep658_dependency_evidence.py": ("b20fb8ac1826dc1227048351e1718cae977637c1","c56c1ce69d3a718ac5cd00a71522e99e91e3efc80736c5f6364622710f25076f"),
 "tools/native_runtime_admitted_install.py": ("aaef896f515ff6900c0f63f72a32fd98dcf7470d","ef656e019927d2d831220e924c04743038fd75e59906a8d95eaba489a52d2a4d"),
 "tools/native_runtime_wheelhouse.py": ("69b39e31e65558a5af7dfb240648673681584811","33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e"),
}
LOCK = "22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
LIMIT = 2*1024*1024
ENV_KEYS = "implementation_name implementation_version os_name platform_machine platform_python_implementation platform_release platform_system platform_version python_full_version python_version sys_platform".split()

def require(ok,why):
    if not ok: raise ValueError(why)

def sha(b): return hashlib.sha256(b).hexdigest()

def digest(v):
    return type(v) is str and re.fullmatch("[0-9a-f]{64}",v) is not None and v!="0"*64

def norm(v):
    require(type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*",v) is not None,"name")
    return re.sub(r"[-_.]+","-",v).lower()

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate JSON key")
        d[k]=v
    return d

def reject(_): raise ValueError("nonfinite JSON")

def parse(b):
    require(type(b) is bytes and 0<len(b)<=LIMIT,"metadata size")
    return json.loads(b.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject)

def obj(d,keys):
    require(type(d) is dict and set(d)==set(keys.split()),"schema")

def bounded_read(path):
    """Read explicitly supplied metadata only; reject links and nonregular files."""
    path = Path(os.path.abspath(path))
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not
                (getattr(info,"st_file_attributes",0) & 0x400),"symlink/reparse path")
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=LIMIT,"metadata file size/type")
    flags = os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as f:
        opened = os.fstat(f.fileno())
        require(stat.S_ISREG(opened.st_mode) and os.path.samestat(before,opened),"metadata file changed")
        b=f.read(LIMIT+1)
        after=os.fstat(f.fileno())
        require(opened.st_size==after.st_size==len(b) and opened.st_mtime_ns==after.st_mtime_ns,"metadata file changed")
    require(0<len(b)<=LIMIT,"metadata size")
    return b

def fixed_read(path):
    p=Path(path)
    require(path in PINS and not p.is_absolute() and ".." not in p.parts,"fixed source path")
    full=ROOT/p
    require(full.resolve(strict=True)==full,"fixed source symlink/path")
    return bounded_read(full)

def load_fixed():
    docs={}
    for path,(blob,h) in PINS.items():
        b=fixed_read(path)
        require(len(b)<=LIMIT and sha(b)==h and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==blob,"fixed source pin")
        if path.endswith(".json"): docs[Path(path).name]=parse(b)
    lock=docs["g0-fixed-wheel-lock-projection.json"]
    pep=docs["g0-pep658-dependency-declarations-20261206.json"]
    graph=docs["g0-selected-dependency-graph-20261206.json"]
    config=docs["g0-runtime-configuration-20261206.json"]
    require(lock["lock_sha256"]==pep["lock_sha256"]==LOCK and lock["rows"]==graph["python"]["candidate_nodes"],"lock/graph binding")
    nodes={norm(r["name"]):r for r in lock["rows"]}
    meta={norm(r["name"]):r for r in pep["rows"]}
    require(len(nodes)==len(meta)==35 and nodes.keys()==meta.keys(),"candidate census")
    for n,r in nodes.items():
        m=meta[n]
        require((m["version"],m["filename"],m["wheel_sha256"])==(r["version"],r["filename"],r["lock_sha256"]),"sidecar artifact binding")
    roots={k:sorted(norm(x) for x in config["dependency_source_linkage"][k]["runtime_roots"]) for k in ("qwen_generation","bekko_embedding")}
    roots["historical_admission"]=sorted(norm(x) for x in graph["python"]["historical_admission_required"])
    return nodes,meta,roots

def validate(*, receipt_bytes, receipt_sha256, target_bytes, target_sha256):
    require(all(type(b) is bytes and 0<len(b)<=LIMIT for b in (receipt_bytes,target_bytes)),"metadata size/type")
    require(digest(receipt_sha256) and digest(target_sha256) and sha(receipt_bytes)==receipt_sha256 and sha(target_bytes)==target_sha256,"external pin")
    nodes,meta,profiles=load_fixed()
    t=parse(target_bytes);r=parse(receipt_bytes)
    obj(t,"schema profile target environment roots extras")
    require(type(t["schema"]) is int and t["schema"]==1 and t["profile"] in profiles and t["target"]=="linux-x86_64-cp312","target/profile")
    obj(t["environment"]," ".join(ENV_KEYS))
    env=t["environment"]
    require(all(type(v) is str and 0<len(v)<=256 for v in env.values()),"environment values")
    require(all(env[k]==v for k,v in {"implementation_name":"cpython","os_name":"posix","platform_machine":"x86_64","platform_python_implementation":"CPython","platform_system":"Linux","python_version":"3.12","sys_platform":"linux"}.items()) and re.fullmatch(r"3\.12\.\d+",env["python_full_version"]) and env["implementation_version"]==env["python_full_version"],"target environment")
    require(t["roots"]==profiles[t["profile"]],"root census")
    require(t["extras"]=={},"extras unsupported; fail closed")
    require(set(t["roots"])<=nodes.keys(),"missing profile roots")
    obj(r,"schema evidence_kind target_sha256 lock_sha256 nodes decisions native_scope runtime_scope")
    require(type(r["schema"]) is int and r["schema"]==1 and r["evidence_kind"] in ("synthetic","external-claim") and r["target_sha256"]==target_sha256 and r["lock_sha256"]==LOCK,"receipt binding")
    require(r["native_scope"]=="unverified" and r["runtime_scope"]=="unverified","native/runtime promotion")
    require(type(r["nodes"]) is list and len(r["nodes"])<=35,"node census")
    selected={}
    for n in r["nodes"]:
        obj(n,"name version filename wheel_sha256 metadata_sha256 python_decision")
        k=n["name"]
        require(type(k) is str and k in nodes and k not in selected,"unknown/duplicate node")
        m=meta[k]
        require((n["version"],n["filename"],n["wheel_sha256"],n["metadata_sha256"])==(m["version"],m["filename"],m["wheel_sha256"],m["metadata_sha256"]),"artifact identity")
        require(n["python_decision"]=="compatible-external-claim","Requires-Python unresolved")
        selected[k]=n
    require(set(t["roots"])<=selected.keys(),"missing roots")
    # Every declaration of every selected parent must have exactly one decision.
    # Index, literal requirement and destination bind duplicate textual rows too.
    expected={(k,i):s for k in selected for i,s in enumerate(meta[k]["requires_dist"])}
    require(type(r["decisions"]) is list and len(r["decisions"])==len(expected),"edge census")
    seen=set(); adj={k:set() for k in selected}
    for e in r["decisions"]:
        obj(e,"parent index requirement child marker_decision version_decision")
        require(type(e["parent"]) is str and type(e["index"]) is int,"edge identity")
        key=(e["parent"],e["index"])
        require(key in expected and key not in seen and e["requirement"]==expected[key],"unknown/duplicate edge")
        seen.add(key)
        req=expected[key]
        match=re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)",req)
        require(match is not None and e["child"]==norm(match.group(1)),"edge destination")
        require(e["marker_decision"] in ("active","inactive"),"unresolved marker")
        if ";" not in req: require(e["marker_decision"]=="active","unconditional edge inactive")
        if e["marker_decision"]=="active":
            require("@" not in req and "[" not in req.split(";",1)[0],"active direct reference/extra unsupported")
            require(e["child"] in selected,"missing active child")
            require(e["version_decision"]=="compatible-external-claim","unresolved version")
            adj[e["parent"]].add(e["child"])
        else: require(e["version_decision"]=="not-applicable","inactive version")
    reached=set(t["roots"]);todo=list(reached)
    while todo:
        for child in adj[todo.pop()]-reached:
            reached.add(child);todo.append(child)
    require(reached==selected.keys(),"extraneous unreachable nodes")
    return {"structural_metadata_consistent":True,"evidence_kind":r["evidence_kind"],"selected_nodes":len(selected),"declaration_edges":len(expected),
            "active_declaration_edges":sum(e["marker_decision"]=="active" for e in r["decisions"]),
            "unique_active_graph_edges":sum(map(len,adj.values())),
            "marker_version_semantics_verified":False,"target_environment_authenticated":False,
            "selected_closure_verified":False,"native_linkage_verified":False,"runtime_verified":False,
            "artifact_bytes_verified":False,"sbom_verified":False,"execution_permission":False,
            "redistribution_permission":False,"formal_g0_accepted":False}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-source-pins",action="store_true")
    parser.add_argument("--receipt",type=Path)
    parser.add_argument("--receipt-sha256")
    parser.add_argument("--target",type=Path)
    parser.add_argument("--target-sha256")
    a=parser.parse_args(argv)
    values=(a.receipt,a.receipt_sha256,a.target,a.target_sha256)
    if a.check_source_pins:
        if any(v is not None for v in values): parser.error("source check mode only")
    elif not all(v is not None for v in values) or not all(digest(v) for v in (a.receipt_sha256,a.target_sha256)):
        parser.error("two metadata files and explicit SHA256 pins required")
    try:
        if a.check_source_pins:
            load_fixed()
            result={"fixed_source_pins_verified":len(PINS),"selected_closure_verified":False,"formal_g0_accepted":False}
        else:
            result=validate(receipt_bytes=bounded_read(a.receipt),receipt_sha256=a.receipt_sha256,
                            target_bytes=bounded_read(a.target),target_sha256=a.target_sha256)
    except (ValueError,OSError,TypeError,KeyError,RecursionError):
        print("metadata verification rejected",file=sys.stderr)
        return 1
    print(json.dumps(result,sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())


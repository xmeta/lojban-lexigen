#!/usr/bin/env python3
"""Verify fixed public project/private-Rust boundary evidence, not permissions."""
import base64
import hashlib
import json
import re
import tomllib
from collections import defaultdict
from pathlib import Path

EVIDENCE = Path(__file__).resolve().parents[1] / "docs/evidence/g0-project-private-boundary-20261206.json"
RAW_SHA256 = "e23e6c7e2afdf90bfb17290fcbadaf32cbf45be7213e1dbc7ac198853c4d14d3"
CANONICAL_SHA256 = "98585553e53004575fee7df3c4bb05aeddba3001a1677723ce4548b82eddc08c"
TREES = [
    ("e3570bf2991884792cea2e0818e702121c6193b7", "0e023ec10b521805838957179a24d9f02b72f4f5", 229, 221),
    ("cad0568b38a2af04c05571f0b91ad19f77dde25f", "18a75be33df78c4b22f64e05ce32e4b36628a5e8", 242, 234),
]
SOURCES = {
    "Cargo.toml": ("4bf15c62c23ea84860e426ceee0dcd840c8962bd", "eebe4900a43915fd6d9bc393d5e2549eea89928db54fc38b21e532c2da4dbc61"),
    "Cargo.lock": ("c1ddd32565162b2d52720429fbcf7e47bf6c24e2", "07be4169a10fbdd164830f199e17913786130b7800a7626ca08e9b5bc6c42dde"),
    "docs/adr/0001-private-validation-boundary.md": ("353f644feedece11c0a7bb01af381052a9bd185e", "4e95ec78ddc85552646ed1a233093055e9171a34d5589cf12a633b4bfc803066"),
    "docs/adr/0002-selective-jbotci-reuse.md": ("d7ae609a6526262490a7fed5bcd88aa030eaac17", "c02a57b8d18492984b7feb39e09c3ceb73b1e22e5aa5b20adae70d294caab457"),
}
PERMISSIONS = frozenset(("project_license_confirmed", "private_asset_use_authorized",
    "private_asset_redistribution_authorized", "private_api_verified", "private_reuse_verified",
    "formal_g0_accepted"))
SCOPE = "Exact public Git tree paths, manifest/lock and ADR declarations only; no legal determination or private asset inspection."
LICENSE_NAME = re.compile(r"^(?:licen[cs]e|copying|notice|authors?|copyright)(?:[._-]|$)", re.I)
HEX = re.compile(r"[0-9a-f]{40}")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def reject_constant(value):
    raise ValueError("nonfinite JSON constant: " + value)

def git_hash(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def verify_tree(tree, expected):
    commit, root, count, blobs = expected
    require(set(tree) == {"commit","sha","truncated","entries"}, "tree schema")
    require(tree["commit"] == commit and tree["sha"] == root and tree["truncated"] is False,
            "tree identity or completeness")
    require(len(tree["entries"]) == count, "tree count")
    entries = {}
    groups = defaultdict(list)
    for e in tree["entries"]:
        require(set(e) == {"path","mode","type","sha"}, "entry schema")
        path = e["path"]
        require(isinstance(path,str) and all(p not in ("",".","..") for p in path.split("/"))
                and "\\" not in path and "\0" not in path, "invalid tree path")
        require(path not in entries, "duplicate tree path")
        require(e["type"] in ("tree","blob") and
                e["mode"] in (("040000",) if e["type"] == "tree" else ("100644","100755","120000")),
                "unexpected tree type/mode")
        require(bool(HEX.fullmatch(e["sha"])), "entry hash")
        entries[path] = e
        parent, _, name = path.rpartition("/")
        groups[parent].append((name,e))
    require(sum(e["type"] == "blob" for e in entries.values()) == blobs,"blob count")
    for parent in groups:
        if parent:
            require(parent in entries and entries[parent]["type"] == "tree", "orphan tree entry")
    visited = set()
    def rebuild(parent):
        data = bytearray()
        for name,e in sorted(groups[parent], key=lambda pair:
                (pair[0] + ("/" if pair[1]["type"] == "tree" else "")).encode("utf-8")):
            visited.add(e["path"])
            child = rebuild(e["path"]) if e["type"] == "tree" else e["sha"]
            require(child == e["sha"], "subtree hash")
            data.extend(e["mode"].lstrip("0").encode()+b" "+name.encode()+b"\0"+bytes.fromhex(child))
        return git_hash("tree", bytes(data))
    require(rebuild("") == root and len(visited)==count,"root tree hash")
    require(not any(LICENSE_NAME.match(p.rsplit("/",1)[-1]) for p in entries),
            "license/notice/author filename detected")
    require({p for p in entries if p.rsplit("/",1)[-1] in ("Cargo.toml","Cargo.lock")}
            == {"Cargo.toml","Cargo.lock"}, "Cargo manifest census")
    for path,(blob,_) in SOURCES.items():
        require(entries[path]["type"]=="blob" and entries[path]["sha"]==blob,"tree source binding")
    return entries

def verify_semantics(doc):
    require(set(doc)=={"sources","trees","diff","scope","permissions"},"evidence schema")
    require(doc["scope"]==SCOPE,"scope changed")
    require(set(doc["permissions"])==PERMISSIONS and all(v is False for v in doc["permissions"].values()),
            "permission promotion")
    require(len(doc["trees"])==2,"tree census")
    old,new = [verify_tree(t,e) for t,e in zip(doc["trees"],TREES)]
    diff = doc["diff"]
    require(set(diff)=={"base","head","status","ahead_by","behind_by","total_commits","files"},"diff schema")
    require((diff["base"],diff["head"],diff["status"],diff["ahead_by"],diff["behind_by"],diff["total_commits"])
            ==(TREES[0][0],TREES[1][0],"ahead",1,0,1),"diff identity")
    changes = {}
    for p in old.keys() | new.keys():
        a,b = old.get(p),new.get(p)
        if a==b or (a and b and a["type"]==b["type"]=="tree"):
            continue
        require(not ((a and a["type"]=="tree") or (b and b["type"]=="tree")),"directory change unsupported")
        changes[p] = "added" if not a else "removed" if not b else "modified"
    require(all(set(f)=={"path","status"} for f in diff["files"]),"diff row schema")
    require(len(diff["files"])==len(changes)==18 and
            {f["path"]:f["status"] for f in diff["files"]}==changes,"diff/tree mismatch")
    require(set(doc["sources"])==set(SOURCES),"source census")
    decoded = {}
    for path,(blob,digest) in SOURCES.items():
        entry=doc["sources"][path]
        require(set(entry)=={"blob","b64"},"source schema")
        raw=base64.b64decode(entry["b64"],validate=True)
        require(entry["blob"]==blob==git_hash("blob",raw) and sha(raw)==digest,"source pin")
        decoded[path]=raw.decode("utf-8")
    manifest=tomllib.loads(decoded["Cargo.toml"])
    require(set(manifest)=={"package","dependencies"},"Cargo manifest sections")
    require(not (set(manifest["package"]) & {"license","license-file","repository","authors"}),"package attribution metadata")
    require(set(manifest["dependencies"])=={"rusqlite","serde","serde_json","sha2"},"direct dependency boundary")
    require(all(isinstance(v,str) or (isinstance(v,dict) and set(v)<={"version","features"})
                for v in manifest["dependencies"].values()),"nonregistry dependency declaration")
    lock=tomllib.loads(decoded["Cargo.lock"])
    require(lock["version"]==4 and set(lock)=={"version","package"},"lock schema")
    require(len(lock["package"])==49,"lock census")
    local=[p for p in lock["package"] if "source" not in p]
    require(len(local)==1 and local[0]["name"]=="lexigen","unexpected local crate")
    require(all(p.get("source")=="registry+https://github.com/rust-lang/crates.io-index"
                for p in lock["package"] if "source" in p),"nonregistry lock source")
    # ADR interpretation is bounded to these exact bytes; no rights are inferred.
    require("状態: 提案" in decoded["docs/adr/0001-private-validation-boundary.md"]
            and "必須依存やvendor化をしない" in decoded["docs/adr/0001-private-validation-boundary.md"],
            "ADR0001 boundary")
    require("個別backend採否は未完了" in decoded["docs/adr/0002-selective-jbotci-reuse.md"]
            and "外部ソースの導入自体は別ADR" in decoded["docs/adr/0002-selective-jbotci-reuse.md"],
            "ADR0002 boundary")
    return {"tree_counts":[229,242],"blob_counts":[221,234],"diff_files":18,
            "license_named_paths":0,"cargo_direct_dependencies":4,"cargo_lock_packages":49,
            "git_or_private_cargo_dependency_declarations":0,
            "project_license":"BLOCKED","private_rust_assets":"BLOCKED",
            "permissions":dict(doc["permissions"]),"scope":SCOPE}

def verify(raw):
    require(len(raw)<200000,"evidence size")
    doc=json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject_constant)
    require(sha(raw)==RAW_SHA256,"raw evidence pin")
    require(sha(canonical(doc))==CANONICAL_SHA256,"canonical evidence pin")
    return verify_semantics(doc)

if __name__=="__main__":
    print(json.dumps(verify(EVIDENCE.read_bytes()),sort_keys=True,indent=2))


"""Read-only Cargo lock/cache inventory; metadata, not a license grant."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
import tomllib
import tempfile
import unittest

ROOT=Path(__file__).resolve().parent.parent
LOCK=ROOT/"Cargo.lock"
CACHE=ROOT/".local-slice-j/cargo-linux-home/registry/cache/index.crates.io-1949cf8c6b5b557f"
OUT=ROOT/".local-slice-m/release-dependencies-v2/evidence.json"
LOCK_SHA="07be4169a10fbdd164830f199e17913786130b7800a7626ca08e9b5bc6c42dde"
PRIOR_SHA="3d6c18c768600eef2d779881443996562dc9004b4813a44b9cf460b5c24d23b8"
MAX_ARCHIVE=64*1024**2; MAX_MANIFEST=256*1024

def require(ok,reason):
    if not ok:raise ValueError(reason)

def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024**2),b""):h.update(chunk)
    return h.hexdigest()

def audit(lock,cache):
    raw=lock.read_bytes()
    require(len(raw)<=1024**2,"lock size")
    packages=tomllib.loads(raw.decode("utf-8"))["package"]
    rows=[];seen=set()
    for p in packages:
        name,version=p["name"],p["version"]
        require(all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.+-]+",v) and v not in (".","..") for v in (name,version)),"invalid package identity")
        identity=(name,version,p.get("source"))
        require(identity not in seen,"duplicate package identity");seen.add(identity)
        if p.get("source") is None:continue
        require(p["source"]=="registry+https://github.com/rust-lang/crates.io-index","unsupported source")
        h=p.get("checksum")
        require(isinstance(h,str) and re.fullmatch("[0-9a-f]{64}",h),"missing locked checksum")
        row=dict(name=name,version=version,source=p["source"],locked_sha256=h,cache_status="missing",license_expression=None,license_file_declared=None,notice_members=[])
        path=cache/(name+"-"+version+".crate")
        if not path.exists():
            rows.append(row);continue
        require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=MAX_ARCHIVE,"invalid archive")
        require(digest(path)==h,"crate checksum mismatch")
        prefix=name+"-"+version+"/"
        with tarfile.open(path,"r:gz") as tar:
            entries={};total=0
            for member in tar:
                require(len(entries)<20000 and member.name not in entries,"archive membership limit")
                require(member.name.startswith(prefix) and all(k not in ("..","") for k in member.name[len(prefix):].split("/")),"unexpected archive path")
                require(member.isfile() or member.isdir(),"unsupported archive member")
                total+=member.size
                require(total<=512*1024**2,"archive expansion bound")
                entries[member.name]=member
            manifest=entries.get(prefix+"Cargo.toml")
            require(manifest is not None and manifest.isfile() and manifest.size<=MAX_MANIFEST,"missing manifest")
            with tar.extractfile(manifest) as f:meta=tomllib.loads(f.read(MAX_MANIFEST+1).decode("utf-8"))["package"]
            require(meta["name"]==name and meta["version"]==version,"manifest identity mismatch")
            license=meta.get("license");license_file=meta.get("license-file")
            require(license is None or isinstance(license,str),"invalid license metadata")
            require(license_file is None or isinstance(license_file,str),"invalid license-file")
            notices=sorted(n[len(prefix):] for n,m in entries.items() if m.isfile() and re.match(r"(?i)^(license|licence|copying|notice|copyright|unlicense)([._-]|$)",n[len(prefix):]))
            row.update(cache_status="checksum_verified",archive_bytes=path.stat().st_size,license_expression=license,
                       license_file_declared=license_file,notice_members=notices,
                       declared_license_file_present=bool(license_file and prefix+license_file in entries and entries[prefix+license_file].isfile()))
        require(digest(path)==h,"crate changed during audit")
        rows.append(row)
    require(lock.read_bytes()==raw,"lock changed")
    return dict(scope="Cargo lock registry cache inventory; all lock entries, not target-linked SBOM",
                lock_sha256=hashlib.sha256(raw).hexdigest(),locked_registry_packages=len(rows),
                checksum_verified=sum(r["cache_status"]=="checksum_verified" for r in rows),
                missing_cache=sum(r["cache_status"]=="missing" for r in rows),
                metadata_license_present=sum(bool(r["license_expression"] or r["license_file_declared"]) for r in rows),
                notice_members_present=sum(bool(r["notice_members"]) for r in rows),rows=rows,
                license_compatibility_verified=False,redistribution_authorized=False,formal_release_gate=False)

def local_license_inventory():
    import local_semantic as ls
    llg=ROOT/".local-source-audit/public_domain.txt"
    require(digest(llg)=="9fb2ae1345252ba30999523a0980e1ae69795f5940d2fd9cea8a56c67be18a55","LLG declaration changed")
    models={}
    for key in ("0.6b","1.7b","4b"):
        p=ls.model_path(key)/"LICENSE"
        h=None
        if p.exists():h=ls.verify(p,*ls.files(key)["LICENSE"])
        models[key]=dict(license_file_verified=h is not None,license_file_sha256=h,
                         model_revision=ls.MODELS[key][1],redistribution_authorized=False)
    bekko={}
    for name in ("a8m","a25m"):
        base=ROOT/(".local-models/bekko-"+name)
        matches=[p for p in base.rglob("*") if p.is_file() and (p.name.lower().startswith("license") or p.name=="README.md")]
        bekko[name]=dict(local_license_or_readme_count=len(matches),terms_verified=False)
    return dict(llg_declaration_sha256=digest(llg),qwen=models,bekko=bekko,
                project_root_license_present=any((ROOT/n).is_file() for n in ("LICENSE","LICENSE.md","LICENSE.txt","COPYING")),
                rights_holder_authorization_verified=False)

class Tests(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);file=root/"fixture-1.0.0.crate"
            with tarfile.open(file,"w:gz") as tar:
                for name,data in (("Cargo.toml",b'[package]\nname="fixture"\nversion="1.0.0"\nlicense="MIT"\n'),("LICENSE",b"synthetic")):
                    m=tarfile.TarInfo("fixture-1.0.0/"+name);m.size=len(data);tar.addfile(m,io.BytesIO(data))
            lock=root/"Cargo.lock";lock.write_text('[[package]]\nname="fixture"\nversion="1.0.0"\nsource="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="'+digest(file)+'"\n')
            v=audit(lock,root);self.assertEqual(v["checksum_verified"],1);self.assertEqual(v["metadata_license_present"],1);self.assertFalse(v["redistribution_authorized"])
            file.rename(root/"retained.crate");self.assertEqual(audit(lock,root)["missing_cache"],1)
            file.write_bytes(b"tampered")
            with self.assertRaises(ValueError):audit(lock,root)

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True);g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true")
    a=p.parse_args()
    if a.self_test:raise SystemExit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    require(not OUT.parent.exists(),"new output required")
    require(digest(LOCK)==LOCK_SHA,"J lock pin mismatch")
    prior=OUT.parent.parent/"release-dependencies-v1/evidence.json"
    require(digest(prior)==PRIOR_SHA,"prior inventory pin mismatch")
    runner_sha=digest(Path(__file__))
    data=audit(LOCK,CACHE)
    data.update(prior_evidence_sha256=PRIOR_SHA,runner_sha256=runner_sha,local_license_inventory=local_license_inventory())
    require(digest(LOCK)==LOCK_SHA and digest(prior)==PRIOR_SHA and digest(Path(__file__))==runner_sha,"audit pins changed")
    OUT.parent.mkdir(parents=True,exist_ok=False)
    raw=(json.dumps(data,sort_keys=True,allow_nan=False)+"\n").encode()
    with OUT.open("xb") as f:f.write(raw)
    print(json.dumps({**{k:v for k,v in data.items() if k!="rows"},"evidence_sha256":hashlib.sha256(raw).hexdigest()},sort_keys=True))

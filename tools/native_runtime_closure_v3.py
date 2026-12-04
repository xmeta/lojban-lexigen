"""V3: narrowly permit exact vendored metadata in the pinned setuptools wheel."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
import native_runtime_closure_v2 as v2
import native_runtime_closure as v1
import native_runtime_wheelhouse as n
import native_runtime_acquire as acquire
import native_runtime_supply as s
import native_runtime_venv as nv

from native_runtime_closure_v2 import (TARGET,ROOTS,ALLOWED,EXTRAS,ENV,MAX_UNPACKED,
    MAX_ENTRIES,PIP_SIZE,PIP_SHA,require,canonical,parser,tags_for,strict_spec,marker_active)

SETUPTOOLS_SHA="95b30ddfb717250edb492926c92b5221f7ef3fbcc2b07579bcd4a27da21d0173"
VENDOR_DIST=("autocommand-2.2.2","backports.tarfile-1.2.0","importlib_metadata-8.7.1",
    "jaraco.text-4.0.0","jaraco_context-6.1.0","jaraco_functools-4.4.0",
    "more_itertools-10.8.0","packaging-26.0","platformdirs-4.4.0","tomli-2.4.0",
    "wheel-0.46.3","zipp-3.23.0")
VENDOR_PATHS=frozenset("setuptools/_vendor/"+d+".dist-info/"+f
    for d in VENDOR_DIST for f in ("METADATA","WHEEL"))
LOCK_SHA="22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
OUT=s.ROOT/".local-slice-o"/"closure-v3"
OLD_PINS={
    ".local-slice-o/acquire-v1/evidence.json":"b69f59f73b3692aafe43a76ce6c957dedccb1e33964ee47f292fc410206e61db",
    ".local-slice-o/acquire-v1/closure.json":"1e01259e7cc5af54ad7697d69dc6e2b78550eb200ddbc5f690adf01a8242ce4f",
    ".local-runtime/wheelhouse.lock.json":LOCK_SHA,
    "tools/native_runtime_closure_v2.py":"1941a6a2653fc992c84dc518a777f5224ca488093412ce2609b403ad286c9a3c",
}

def pinned_setuptools(row):
    return (row.get("name"),row.get("version"),row.get("filename"),row.get("sha256"),row.get("size")) == (
        "setuptools","80.10.2","setuptools-80.10.2-py3-none-any.whl",SETUPTOOLS_SHA,1064234)

def allowed_vendor(row,path):
    return pinned_setuptools(row) and path in VENDOR_PATHS

def metadata(path, row, budget, Specifier, SpecifierSet):
    before = n.regular(path)
    require(before.st_size == row["size"], "wheel size mismatch")
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os,"O_NOFOLLOW",0)), "rb") as f:
        require(n.identity(before) == n.identity(os.fstat(f.fileno())), "wheel changed")
        h = hashlib.sha256()
        remaining = row["size"]
        while remaining:
            chunk = f.read(min(remaining, 1024**2))
            require(bool(chunk), "short wheel")
            h.update(chunk)
            remaining -= len(chunk)
        require(not f.read(1) and h.hexdigest() == row["sha256"], "wheel digest mismatch")
        count, size = v1.central_budget(f, row["size"])
        budget["central_bytes"] += size
        budget["entries"] += count
        require(budget["central_bytes"] <= 32*1024**2 and budget["entries"] <= MAX_ENTRIES,
                "central directory aggregate budget")
        dist = row["name"]+"-"+row["version"]+".dist-info/"
        keys = {dist+"METADATA",dist+"WHEEL"}
        found, seen = {}, set()
        vendor_seen = set()
        with zipfile.ZipFile(f) as z:
            infos = z.infolist()
            require(len(infos) == count, "ZIP entry count mismatch")
            for entry in infos:
                name = entry.orig_filename
                require(name == entry.filename and 0 < len(name) <= 1024 and name.isascii()
                        and all(32 <= ord(c) < 127 for c in name) and "\\" not in name
                        and ":" not in name and name not in seen and
                        all(p not in ("",".","..") for p in name.rstrip("/").split("/")),
                        "unsafe ZIP path")
                seen.add(name)
                mode = (entry.external_attr >> 16) & 0o170000
                require(mode in (0,stat.S_IFREG,stat.S_IFDIR) and not entry.flag_bits & 1,
                        "unsafe ZIP member")
                budget["declared_unpacked_bytes"] += entry.file_size
                require(budget["declared_unpacked_bytes"] <= MAX_UNPACKED, "declared expansion budget")
                require(not (name.endswith(".dist-info/METADATA") or name.endswith(".dist-info/WHEEL"))
                        or name in keys or allowed_vendor(row,name), "foreign distribution metadata")
                if allowed_vendor(row,name):
                    vendor_seen.add(name)
                if name in keys:
                    require(0 < entry.file_size <= v1.MAX_METADATA and
                            entry.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and
                            entry.compress_size <= v1.MAX_METADATA and
                            entry.file_size <= max(4096,200*entry.compress_size), "metadata budget")
                    budget["metadata_bytes"] += entry.file_size
                    require(budget["metadata_bytes"] <= v1.MAX_EXPANSION, "metadata aggregate budget")
                    with z.open(entry) as reader:
                        data = reader.read(entry.file_size+1)
                    require(len(data)==entry.file_size,"metadata size mismatch")
                    found[name]=data
        require(set(found)==keys,"missing wheel metadata")
        require(vendor_seen == (VENDOR_PATHS if pinned_setuptools(row) else set()), "vendor metadata census mismatch")
        require(n.identity(before)==n.identity(os.fstat(f.fileno()))==n.identity(n.regular(path)),
                "wheel changed")
    meta, wheel = (v1.read_headers(found[dist+x]) for x in ("METADATA","WHEEL"))
    require(canonical(v1.one(meta,"Name"))==row["name"] and v1.one(meta,"Version")==row["version"],
            "metadata identity mismatch")
    require(v1.one(meta,"Metadata-Version") in {"1.2","2.1","2.2","2.3","2.4","2.5"},
            "metadata version unsupported")
    require(v1.one(wheel,"Wheel-Version")=="1.0","wheel version unsupported")
    tags = [str(x) for x in wheel.get_all("Tag",[])]
    require(len(tags)==len(set(tags)) and set(tags)==tags_for(row["filename"],row["name"],row["version"]),
            "declared wheel tags mismatch")
    pure = v1.one(wheel,"Root-Is-Purelib")
    require(pure in {"true","false"} and (pure!="true" or all(x.endswith("-none-any") for x in tags)),
            "wheel purity mismatch")
    rp = meta.get_all("Requires-Python",[])
    require(len(rp)<=1 and (not rp or strict_spec(str(rp[0]),Specifier,SpecifierSet).contains(
            ENV["python_full_version"],prereleases=True)), "Requires-Python incompatible")
    requires = [str(x) for x in meta.get_all("Requires-Dist",[])]
    extras = [canonical(str(x)) for x in meta.get_all("Provides-Extra",[])]
    require(len(extras)==len(set(extras)) and len(extras)<=256, "invalid Provides-Extra")
    budget["requirements"] += len(requires)
    require(budget["requirements"]<=v1.MAX_REQUIREMENTS,"requirements aggregate budget")
    return requires, extras, {k:hashlib.sha256(data).hexdigest() for k,data in found.items()}


def closure(root, expected):
    budget = dict(archive_bytes=0,central_bytes=0,metadata_bytes=0,entries=0,
                  declared_unpacked_bytes=0,requirements=0,bootstrap_bytes=0,
                  bootstrap_expanded_bytes=0)
    report = dict(target=TARGET, roots=sorted(ROOTS), allowed_packages=sorted(ALLOWED),
                  approved_extras={k:sorted(v) for k,v in EXTRAS.items()},
                  environment=dict(ENV), rows=[], budget=budget,
                  limits=dict(archive_bytes=v1.MAX_ARCHIVE_BYTES,central_bytes=32*1024**2,
                              metadata_bytes=v1.MAX_EXPANSION,entries=MAX_ENTRIES,
                              declared_unpacked_bytes=MAX_UNPACKED,requirements=v1.MAX_REQUIREMENTS),
                  dependency_closure_verified=False,wheel_identity_verified=False,
                  install_admitted=False,installed=False,import_abi_verified=False,
                  formal_offline_gate=False,formal_quality_gate=False)
    try:
        root=Path(root)
        n.directory(root)
        require(isinstance(expected,str) and n.HEX.fullmatch(expected),"external lock pin required")
        lock=root/"wheelhouse.lock.json"
        st=n.regular(lock)
        require(0<st.st_size<=65536,"lock budget")
        actual,raw=n.digest(lock,st.st_size,capture=True)
        require(actual==expected,"lock digest mismatch")
        doc=json.loads(raw,object_pairs_hook=n.unique,parse_constant=n.no_constant)
        require(isinstance(doc,dict) and set(doc)=={"schema","target","roots","wheels"}
                and type(doc["schema"]) is int and doc["schema"]==2 and doc["target"]==TARGET
                and doc["roots"]==sorted(ROOTS),"invalid v2 lock schema")
        Requirement,Specifier,SpecifierSet,Version,Variable=parser()
        budget.update(bootstrap_bytes=PIP_SIZE,bootstrap_expanded_bytes=v2._FINDER.expanded)
        report["parser_sha256"]=PIP_SHA
        report["vendor_exception"]={"wheel_sha256":SETUPTOOLS_SHA,"exact_paths":sorted(VENDOR_PATHS),"scope":"nested metadata excluded from root graph"}
        rows=doc["wheels"]
        require(isinstance(rows,list) and 0<len(rows)<=len(ALLOWED),"wheel count")
        names,files={},set()
        for row in rows:
            require(isinstance(row,dict) and set(row)=={"name","version","filename","sha256","size"},
                    "invalid lock row")
            name,v,f,h,z=(row[k] for k in ("name","version","filename","sha256","size"))
            require(all(isinstance(x,str) for x in (name,v,f,h)) and name in ALLOWED
                    and name not in names and f not in files and len(v)<=100
                    and re.fullmatch(r"[a-zA-Z0-9.!+]+",v) and str(Version(v))==v
                    and n.HEX.fullmatch(h) and type(z) is int and 0<z<=2**30,"invalid lock identity")
            tags_for(f,name,v)
            names[name]=row
            files.add(f)
            budget["archive_bytes"]+=z
        require(ROOTS<=set(names),"missing runtime roots")
        require(budget["archive_bytes"]<=v1.MAX_ARCHIVE_BYTES,"archive aggregate budget")
        wheelhouse=root/"wheelhouse"
        n.directory(wheelhouse)
        census=set()
        for path in wheelhouse.iterdir():
            require(path.name in files and len(census)<len(files),"wheelhouse census mismatch")
            census.add(path.name)
        require(census==files,"wheelhouse census mismatch")
        report["lock_sha256"]=actual
        parsed={}
        for name,row in sorted(names.items()):
            requires,extras,hashes=metadata(wheelhouse/row["filename"],row,budget,Specifier,SpecifierSet)
            edges=[]
            for raw_req in requires:
                require(len(raw_req)<=4096 and raw_req.isascii(),"requirement text budget")
                req=Requirement(raw_req)
                require(req.url is None,"direct URL refused")
                spec=str(req.specifier)
                strict_spec(spec,Specifier,SpecifierSet)
                edges.append((raw_req,req))
            parsed[name]=(extras,edges)
            report["rows"].append(dict(row,metadata_sha256=hashes,provides_extra=extras,requirements=[]))
        require(n.digest(lock,st.st_size)==expected,"lock changed")
        report["wheel_identity_verified"]=True
        # Fixed point on (package, selected extra); roots always include base context.
        contexts={name:{""} for name in ROOTS}
        pending=list(sorted(ROOTS))
        processed=set()
        edge_report={row["name"]:row["requirements"] for row in report["rows"]}
        problems=[]
        while pending:
            name=pending.pop()
            for extra in sorted(contexts[name]):
                if (name,extra) in processed:
                    continue
                processed.add((name,extra))
                for raw_req,req in parsed[name][1]:
                    dep=canonical(req.name)
                    active=marker_active(req.marker,extra,Variable)
                    requested={canonical(x) for x in req.extras}
                    locked=names.get(dep)
                    match=bool(locked and req.specifier.contains(locked["version"],prereleases=None))
                    edge_report[name].append(dict(requirement=raw_req,name=dep,context_extra=extra,
                        requested_extras=sorted(requested),active=active,
                        locked_version=locked["version"] if locked else None,satisfied=match))
                    if not active:
                        continue
                    if dep not in ALLOWED or not match:
                        problems.append("missing/incompatible active dependency: "+name+" -> "+dep)
                        continue
                    if not requested<=EXTRAS.get(dep,frozenset()) or not requested<=set(parsed[dep][0]):
                        problems.append("unapproved or undeclared active extra: "+dep)
                        continue
                    new={""}|requested
                    if not new<=contexts.get(dep,set()):
                        contexts.setdefault(dep,set()).update(new)
                        pending.append(dep)
        report["reachable_packages"]=sorted(contexts)
        report["unreachable_packages"]=sorted(set(names)-set(contexts))
        report["problems"]=sorted(set(problems))
        require(not problems,"active dependency closure incomplete")
        require(set(contexts)==set(names),"unreachable locked package")
        report["dependency_closure_verified"]=True
    except (Exception,) as exc:
        report["blocker"]=type(exc).__name__+": "+str(exc)[:200]
    return report


def pin_check():
    acquire.pins()
    for name,h in OLD_PINS.items():
        p=s.ROOT/name
        require(n.digest(p,n.regular(p).st_size)==h,"old pin mismatch: "+name)


def inventory(path,row):
    # Archive already passed closure. Revalidate actual metadata vs public sidecar
    # and hash each bounded license/notice member, never extract or import.
    before=n.regular(path)
    require(n.digest(path,row["size"])==row["sha256"],"inventory wheel hash mismatch")
    result=dict(name=row["name"],vendor_metadata=[],license_notice_entries=[],permission_verified=False)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as f:
        require(n.identity(before)==n.identity(os.fstat(f.fileno())),"archive changed")
        count,_=v1.central_budget(f,row["size"])
        with zipfile.ZipFile(f) as z:
            require(len(z.infolist())==count,"archive census")
            dist=row["name"]+"-"+row["version"]+".dist-info/"
            def read_member(info,cap):
                require(0<=info.file_size<=cap and info.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED),"inventory member budget")
                with z.open(info) as rd:
                    data=rd.read(info.file_size+1)
                require(len(data)==info.file_size,"inventory member size")
                return data
            def declarations(raw):
                msg=v1.read_headers(raw)
                result=dict(license=str(msg.get("License",""))[:8192],
                    license_expression=str(msg.get("License-Expression",""))[:1024],
                    license_classifiers=[str(x) for x in msg.get_all("Classifier",[]) if str(x).startswith("License ::")],
                    license_files=[str(x) for x in msg.get_all("License-File",[])])
                result["missing_declaration"]=not any(result[k] for k in ("license","license_expression","license_classifiers"))
                return result
            meta=read_member(z.getinfo(dist+"METADATA"),v1.MAX_METADATA)
            require(hashlib.sha256(meta).hexdigest()==row["metadata_sha256"],"actual/sidecar mismatch")
            result.update(declarations(meta),metadata_sha256=row["metadata_sha256"])
            total=0
            for item in z.infolist():
                if allowed_vendor(row,item.filename) and item.filename.endswith("/METADATA"):
                    raw=read_member(item,v1.MAX_METADATA)
                    result["vendor_metadata"].append(dict(path=item.filename,sha256=hashlib.sha256(raw).hexdigest(),**declarations(raw)))
                base=item.filename.rsplit("/",1)[-1].upper()
                if item.is_dir() or not (base.startswith(("LICENSE","LICENCE","NOTICE","COPYING","COPYRIGHT"))
                    or ".dist-info/licenses/" in item.filename):
                    continue
                total+=item.file_size
                require(total<=16*1024**2 and len(result["license_notice_entries"])<2048,"inventory aggregate budget")
                data=read_member(item,2*1024**2)
                result["license_notice_entries"].append(dict(path=item.filename,size=len(data),sha256=hashlib.sha256(data).hexdigest()))
            result["license_notice_bytes"]=total
        require(n.identity(before)==n.identity(os.fstat(f.fileno()))==n.identity(n.regular(path)),"archive changed")
    return result


class Tests(unittest.TestCase):
    def test_exact_scope(self):
        row=dict(name="setuptools",version="80.10.2",filename="setuptools-80.10.2-py3-none-any.whl",sha256=SETUPTOOLS_SHA,size=1064234)
        self.assertEqual(len(VENDOR_PATHS),24)
        self.assertTrue(all(allowed_vendor(row,x) for x in VENDOR_PATHS))
        for path in ("packaging-26.0.dist-info/METADATA","setuptools/_vendor/evil-1.dist-info/METADATA",
                     "other/_vendor/packaging-26.0.dist-info/METADATA","setuptools/_vendor/../packaging-26.0.dist-info/METADATA"):
            self.assertFalse(allowed_vendor(row,path))
        for change in (dict(sha256="0"*64),dict(version="80.10.3"),dict(size=1064235),dict(name="other")):
            self.assertFalse(allowed_vendor(dict(row,**change),next(iter(VENDOR_PATHS))))

    def test_archive_rejection(self):
        _,Specifier,SpecifierSet,_,_=parser()
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"setuptools-80.10.2-py3-none-any.whl"
            for foreign in (None,"other-1.0.dist-info/METADATA",
                            "setuptools/_vendor/packaging-26.0.dist-info/METADATA",
                            "setuptools/_vendor/unknown-1.0.dist-info/WHEEL"):
                with zipfile.ZipFile(path,"w") as z:
                    z.writestr("setuptools-80.10.2.dist-info/METADATA",
                               "Metadata-Version: 2.4\nName: setuptools\nVersion: 80.10.2\n\n")
                    z.writestr("setuptools-80.10.2.dist-info/WHEEL",
                               "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n")
                    if foreign:
                        z.writestr(foreign,"synthetic")
                raw=path.read_bytes()
                row=dict(name="setuptools",version="80.10.2",filename=path.name,
                         size=len(raw),sha256=hashlib.sha256(raw).hexdigest())
                budget=dict(central_bytes=0,entries=0,declared_unpacked_bytes=0,
                            metadata_bytes=0,requirements=0)
                if foreign:
                    with self.assertRaisesRegex(ValueError,"foreign distribution metadata"):
                        metadata(path,row,budget,Specifier,SpecifierSet)
                else:
                    self.assertEqual(metadata(path,row,budget,Specifier,SpecifierSet)[0],[])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--host",action="store_true")
    p.add_argument("--child")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.host:
        gate=s.host_gate()
        OUT.mkdir(mode=0o700)
        gate["source_sha256"]=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        pin=s.write_new(OUT/"admission.json",gate)
        if not gate["admitted"]:
            print(json.dumps(gate))
            return 2
        return subprocess.run(["wsl.exe","--exec","/usr/bin/timeout","--kill-after=3","180",
          "/usr/bin/env","-i","PATH=/usr/bin:/bin","LANG=C.UTF-8","/usr/bin/python3","-B","-S",
          "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_closure_v3.py","--child",pin],timeout=190).returncode
    require(a.child and n.HEX.fullmatch(a.child),"host pin required")
    raw=(OUT/"admission.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest()==a.child,"host receipt pin")
    gate=json.loads(raw,object_pairs_hook=n.unique,parse_constant=n.no_constant)
    require(nv.admitted(gate["host"],gate["disk_free_bytes"]) and
      gate["source_sha256"]==hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"host gate refused")
    s.write_new(OUT/"started.json",{"admission_sha256":a.child})
    report=dict(dependency_closure_verified=False,license_inventory_complete=False,
        installed=False,import_abi_verified=False,install_admitted=False,permission_verified=False,
        formal_offline_gate=False,formal_quality_gate=False,download_bytes=0,license_inventory=[])
    try:
        require(sys.platform=="linux" and sys.version_info[:3]==(3,12,3) and os.uname().machine=="x86_64","target")
        r=nv.wsl_resources()
        report["wsl_resources"]=r
        require(r["cpu_percent"]<=50 and r["available_ram_bytes"]>=3*1024**3 and r["disk_free_bytes"]>=1024**3,"WSL gate refused")
        pin_check()
        rows,_=acquire.proposal()
        result=closure(acquire.OUT,LOCK_SHA)
        report["closure_sha256"]=s.write_new(OUT/"closure.json",result)
        report["dependency_closure_verified"]=result["dependency_closure_verified"]
        report["closure_blocker"]=result.get("blocker")
        # License inventory is an independent read-only operation, not closure credit.
        # On closure failure, run only against exact hash-verified archive and bounded members.
        for row in rows:
            report["license_inventory"].append(inventory(acquire.OUT/"wheelhouse"/row["filename"],row))
        report["license_inventory_complete"]=True
        pin_check()
    except Exception as exc:
        report["failure"]=type(exc).__name__+": "+str(exc)[:220]
    digest=s.write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(evidence_sha256=digest,closure=report["dependency_closure_verified"],
      closure_blocker=report.get("closure_blocker"),inventory_count=len(report["license_inventory"]),
      inventory_complete=report["license_inventory_complete"],failure=report.get("failure")),sort_keys=True))
    return 0 if report["dependency_closure_verified"] and report["license_inventory_complete"] and "failure" not in report else 2

if __name__=="__main__":
    raise SystemExit(main())

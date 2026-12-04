"""V2 static wheel closure, using only the SHA-pinned OS bootstrap parser."""
import argparse
import hashlib
import importlib
import importlib.abc
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import unittest
import zipfile

import native_runtime_wheelhouse as n
import native_runtime_closure as v1

PIP = Path("/usr/share/python-wheels/pip-24.0-py3-none-any.whl")
PIP_SHA = "e995a37590643450898cfa5bd5113831a547506cd545c335a409339d0c1e87ab"
PIP_SIZE = 1756974
TARGET = "linux-x86_64-cp312.3-glibc2.39"
ROOTS = frozenset({"torch", "transformers", "psutil", "safetensors"})
ALLOWED = (n.ALLOWED - {"pip", "wheel"}) | frozenset({
    "httpx", "httpcore", "anyio", "h11", "typer", "typer_slim", "typer_cli",
    "click", "shellingham", "rich", "markdown_it_py", "mdurl", "pygments",
    "sniffio", "exceptiongroup", "annotated_doc",
})
# Only these named extras can add dependencies; all other active extras refused.
EXTRAS = {"typer_slim": frozenset({"standard"})}
ENV = dict(v1.ENV)
MAX_UNPACKED = 8 * 1024**3
MAX_ENTRIES = 100000
require = v1.require
canonical = v1.canonical


class PinnedFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """In-memory trusted source loader; never adds candidate paths to sys.path."""
    def __init__(self, raw):
        self.sources = {}
        total = 0
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            for entry in z.infolist():
                path = entry.filename
                if path not in ("pip/__init__.py", "pip/_vendor/__init__.py") and not (
                    path.startswith(("pip/_vendor/packaging/", "pip/_vendor/pyparsing/"))
                    and path.endswith(".py")
                ):
                    continue
                require(entry.file_size <= 1024**2, "bootstrap module budget")
                total += entry.file_size
                require(total <= 4*1024**2, "bootstrap expansion budget")
                package = path.endswith("/__init__.py")
                name = (path[:-12] if package else path[:-3]).replace("/", ".")
                require(name not in self.sources, "duplicate bootstrap module")
                self.sources[name] = (z.read(entry), package, path)
        self.expanded = total

    def find_spec(self, fullname, path=None, target=None):
        if fullname != "pip" and not fullname.startswith("pip."):
            return None
        if fullname not in self.sources:
            raise ImportError("module outside pinned parser scope")
        _, package, filename = self.sources[fullname]
        spec = importlib.util.spec_from_loader(fullname, self, origin="pinned-pip24/"+filename,
                                               is_package=package)
        return spec

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        raw, _, filename = self.sources[module.__name__]
        module.__file__ = "pinned-pip24/"+filename
        exec(compile(raw, module.__file__, "exec"), module.__dict__)


_FINDER = None


def parser():
    global _FINDER
    actual, raw = n.digest(PIP, PIP_SIZE, capture=True)
    require(actual == PIP_SHA, "bootstrap parser pin mismatch")
    if _FINDER is None:
        require(not any(x == "pip" or x.startswith("pip.") for x in sys.modules),
                "ambient pip already loaded")
        _FINDER = PinnedFinder(raw)
        sys.meta_path.insert(0, _FINDER)
    require(_FINDER in sys.meta_path and all(
        getattr(m, "__loader__", None) is _FINDER for key, m in sys.modules.items()
        if key == "pip" or key.startswith("pip.")
    ), "bootstrap module provenance mismatch")
    from pip._vendor.packaging.requirements import Requirement
    from pip._vendor.packaging.specifiers import Specifier, SpecifierSet
    from pip._vendor.packaging.version import Version
    from pip._vendor.packaging.markers import Variable
    return Requirement, Specifier, SpecifierSet, Version, Variable


def marker_active(marker, extra, Variable):
    if marker is None:
        return True
    def inspect(tree):
        if isinstance(tree, list):
            for item in tree:
                inspect(item)
        elif isinstance(tree, tuple):
            lhs, _, rhs = tree
            variables = [x.value for x in (lhs, rhs) if isinstance(x, Variable)]
            require(len(variables) == 1 and variables[0] in ENV, "unbound marker variable")
    inspect(marker._markers)
    return marker.evaluate(dict(ENV, extra=extra))


def strict_spec(text, Specifier, SpecifierSet):
    # Old packaging bundled with pip24 accepts legacy specifiers; refuse them.
    for item in text.split(","):
        if item.strip():
            spec = Specifier(item.strip())
            require(spec.operator != "===", "arbitrary equality refused")
    return SpecifierSet(text)


def tags_for(filename, name, version):
    prefix = name+"-"+version+"-"
    require(filename.startswith(prefix) and filename.endswith(".whl"), "wheel filename identity")
    parts = filename[len(prefix):-4].split("-")
    require(len(parts) == 3, "wheel tag shape/build unsupported")
    py, abi, platform = (p.split(".") for p in parts)
    require(all(len(x) == len(set(x)) and 0 < len(x) <= 12 for x in (py, abi, platform)), "tag budget")
    tags = {p+"-"+a+"-"+t for p in py for a in abi for t in platform}
    def platform_ok(p):
        m = re.fullmatch(r"manylinux_2_(\d{1,2})_x86_64", p)
        return p in {"linux_x86_64","manylinux1_x86_64","manylinux2010_x86_64","manylinux2014_x86_64"} or bool(m and 5 <= int(m[1]) <= 39)
    def compatible(p, a, t):
        if t == "any" and a == "none":
            return p in {"py3","py312","cp312"}
        if not platform_ok(t):
            return False
        if p == "cp312" and a in {"cp312","none","abi3"}:
            return True
        if a == "abi3" and re.fullmatch(r"cp3(?:[2-9]|1[0-2])",p):
            return True
        return a == "none" and p in {"py3","py312"}
    require(any(compatible(p,a,t) for p in py for a in abi for t in platform), "incompatible wheel tags")
    # Mixed foreign platform declarations are rejected, even if one tag matches.
    require(all(t == "any" or platform_ok(t) for t in platform), "foreign platform tag")
    if name == "torch":
        require(version.endswith("+cpu") and py == ["cp312"] and abi == ["cp312"] and all(platform_ok(t) for t in platform),
                "CPU torch wheel required")
    return tags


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
                        or name in keys, "foreign distribution metadata")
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
        budget.update(bootstrap_bytes=PIP_SIZE,bootstrap_expanded_bytes=_FINDER.expanded)
        report["parser_sha256"]=PIP_SHA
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


class Tests(unittest.TestCase):
    def test_parser(self):
        Requirement,Specifier,SpecifierSet,Version,Variable=parser()
        r=Requirement("foo[testing]>=2.0rc1,!=2.1.*; extra == 'test'")
        self.assertFalse(marker_active(r.marker,"",Variable))
        self.assertTrue(marker_active(r.marker,"test",Variable))
        self.assertTrue(Requirement("torch==2.11.0").specifier.contains("2.11.0+cpu"))
        with self.assertRaises(ValueError):
            marker_active(Requirement("x; platform_release == 'x'").marker,"",Variable)

    def test_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"wheelhouse").mkdir()
            def fixture(extra_req="", extra_package=False, bad_tag=False):
                rows=[]
                dependencies={
                    "transformers":"Requires-Dist: huggingface-hub>=1.5,<2\nRequires-Dist: nonexistent[dev]>=2.0rc1,!=2.1.*; extra == 'dev'\n",
                    "huggingface_hub":"Requires-Dist: httpx>=0.1\nRequires-Dist: typer\nRequires-Dist: hf-xet\n",
                    "httpx":"Requires-Dist: httpcore\n",
                    "httpcore":"Requires-Dist: h11\n",
                    "typer":"Requires-Dist: rich\n",
                    "torch":"Requires-Dist: setuptools; python_version >= '3.12'\n"+extra_req,
                }
                packages=ROOTS|{"huggingface_hub","httpx","httpcore","h11","typer","hf_xet","rich","setuptools"}
                if extra_package:
                    packages=packages|{"requests"}
                for name in sorted(packages):
                    version={"torch":"2.11.0+cpu","huggingface_hub":"1.14.0"}.get(name,"1.0")
                    tag="cp312-cp312-manylinux_2_39_x86_64" if name=="torch" else "py3-none-any"
                    filename=name+"-"+version+"-"+tag+".whl"
                    path=root/"wheelhouse"/filename
                    prefix=name+"-"+version+".dist-info/"
                    with zipfile.ZipFile(path,"w") as z:
                        z.writestr(prefix+"METADATA","Metadata-Version: 2.4\nName: "+name+"\nVersion: "+version+
                                   "\nRequires-Python: >=3.12\n"+dependencies.get(name,"")+"\n")
                        z.writestr(prefix+"WHEEL","Wheel-Version: 1.0\nRoot-Is-Purelib: "+
                                   ("false" if name=="torch" else "true")+"\nTag: "+
                                   ("py2-none-any" if bad_tag and name=="torch" else tag)+"\n\n")
                    raw=path.read_bytes()
                    rows.append(dict(name=name,version=version,filename=filename,size=len(raw),
                                     sha256=hashlib.sha256(raw).hexdigest()))
                raw=json.dumps(dict(schema=2,target=TARGET,roots=sorted(ROOTS),wheels=rows)).encode()
                (root/"wheelhouse.lock.json").write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()
            good=closure(root,fixture())
            self.assertTrue(good["dependency_closure_verified"],good)
            self.assertEqual(len(good["reachable_packages"]),12)
            self.assertFalse(good["install_admitted"])
            self.assertFalse(closure(root,"0"*64)["dependency_closure_verified"])
            for bad in ("Requires-Dist: missing\n","Requires-Dist: httpx>=2\n","Requires-Dist: httpx[http2]\n"):
                self.assertFalse(closure(root,fixture(bad))["dependency_closure_verified"])
            self.assertFalse(closure(root,fixture(bad_tag=True))["dependency_closure_verified"])
            self.assertFalse(closure(root,fixture(extra_package=True))["dependency_closure_verified"])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--root",type=Path,default=n.ROOT)
    p.add_argument("--lock-sha256")
    args=p.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    result=closure(args.root,args.lock_sha256)
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 0 if result["dependency_closure_verified"] else 2


if __name__=="__main__":
    raise SystemExit(main())

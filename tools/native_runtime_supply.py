"""Bounded public metadata supply proposal; never downloads or installs wheels."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import unittest
import urllib.request
import urllib.parse
from html.parser import HTMLParser

import native_runtime_closure_v2 as v
import native_runtime_wheelhouse as n

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / ".local-slice-o" / "supply-v1"
# Fixed versions observed in Windows; torch CPU is the explicit target override.
VERSIONS = dict(torch="2.11.0+cpu", transformers="5.8.0", psutil="7.2.2",
    safetensors="0.7.0", filelock="3.25.2", typing_extensions="4.15.0",
    sympy="1.14.0", mpmath="1.3.0", networkx="3.6.1", jinja2="3.1.6",
    markupsafe="3.0.3", fsspec="2026.2.0", huggingface_hub="1.14.0",
    packaging="26.0", pyyaml="6.0.3", regex="2026.2.28", requests="2.32.5",
    tokenizers="0.22.2", tqdm="4.67.3", certifi="2026.2.25",
    charset_normalizer="3.4.6", idna="3.11", urllib3="2.6.3",
    setuptools="80.10.2", hf_xet="1.5.0", numpy="2.3.5", httpx="0.28.1",
    httpcore="1.0.9", anyio="4.12.1", h11="0.16.0", typer="0.21.2",
    click="8.3.1", shellingham="1.5.4", rich="14.3.3", markdown_it_py="4.0.0",
    mdurl="0.1.2", pygments="2.19.2", sniffio="1.3.1", annotated_doc="0.0.4")
MAX_RESPONSE=2*1024**2
MAX_TOTAL=24*1024**2
MAX_REQUESTS=90
MAX_SECONDS=150
require=v.require
CPU_INDEX="https://download.pytorch.org/whl/cpu/torch/"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


def valid_url(url, method):
    p=urllib.parse.urlsplit(url)
    require(p.scheme=="https" and p.netloc in {
        "pypi.org","files.pythonhosted.org","download.pytorch.org"} and
        not p.query and not p.fragment and not p.username, "URL refused")
    path=urllib.parse.unquote(p.path)
    require(path.isascii() and all(32<ord(x)<127 for x in path) and
            "\\" not in path and ".." not in path.split("/"), "unsafe URL path")
    if p.netloc=="pypi.org":
        require(method=="GET" and re.fullmatch(r"/pypi/[a-z0-9_-]+/[0-9A-Za-z.+!]+/json",path),
                "not release JSON")
    elif p.netloc=="files.pythonhosted.org":
        require(method=="GET" and path.startswith("/packages/") and path.endswith(".whl.metadata"),
                "not metadata sidecar")
    else:
        require((method=="GET" and (path=="/whl/cpu/torch/" or
                    (path.startswith("/whl/cpu/") and path.endswith(".whl.metadata"))))
                or (method=="HEAD" and path.startswith("/whl/cpu/") and path.endswith(".whl")),
                "not CPU index/metadata/size HEAD")
    return p


class Public:
    def __init__(self):
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        self.rows=[]
        self.total=0
        self.started=time.monotonic()

    def fetch(self,url,method="GET"):
        valid_url(url,method)
        require(len(self.rows)<MAX_REQUESTS and self.total<MAX_TOTAL and
                time.monotonic()-self.started<MAX_SECONDS,"request budget exhausted")
        row=dict(url=url,method=method)
        self.rows.append(row)
        try:
            req=urllib.request.Request(url,method=method,headers={
                "User-Agent":"lojban-lexigen-public-metadata/1","Accept-Encoding":"identity"})
            with self.opener.open(req,timeout=8) as response:
                require(response.geturl()==url and response.status==200,"redirect/status refused")
                require(response.headers.get("Content-Encoding","identity")=="identity",
                        "encoded response refused")
                length=response.headers.get("Content-Length")
                if method=="HEAD":
                    require(length is not None and length.isdecimal() and 0<int(length)<=2**30,
                            "missing/invalid wheel length")
                    row.update(status=200,declared_size=int(length),bytes=0)
                    return int(length)
                cap=min(MAX_RESPONSE,MAX_TOTAL-self.total)
                require(length is None or (length.isdecimal() and int(length)<=cap),
                        "response length refused")
                chunks=[]
                got=0
                while True:
                    require(time.monotonic()-self.started<MAX_SECONDS,"time budget")
                    chunk=response.read(min(65536,cap+1-got))
                    if not chunk:
                        break
                    got+=len(chunk)
                    self.total+=len(chunk)
                    require(got<=cap,"response budget exceeded")
                    chunks.append(chunk)
                raw=b"".join(chunks)
                require(length is None or got==int(length),"response size mismatch")
                row.update(status=200,bytes=got,sha256=hashlib.sha256(raw).hexdigest())
                return raw
        except Exception as exc:
            row["failure"]=type(exc).__name__
            if hasattr(exc,"code"):
                row["http_status"]=exc.code
            raise


class Index(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links=[]
    def handle_starttag(self,tag,attrs):
        if tag=="a":
            a=dict(attrs)
            if "href" in a:
                self.links.append(a)
                require(len(self.links)<=15000,"index link budget")


def wheel_url(url,filename,host):
    p=urllib.parse.urlsplit(url)
    require(p.scheme=="https" and p.netloc==host and not p.query and not p.fragment and
            urllib.parse.unquote(p.path.rsplit("/",1)[-1])==filename,"wheel URL identity")
    require(p.path.startswith("/packages/" if host=="files.pythonhosted.org" else "/whl/cpu/"),
            "wheel URL path")
    return url


def choose(rows,name,version):
    candidates=[]
    for row in rows:
        try:
            tags=v.tags_for(row["filename"],name,version)
            if row.get("yanked",False):
                continue
            require(n.HEX.fullmatch(row["sha256"]) is not None,"wheel SHA missing")
            # Stable deterministic preference: native cp312 then abi3 then universal.
            rank=0 if any(x.startswith("cp312-cp312-") for x in tags) else (
                1 if any("-abi3-" in x for x in tags) else 2)
            candidates.append((rank,row["filename"],row))
        except (KeyError,ValueError,TypeError):
            continue
    require(bool(candidates),"no compatible SHA-pinned wheel: "+name)
    candidates.sort(key=lambda x:(x[0],x[1]))
    return dict(candidates[0][2])


def parse_sidecar(raw,name,version):
    msg=v.v1.read_headers(raw)
    require(v.canonical(v.v1.one(msg,"Name"))==name and v.v1.one(msg,"Version")==version,
            "sidecar identity mismatch")
    return dict(requires_dist=[str(x) for x in msg.get_all("Requires-Dist",[])],
                requires_python=str(msg.get("Requires-Python","")),
                provides_extra=[v.canonical(str(x)) for x in msg.get_all("Provides-Extra",[])],
                license=str(msg.get("License",""))[:8192],
                license_expression=str(msg.get("License-Expression",""))[:1024],
                license_files=[str(x) for x in msg.get_all("License-File",[])][:100],
                metadata_sha256=hashlib.sha256(raw).hexdigest())


def obtain(public,name,version):
    if name=="torch":
        raw=public.fetch(CPU_INDEX)
        idx=Index()
        idx.feed(raw.decode("utf-8"))
        rows=[]
        for a in idx.links:
            full=urllib.parse.urljoin(CPU_INDEX,a["href"])
            url,fragment=urllib.parse.urldefrag(full)
            filename=urllib.parse.unquote(urllib.parse.urlsplit(url).path.rsplit("/",1)[-1])
            if not filename.startswith("torch-"+version+"-"):
                continue
            if not fragment.startswith("sha256="):
                continue
            wheel_url(url,filename,"download.pytorch.org")
            rows.append(dict(filename=filename,url=url,sha256=fragment[7:],
                yanked="data-yanked" in a,sidecar_hash=a.get("data-core-metadata",
                a.get("data-dist-info-metadata"))))
        row=choose(rows,name,version)
        # HEAD is only a size observation, never a wheel body request.
        row["size"]=public.fetch(row["url"],"HEAD")
        row["index_sha256"]=hashlib.sha256(raw).hexdigest()
    else:
        endpoint="https://pypi.org/pypi/"+name+"/"+version+"/json"
        raw=public.fetch(endpoint)
        doc=json.loads(raw,object_pairs_hook=n.unique,parse_constant=n.no_constant)
        info=doc["info"]
        require(v.canonical(info["name"])==name and info["version"]==version,"release identity mismatch")
        rows=[]
        for item in doc["urls"]:
            if item.get("packagetype")!="bdist_wheel":
                continue
            filename=item["filename"]
            url=wheel_url(item["url"],filename,"files.pythonhosted.org")
            size=item["size"]
            if type(size) is not int or not 0<size<=2**30:
                continue
            rows.append(dict(filename=filename,url=url,size=size,sha256=item["digests"]["sha256"],
                yanked=item.get("yanked",False),file_requires_python=item.get("requires_python")))
        row=choose(rows,name,version)
        row.update(release_json_sha256=hashlib.sha256(raw).hexdigest(),
                   release_license_declaration=str(info.get("license") or "")[:8192],
                   release_license_expression=str(info.get("license_expression") or "")[:1024],
                   release_requires_dist=info.get("requires_dist") or [])
    row.update(name=name,version=version,license_permission=False,sidecar_verified=False)
    return row


def attach_sidecar(public,row):
    raw=public.fetch(row["url"]+".metadata")
    claimed=row.get("sidecar_hash")
    if isinstance(claimed,str) and claimed.startswith("sha256="):
        require(hashlib.sha256(raw).hexdigest()==claimed[7:],"advertised metadata hash mismatch")
        row["sidecar_index_hash_verified"]=True
    row.update(parse_sidecar(raw,row["name"],row["version"]))
    row["sidecar_verified"]=True


def resolve(public,report):
    Requirement,Specifier,SpecifierSet,Version,Variable=v.parser()
    rows={}
    contexts={name:{""} for name in v.ROOTS}
    pending=["torch","transformers","psutil","safetensors"]
    processed=set()
    problems=[]
    while pending:
        name=pending.pop(0)
        if name not in rows:
            if name not in VERSIONS or name not in v.ALLOWED:
                problems.append("no fixed version: "+name)
                continue
            try:
                row=obtain(public,name,VERSIONS[name])
                rows[name]=row
                report["rows"].append(row)
                attach_sidecar(public,row)
            except Exception as exc:
                problems.append(name+": "+type(exc).__name__+": "+str(exc)[:180])
                continue
        row=rows[name]
        if not row["sidecar_verified"]:
            continue
        try:
            rp=row["requires_python"]
            require(not rp or v.strict_spec(rp,Specifier,SpecifierSet).contains(
                v.ENV["python_full_version"],prereleases=True),"Requires-Python incompatible")
            edges=row.setdefault("edges",[])
            for extra in sorted(contexts[name]):
                if (name,extra) in processed:
                    continue
                processed.add((name,extra))
                for raw in row["requires_dist"]:
                    require(len(edges)<4096 and isinstance(raw,str) and len(raw)<=4096 and raw.isascii(),
                            "requirement budget")
                    req=Requirement(raw)
                    require(req.url is None,"direct URL refused")
                    v.strict_spec(str(req.specifier),Specifier,SpecifierSet)
                    dep=v.canonical(req.name)
                    active=v.marker_active(req.marker,extra,Variable)
                    requested={v.canonical(x) for x in req.extras}
                    target=VERSIONS.get(dep)
                    matched=bool(target and req.specifier.contains(target,prereleases=None))
                    edges.append(dict(requirement=raw,name=dep,context_extra=extra,
                        active=active,requested_extras=sorted(requested),proposed_version=target,
                        version_matches=matched))
                    if not active:
                        continue
                    if not matched or dep not in v.ALLOWED or not requested<=v.EXTRAS.get(dep,frozenset()):
                        problems.append("unresolved edge: "+name+" -> "+dep)
                        continue
                    new={""}|requested
                    if not new<=contexts.get(dep,set()):
                        contexts.setdefault(dep,set()).update(new)
                        pending.append(dep)
            require(contexts[name]-{""}<=set(row["provides_extra"]),"undeclared active extra")
        except Exception as exc:
            problems.append(name+": "+type(exc).__name__+": "+str(exc)[:180])
    report["reachable_packages"]=sorted(contexts)
    report["problems"]=sorted(set(problems))
    report["metadata_graph_complete"]=(not problems and set(rows)==set(contexts)
        and all(r["sidecar_verified"] for r in rows.values()))
    report["declared_wheel_bytes"]=sum(r["size"] for r in rows.values())
    if report["metadata_graph_complete"]:
        report["lock_proposal"]={"schema":2,"target":v.TARGET,"roots":sorted(v.ROOTS),
            "wheels":[{k:r[k] for k in ("name","version","filename","sha256","size")}
                      for r in sorted(rows.values(),key=lambda r:r["name"])]}


def host_gate():
    import openvino_reference as ov
    import native_runtime_venv as nv
    gate=ov.resource_gate()
    disk=shutil.disk_usage(ROOT).free
    return dict(host=gate,disk_free_bytes=disk,admitted=nv.admitted(gate,disk))


def write_new(path,value):
    raw=(json.dumps(value,sort_keys=True,allow_nan=False)+"\n").encode()
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return hashlib.sha256(raw).hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--host",action="store_true")
    p.add_argument("--child",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.host:
        gate=host_gate()
        OUT.mkdir(mode=0o700)
        write_new(OUT/"admission.json",gate)
        if not gate["admitted"]:
            print(json.dumps(gate))
            return 2
        cmd=["wsl.exe","--exec","/usr/bin/timeout","--kill-after=3","180",
             "/usr/bin/env","-i","PATH=/usr/bin:/bin","LANG=C.UTF-8",
             "/usr/bin/python3","-B","-S", "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_supply.py","--child"]
        return subprocess.run(cmd,timeout=190).returncode
    require(a.child,"host gate required")
    admission=json.loads((OUT/"admission.json").read_bytes())
    require(admission.get("admitted") is True,"host gate refused")
    require(sys.platform=="linux" and sys.version_info[:3]==(3,12,3) and os.uname().machine=="x86_64",
            "wrong target runtime")
    require(not (OUT/"evidence.json").exists(),"already executed")
    # Exclusive start receipt prevents repeated acquisition.
    write_new(OUT/"started.json",{"scope":"public metadata only","source_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest()})
    public=Public()
    report=dict(target=v.TARGET,roots=sorted(v.ROOTS),proposal_versions=VERSIONS,
        proposal_source="Windows installed versions; torch CPU override",rows=[],
        metadata_graph_complete=False,dependency_closure_verified=False,wheel_identity_verified=False,
        install_admitted=False,installed=False,license_permission=False,
        formal_offline_gate=False,formal_quality_gate=False,wheel_download_bytes=0)
    try:
        resolve(public,report)
    except Exception as exc:
        report["failure"]=type(exc).__name__+": "+str(exc)[:200]
    report.update(requests=public.rows,metadata_bytes=public.total,
                  elapsed_seconds=time.monotonic()-public.started)
    digest=write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(evidence_sha256=digest,rows=len(report["rows"]),
        requests=len(public.rows),metadata_bytes=public.total,
        complete=report["metadata_graph_complete"],problems=report.get("problems",[]),
        failure=report.get("failure")),sort_keys=True))
    return 0 if report["metadata_graph_complete"] else 2


class Tests(unittest.TestCase):
    def test_urls(self):
        valid_url(CPU_INDEX,"GET")
        valid_url("https://files.pythonhosted.org/packages/a/b/x.whl.metadata","GET")
        for url in ("https://github.com/x","https://files.pythonhosted.org/packages/x.whl",
                    "https://pypi.org/pypi/a/../../x/json","https://pypi.org@evil.test/x"):
            with self.assertRaises(ValueError):
                valid_url(url,"GET")
    def test_metadata(self):
        raw=b"Metadata-Version: 2.4\nName: torch\nVersion: 2.11.0+cpu\nRequires-Dist: filelock\nLicense-Expression: BSD-3-Clause\n\n"
        parsed=parse_sidecar(raw,"torch","2.11.0+cpu")
        self.assertEqual(parsed["requires_dist"],["filelock"])
        self.assertEqual(parsed["license_expression"],"BSD-3-Clause")
        with self.assertRaises(ValueError):
            parse_sidecar(raw,"torch","2.11.0")
    def test_selection(self):
        rows=[dict(filename="torch-2.11.0+cpu-cp312-cp312-win_amd64.whl",sha256="a"*64),
              dict(filename="torch-2.11.0+cpu-cp312-cp312-manylinux_2_28_x86_64.whl",sha256="b"*64)]
        self.assertEqual(choose(rows,"torch","2.11.0+cpu")["sha256"],"b"*64)


if __name__=="__main__":
    raise SystemExit(main())

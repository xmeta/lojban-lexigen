"""Supply continuation: reuse pinned 28 metadata rows; only fetch missing rows."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import unittest
import urllib.parse
import urllib.request

import native_runtime_supply as s
import native_runtime_closure_v2 as v
import native_runtime_wheelhouse as n
import native_runtime_venv as nv

OUT=s.ROOT/".local-slice-o"/"supply-v2"
OLD=s.OUT/"evidence.json"
OLD_SHA="5ed78e7f5c690f008e32678e94d56ccbfa37d1c0d2283c352deb873202e3f956"
SOURCE_SHA="efd550ed0ff2ea33d35dcc70d83793d8855178a184413fdedbc697c3aa398ccd"
FILENAME="torch-2.11.0+cpu-cp312-cp312-manylinux_2_28_x86_64.whl"
HOSTS={"download.pytorch.org","download-r2.pytorch.org"}
require=v.require


def old_rows():
    source=Path(s.__file__)
    require(n.digest(source,n.regular(source).st_size)==SOURCE_SHA,"old source pin mismatch")
    size=n.regular(OLD).st_size
    require(size<=4*1024**2,"old evidence budget")
    sha,raw=n.digest(OLD,size,capture=True)
    require(sha==OLD_SHA,"old evidence pin mismatch")
    doc=json.loads(raw,object_pairs_hook=n.unique,parse_constant=n.no_constant)
    require(doc["target"]==v.TARGET and doc["proposal_versions"]==s.VERSIONS and
            doc["wheel_download_bytes"]==0 and len(doc["rows"])==28,"old evidence shape")
    rows={}
    for row in doc["rows"]:
        name=row["name"]
        require(name not in rows and name!="torch" and row["version"]==s.VERSIONS[name]
                and row["sidecar_verified"] is True and n.HEX.fullmatch(row["metadata_sha256"]),
                "old row identity")
        hits=[r for r in doc["requests"] if r["url"]==row["url"]+".metadata"
              and r["method"]=="GET" and r.get("status")==200 and
              r.get("sha256")==row["metadata_sha256"]]
        require(len(hits)==1,"old sidecar receipt mismatch")
        row=copy.deepcopy(row)
        row.pop("edges",None)
        row["reused_from_evidence_sha256"]=OLD_SHA
        rows[name]=row
    return rows


def exact_url(url,sidecar=False):
    p=urllib.parse.urlsplit(url)
    require(p.scheme=="https" and p.netloc in HOSTS and not p.query and not p.fragment
            and urllib.parse.unquote(p.path)=="/whl/cpu/"+FILENAME+(".metadata" if sidecar else ""),
            "exact CPU CDN URL refused")
    return url


def index_row(raw,report):
    idx=s.Index()
    idx.feed(raw.decode("utf-8"))
    matched=[]
    for a in idx.links:
        url,frag=urllib.parse.urldefrag(urllib.parse.urljoin(s.CPU_INDEX,a["href"]))
        p=urllib.parse.urlsplit(url)
        if urllib.parse.unquote(p.path.rsplit("/",1)[-1])!=FILENAME:
            continue
        # Record the official index's exact candidate before validating.
        report.setdefault("exact_index_candidates",[]).append(
            dict(url=url,fragment=frag,host=p.netloc,path=p.path))
        exact_url(url)
        require(frag.startswith("sha256=") and n.HEX.fullmatch(frag[7:]) and
                "data-yanked" not in a,"exact index SHA/yank refused")
        matched.append(dict(name="torch",version=s.VERSIONS["torch"],filename=FILENAME,
            url=url,sha256=frag[7:],sidecar_hash=a.get("data-core-metadata",
            a.get("data-dist-info-metadata")),index_sha256=hashlib.sha256(raw).hexdigest(),
            sidecar_verified=False,license_permission=False))
    require(len(matched)==1,"exact CPU wheel index match missing/ambiguous")
    return matched[0]


class Public(s.Public):
    def torch_fetch(self,url,method):
        exact_url(url,method=="GET")
        require(method in {"GET","HEAD"},"method refused")
        require(len(self.rows)<30 and self.total<8*1024**2 and
                time.monotonic()-self.started<90,"continuation budget")
        row=dict(url=url,method=method)
        self.rows.append(row)
        try:
            req=urllib.request.Request(url,method=method,headers={
                "User-Agent":"lojban-lexigen-public-metadata/2","Accept-Encoding":"identity"})
            with self.opener.open(req,timeout=8) as res:
                require(res.geturl()==url and res.status==200 and
                        res.headers.get("Content-Encoding","identity")=="identity",
                        "redirect/status/encoding refused")
                length=res.headers.get("Content-Length")
                if method=="HEAD":
                    require(length is not None and length.isdecimal() and 0<int(length)<=2**30,
                            "missing/invalid size HEAD")
                    row.update(status=200,bytes=0,declared_size=int(length))
                    return int(length)
                cap=256*1024
                require(length is None or (length.isdecimal() and int(length)<=cap),"sidecar length")
                raw=res.read(cap+1)
                self.total+=len(raw)
                require(len(raw)<=cap and (length is None or len(raw)==int(length)),"sidecar budget")
                row.update(status=200,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
                return raw
        except Exception as exc:
            row["failure"]=type(exc).__name__
            if hasattr(exc,"code"):
                row["http_status"]=exc.code
            raise

    def fetch(self,url,method="GET"):
        require(len(self.rows)<30 and self.total<8*1024**2 and
                time.monotonic()-self.started<90,"continuation budget")
        return super().fetch(url,method)


def torch_row(public,report):
    row=index_row(public.fetch(s.CPU_INDEX),report)
    report["rows"].append(row)
    # Independent attempts retain both outcomes even if one is unavailable.
    errors=[]
    try:
        row["size"]=public.torch_fetch(row["url"],"HEAD")
    except Exception as exc:
        errors.append("HEAD: "+type(exc).__name__+": "+str(exc)[:160])
    try:
        raw=public.torch_fetch(row["url"]+".metadata","GET")
        claimed=row.get("sidecar_hash")
        if isinstance(claimed,str) and claimed.startswith("sha256="):
            require(hashlib.sha256(raw).hexdigest()==claimed[7:],"index metadata hash mismatch")
            row["sidecar_index_hash_verified"]=True
        row.update(s.parse_sidecar(raw,"torch",s.VERSIONS["torch"]))
        row["sidecar_verified"]=True
    except Exception as exc:
        errors.append("METADATA: "+type(exc).__name__+": "+str(exc)[:160])
    row["acquisition_problems"]=errors
    return row


def resolve(public,report,reused):
    Requirement,Specifier,SpecifierSet,Version,Variable=v.parser()
    rows=dict(reused)
    report["rows"].extend(rows.values())
    problems=[]
    try:
        rows["torch"]=torch_row(public,report)
        problems.extend(rows["torch"]["acquisition_problems"])
    except Exception as exc:
        problems.append("torch: "+type(exc).__name__+": "+str(exc)[:160])
    contexts={name:{""} for name in v.ROOTS}
    pending=list(sorted(v.ROOTS))
    processed=set()
    while pending:
        name=pending.pop(0)
        if name not in rows:
            if name=="torch":
                continue
            try:
                require(name in s.VERSIONS and name in v.ALLOWED,"no fixed version")
                row=s.obtain(public,name,s.VERSIONS[name])
                rows[name]=row
                report["rows"].append(row)
                s.attach_sidecar(public,row)
            except Exception as exc:
                problems.append(name+": "+type(exc).__name__+": "+str(exc)[:160])
                continue
        row=rows[name]
        if not row["sidecar_verified"]:
            problems.append("missing sidecar: "+name)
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
                    target=s.VERSIONS.get(dep)
                    match=bool(target and req.specifier.contains(target,prereleases=None))
                    edges.append(dict(requirement=raw,name=dep,context_extra=extra,active=active,
                        requested_extras=sorted(requested),proposed_version=target,version_matches=match))
                    if not active:
                        continue
                    if not match or dep not in v.ALLOWED or not requested<=v.EXTRAS.get(dep,frozenset()):
                        problems.append("unresolved edge: "+name+" -> "+dep)
                        continue
                    new={""}|requested
                    if not new<=contexts.get(dep,set()):
                        contexts.setdefault(dep,set()).update(new)
                        pending.append(dep)
            require(contexts[name]-{""}<=set(row["provides_extra"]),"undeclared active extra")
        except Exception as exc:
            problems.append(name+": "+type(exc).__name__+": "+str(exc)[:160])
    report["reachable_packages"]=sorted(contexts)
    report["problems"]=sorted(set(problems))
    report["declared_wheel_bytes"]=sum(r.get("size",0) for r in rows.values())
    report["metadata_graph_complete"]=(
        not problems and set(rows)==set(contexts) and
        all(r["sidecar_verified"] and type(r.get("size")) is int and 0<r["size"]<=2**30
            for r in rows.values()))
    if report["metadata_graph_complete"]:
        report["lock_proposal"]=dict(schema=2,target=v.TARGET,roots=sorted(v.ROOTS),
            wheels=[{k:r[k] for k in ("name","version","filename","sha256","size")}
                    for r in sorted(rows.values(),key=lambda r:r["name"])])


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
        return subprocess.run(["wsl.exe","--exec","/usr/bin/timeout","--kill-after=3","120",
            "/usr/bin/env","-i","PATH=/usr/bin:/bin","LANG=C.UTF-8","/usr/bin/python3","-B","-S",
            "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_supply_v2.py","--child",pin],
            timeout=130).returncode
    require(a.child and n.HEX.fullmatch(a.child),"host gate pin required")
    raw=(OUT/"admission.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest()==a.child,"admission pin mismatch")
    gate=json.loads(raw,object_pairs_hook=n.unique,parse_constant=n.no_constant)
    require(nv.admitted(gate["host"],gate["disk_free_bytes"]) and
            gate["source_sha256"]==hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"host gate refused")
    require(sys.platform=="linux" and sys.version_info[:3]==(3,12,3) and os.uname().machine=="x86_64",
            "wrong target runtime")
    s.write_new(OUT/"started.json",{"admission_sha256":a.child,"scope":"metadata continuation"})
    report=dict(target=v.TARGET,old_evidence_sha256=OLD_SHA,old_source_sha256=SOURCE_SHA,
        rows=[],metadata_graph_complete=False,dependency_closure_verified=False,
        wheel_identity_verified=False,install_admitted=False,installed=False,
        license_permission=False,formal_offline_gate=False,formal_quality_gate=False,
        wheel_download_bytes=0,admission_sha256=a.child)
    public=Public()
    try:
        resources=nv.wsl_resources()
        report["wsl_resources"]=resources
        require(resources["cpu_percent"]<=50 and resources["available_ram_bytes"]>=3*1024**3
                and resources["disk_free_bytes"]>=1024**3,"WSL resource gate refused")
        reused=old_rows()
        report["reused_rows"]=len(reused)
        resolve(public,report,reused)
        require(old_rows().keys()==reused.keys(),"old evidence changed")
    except Exception as exc:
        report["failure"]=type(exc).__name__+": "+str(exc)[:200]
        report["metadata_graph_complete"]=False
        report.pop("lock_proposal",None)
    report.update(requests=public.rows,metadata_bytes=public.total,
                  elapsed_seconds=time.monotonic()-public.started)
    digest=s.write_new(OUT/"evidence.json",report)
    print(json.dumps(dict(evidence_sha256=digest,rows=len(report["rows"]),
        requests=len(public.rows),metadata_bytes=public.total,complete=report["metadata_graph_complete"],
        problems=report.get("problems",[]),failure=report.get("failure"),
        exact_index_candidates=report.get("exact_index_candidates",[])),sort_keys=True))
    return 0 if report["metadata_graph_complete"] else 2


class Tests(unittest.TestCase):
    def test_exact(self):
        url="https://download-r2.pytorch.org/whl/cpu/"+FILENAME.replace("+","%2B")
        self.assertEqual(exact_url(url),url)
        row=index_row(('<a href="'+url+'#sha256='+"a"*64+'">x</a>').encode(),{})
        self.assertEqual(row["sha256"],"a"*64)
        for bad in (url.replace("download-r2.pytorch.org","evil.test"),url+"?x=1",
                    url.replace("manylinux_2_28","manylinux_2_39")):
            with self.assertRaises(ValueError):
                exact_url(bad)
    def test_reuse(self):
        self.assertEqual(len(old_rows()),28)
        self.assertNotIn("torch",old_rows())


if __name__=="__main__":
    raise SystemExit(main())

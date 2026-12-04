"""One-shot acquisition of the exact public CPU runtime supply proposal."""
import argparse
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
import zipfile

import native_runtime_supply as s
import native_runtime_supply_v2 as supply
import native_runtime_closure_v2 as closure
import native_runtime_wheelhouse as n
import native_runtime_venv as nv

ROOT=s.ROOT
OUT=ROOT/".local-runtime"
RECEIPT=ROOT/".local-slice-o"/"acquire-v1"
TOTAL=241117600
GIB=1024**3
PINS={
    ".local-slice-o/supply-v2/evidence.json":"93f6df2e6fc98e13df7344ab763e997db77b35a24217b561e02504623add226a",
    "tools/native_runtime_supply_v2.py":"e2edc2189d77d43a41c220fec100842997ed432e9d160397635e128666c1f3da",
    "tools/native_runtime_supply.py":"efd550ed0ff2ea33d35dcc70d83793d8855178a184413fdedbc697c3aa398ccd",
    "tools/native_runtime_closure_v2.py":"1941a6a2653fc992c84dc518a777f5224ca488093412ce2609b403ad286c9a3c",
    ".local-slice-o/supply-v1/evidence.json":"5ed78e7f5c690f008e32678e94d56ccbfa37d1c0d2283c352deb873202e3f956",
}
require=closure.require


def pins():
    for name,expected in PINS.items():
        p=ROOT/name
        require(n.digest(p,n.regular(p).st_size)==expected,"source/evidence pin mismatch: "+name)
    return dict(PINS)


def url_check(row):
    url=row["url"]
    if row["name"]=="torch":
        supply.exact_url(url)
        require(row["filename"]==supply.FILENAME,"torch filename mismatch")
    else:
        p=urllib.parse.urlsplit(url)
        require(p.scheme=="https" and p.netloc=="files.pythonhosted.org" and
                not p.query and not p.fragment and
                re_path(p.path,row["filename"]),"PyPI wheel URL refused")
    return url


def re_path(path,filename):
    import re
    m=re.fullmatch(r"/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/([^/]+)",path)
    return bool(m and urllib.parse.unquote(m[1])==filename)


def proposal():
    pins()
    p=ROOT/".local-slice-o/supply-v2/evidence.json"
    _,raw=n.digest(p,n.regular(p).st_size,capture=True)
    require(hashlib.sha256(raw).hexdigest()==PINS[".local-slice-o/supply-v2/evidence.json"],"evidence changed")
    doc=json.loads(raw,object_pairs_hook=n.unique,parse_constant=n.no_constant)
    require(doc["metadata_graph_complete"] is True and doc["wheel_download_bytes"]==0 and
            doc["target"]==closure.TARGET and doc["problems"]==[],"invalid supply state")
    lock=doc["lock_proposal"]
    require(lock["schema"]==2 and lock["target"]==closure.TARGET and
            lock["roots"]==sorted(closure.ROOTS),"lock shape")
    rows=doc["rows"]
    require(len(rows)==len(lock["wheels"])==35 and
            len({r["name"] for r in rows})==len({r["filename"] for r in rows})==35,
            "supply count")
    require(sorted([{k:r[k] for k in ("name","version","filename","sha256","size")} for r in rows],
                   key=lambda r:r["name"])==lock["wheels"],"lock rows mismatch")
    require(sum(r["size"] for r in rows)==TOTAL,"aggregate size")
    for row in rows:
        require(row["name"] in closure.ALLOWED and row["version"]==s.VERSIONS[row["name"]] and
                type(row["size"]) is int and 0<row["size"]<=TOTAL and
                n.HEX.fullmatch(row["sha256"]) and n.HEX.fullmatch(row["metadata_sha256"]) and
                row["sidecar_verified"] is True,"invalid row")
        closure.tags_for(row["filename"],row["name"],row["version"])
        url_check(row)
    return rows,lock


def resources(remaining):
    r=nv.wsl_resources()
    require(r["cpu_percent"]<=50 and r["available_ram_bytes"]>=3*GIB and
            r["disk_free_bytes"]>=GIB+remaining,"WSL resource gate refused")
    return r


def download(row,directory,receipt,opener):
    url=url_check(row)
    target=directory/row["filename"]
    partial=directory/(row["filename"]+".partial")
    require(not target.exists() and not partial.exists(),"existing wheel path")
    req=urllib.request.Request(url,headers={"User-Agent":"lojban-lexigen-wheel-acquisition/1",
                                            "Accept-Encoding":"identity"})
    h=hashlib.sha256()
    start=time.monotonic()
    with opener.open(req,timeout=15) as response:
        require(response.status==200 and response.geturl()==url and
                response.headers.get("Content-Encoding","identity")=="identity" and
                response.headers.get("Content-Length")==str(row["size"]),"response identity/length refused")
        with partial.open("xb") as f:
            while receipt["received_bytes"]<row["size"]:
                require(time.monotonic()-start<150,"wheel elapsed budget")
                chunk=response.read(min(1024**2,row["size"]-receipt["received_bytes"]))
                require(bool(chunk),"short wheel")
                f.write(chunk)
                h.update(chunk)
                receipt["received_bytes"]+=len(chunk)
            require(not response.read(1),"oversized wheel")
            f.flush()
            os.fsync(f.fileno())
    receipt["received_sha256"]=h.hexdigest()
    require(h.hexdigest()==row["sha256"],"wheel SHA mismatch")
    require(n.digest(partial,row["size"])==row["sha256"],"stored wheel SHA mismatch")
    # Exclusive hard-link publication; never overwrite an existing target.
    os.link(partial,target)
    partial.unlink()
    require(n.regular(target).st_size==row["size"],"published size mismatch")
    receipt["verified"]=True


def inventory(path,row):
    before=n.regular(path)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as f:
        require(n.identity(before)==n.identity(os.fstat(f.fileno())),"archive identity changed")
        count,_=closure.v1.central_budget(f,row["size"])
        with zipfile.ZipFile(f) as z:
            require(len(z.infolist())==count,"archive census")
            dist=row["name"]+"-"+row["version"]+".dist-info/"
            meta=z.read(dist+"METADATA")
            require(len(meta)<=closure.v1.MAX_METADATA and
                    hashlib.sha256(meta).hexdigest()==row["metadata_sha256"],"actual/sidecar metadata mismatch")
            msg=closure.v1.read_headers(meta)
            names=[]
            for item in z.infolist():
                base=item.filename.rsplit("/",1)[-1].upper()
                if item.is_dir() or not (base.startswith(("LICENSE","LICENCE","NOTICE","COPYING","COPYRIGHT"))
                   or (".dist-info/licenses/" in item.filename)):
                    continue
                require(len(names)<2048,"license inventory count")
                names.append(dict(path=item.filename,declared_bytes=item.file_size,crc32=f"{item.CRC:08x}"))
            result=dict(name=row["name"],metadata_sha256=row["metadata_sha256"],
                license=str(msg.get("License",""))[:8192],
                license_expression=str(msg.get("License-Expression",""))[:1024],
                license_classifiers=[str(x) for x in msg.get_all("Classifier",[]) if str(x).startswith("License ::")],
                license_files=[str(x) for x in msg.get_all("License-File",[])],
                archive_license_notice_entries=names,permission_verified=False)
            result["missing_declaration"]=not any(result[k] for k in ("license","license_expression","license_classifiers"))
        require(n.identity(before)==n.identity(os.fstat(f.fileno()))==n.identity(n.regular(path)),"archive changed")
    return result


def child(admission_pin):
    raw=(RECEIPT/"admission.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest()==admission_pin,"admission pin mismatch")
    adm=json.loads(raw,object_pairs_hook=n.unique,parse_constant=n.no_constant)
    require(nv.admitted(adm["host"],adm["disk_free_bytes"]) and
            adm["disk_free_bytes"]>=GIB+TOTAL,"host gate refused")
    require(adm["source_sha256"]==hashlib.sha256(Path(__file__).read_bytes()).hexdigest() and
            adm["shell_sha256"]==hashlib.sha256(Path(__file__).with_suffix(".sh").read_bytes()).hexdigest(),
            "acquisition source changed")
    require(sys.platform=="linux" and sys.version_info[:3]==(3,12,3) and os.uname().machine=="x86_64",
            "wrong target")
    s.write_new(RECEIPT/"started.json",{"admission_sha256":admission_pin})
    report=dict(admission_sha256=admission_pin,source_pins=PINS,rows=[],license_inventory=[],
        acquired=False,wheel_identity_verified=False,dependency_closure_verified=False,
        installed=False,import_abi_verified=False,install_admitted=False,
        permission_verified=False,formal_offline_gate=False,formal_quality_gate=False,
        received_bytes=0,expected_bytes=TOTAL)
    try:
        rows,lock=proposal()
        report["initial_wsl_resources"]=resources(TOTAL)
        OUT.mkdir(mode=0o700)
        directory=OUT/"wheelhouse"
        directory.mkdir(mode=0o700)
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),s.NoRedirect())
        for row in rows:
            rec=dict(name=row["name"],filename=row["filename"],expected_bytes=row["size"],
                     received_bytes=0,verified=False,expected_sha256=row["sha256"])
            report["rows"].append(rec)
            try:
                rec["resources"]=resources(TOTAL-report["received_bytes"])
                download(row,directory,rec,opener)
            finally:
                report["received_bytes"]+=rec["received_bytes"]
                s.write_new(RECEIPT/(row["name"]+".json"),rec)
            print(row["name"],rec["received_bytes"],"verified",flush=True)
        require(report["received_bytes"]==TOTAL and
                {p.name for p in directory.iterdir()}=={r["filename"] for r in rows} and
                all(n.digest(directory/r["filename"],r["size"])==r["sha256"] for r in rows),
                "final census/hash mismatch")
        report["acquired"]=report["wheel_identity_verified"]=True
        report["lock_sha256"]=s.write_new(OUT/"wheelhouse.lock.json",lock)
        report["closure_resources"]=resources(0)
        result=closure.closure(OUT,report["lock_sha256"])
        report["closure_sha256"]=s.write_new(RECEIPT/"closure.json",result)
        report["dependency_closure_verified"]=result["dependency_closure_verified"]
        # Inventory only after bounded static validation; no candidate code loaded.
        require(report["dependency_closure_verified"],"static closure refused: "+str(result.get("blocker")))
        for row in rows:
            report["license_inventory"].append(inventory(directory/row["filename"],row))
        report["license_inventory_complete"]=True
        pins()
    except Exception as exc:
        report["failure"]=type(exc).__name__+": "+str(exc)[:220]
    digest=s.write_new(RECEIPT/"evidence.json",report)
    print(json.dumps(dict(evidence_sha256=digest,received_bytes=report["received_bytes"],
        verified_count=sum(r["verified"] for r in report["rows"]),lock_sha256=report.get("lock_sha256"),
        closure=report["dependency_closure_verified"],failure=report.get("failure")),sort_keys=True),flush=True)
    return 0 if report.get("license_inventory_complete") and "failure" not in report else 2


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host",action="store_true")
    p.add_argument("--child")
    p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if a.host:
        require(not OUT.exists() and not OUT.is_symlink(),"runtime already exists")
        # N's inode/descriptor identity is Linux-specific. The child repeats
        # all pins before any network access with the native identity checks.
        for name,expected in PINS.items():
            p=ROOT/name
            require(p.is_file() and not p.is_symlink() and p.stat().st_size<=4*1024**2
                    and hashlib.sha256(p.read_bytes()).hexdigest()==expected,"host source pin mismatch")
        gate=s.host_gate()
        RECEIPT.mkdir(mode=0o700)
        gate["source_sha256"]=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        gate["shell_sha256"]=hashlib.sha256(Path(__file__).with_suffix(".sh").read_bytes()).hexdigest()
        pin=s.write_new(RECEIPT/"admission.json",gate)
        if not gate["admitted"] or gate["disk_free_bytes"]<GIB+TOTAL:
            print(json.dumps(gate))
            return 2
        return subprocess.run(["wsl.exe","--exec","/bin/bash",
            "/mnt/d/Codex/lojban-lexigen/tools/native_runtime_acquire.sh",pin],timeout=600).returncode
    require(a.child and n.HEX.fullmatch(a.child),"host admission required")
    return child(a.child)


class Tests(unittest.TestCase):
    def test_proposal(self):
        rows,lock=proposal()
        self.assertEqual(len(rows),35)
        self.assertEqual(sum(r["size"] for r in rows),TOTAL)
        self.assertEqual(lock["schema"],2)
    def test_url(self):
        rows,_=proposal()
        r=next(r for r in rows if r["name"]!="torch")
        for bad in ("https://evil.test/x.whl",r["url"]+"?x=1",r["url"]+".metadata"):
            with self.assertRaises(ValueError):
                url_check(dict(r,url=bad))


if __name__=="__main__":
    raise SystemExit(main())

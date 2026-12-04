"""Prepare a local-only rights review worksheet from the pinned O supply.
Never infer permission from a license declaration. No network or candidate imports.
A supplied external receipt can be checked structurally, not authenticated here.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import unittest

import native_runtime_install as install
import local_semantic as ls

ROOT=ls.ROOT
LOCK=ROOT/".local-runtime/wheelhouse.lock.json"
SUPPLY=ROOT/".local-slice-o/supply-v2/evidence.json"
ACQUIRE=ROOT/".local-slice-o/acquire-v1/evidence.json"
OUT=ROOT/".local-slice-p/rights-handoff-v1"
RIGHTS=ROOT/".local-runtime/local-execution-rights.json"
LOCK_SHA="22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
SUPPLY_SHA="93f6df2e6fc98e13df7344ab763e997db77b35a24217b561e02504623add226a"
ACQUIRE_SHA="b69f59f73b3692aafe43a76ce6c957dedccb1e33964ee47f292fc410206e61db"
INSTALL_SHA="e10e9059958d3349c5e1bdcf650c564432f0e56acc669796848bbdfc7a758e6f"
IDENTITY=("name","version","filename","size","sha256")
FLAGS=dict(local_execution_permission_verified=False,redistribution_permission_verified=False,
           install_admitted=False,formal_offline_gate=False,formal_quality_gate=False,
           formal_performance_gate=False,freeze_allowed=False,private_test_accessed=False)
require=install.require
def read_pinned(path,digest,limit):
    require(install.hex64(digest) and path.is_file() and not path.is_symlink()
            and 0<path.stat().st_size<=limit,"missing_or_oversized_pinned_input")
    with path.open("rb") as f:
        raw=f.read(limit+1)
    require(len(raw)<=limit and hashlib.sha256(raw).hexdigest()==digest,"pin_mismatch")
    return ls.strict_json(raw)

def worksheet(lock,supply,acquire,expected_count,expected_size):
    require(set(lock)=={"schema","target","roots","wheels"} and type(lock["schema"]) is int
            and lock["schema"]==2 and lock["target"]==install.closure.TARGET
            and lock["roots"]==sorted(install.closure.ROOTS),"lock_schema")
    rows=lock["wheels"]
    require(isinstance(rows,list) and len(rows)==expected_count and
            all(set(r)==set(IDENTITY) and type(r["size"]) is int and r["size"]>0
                and install.hex64(r["sha256"]) for r in rows)
            and len({r["name"] for r in rows})==len({r["filename"] for r in rows})==expected_count
            and sum(r["size"] for r in rows)==expected_size,"lock_census")
    install.versions(rows)
    require(supply["metadata_graph_complete"] is True and supply["wheel_download_bytes"]==0
            and supply["problems"]==[] and supply["lock_proposal"]==lock,"supply_binding")
    require(acquire["acquired"] is True and acquire["wheel_identity_verified"] is True
            and type(acquire["received_bytes"]) is int and acquire["received_bytes"]==expected_size,
            "acquisition_binding")
    observed=acquire["rows"]
    require(len(observed)==expected_count and len({r["name"] for r in observed})==expected_count,"acquire_census")
    byname={r["name"]:r for r in observed}
    public=supply["rows"]
    require(len(public)==expected_count and len({r["name"] for r in public})==expected_count,"supply_census")
    lookup={r["name"]:r for r in public}
    result=[]
    for row in sorted(rows,key=lambda r:r["name"]):
        r=lookup[row["name"]];a=byname[row["name"]]
        require(all(r[k]==row[k] for k in IDENTITY) and r["sidecar_verified"] is True
                and install.hex64(r["metadata_sha256"]),"sidecar_identity")
        require(a["verified"] is True and a["filename"]==row["filename"] and a["expected_sha256"]==row["sha256"]
                and a["received_sha256"]==row["sha256"] and type(a["received_bytes"]) is int
                and a["received_bytes"]==a["expected_bytes"]==row["size"],"acquired_identity")
        for key in ("license","license_expression"):
            require(isinstance(r[key],str) and len(r[key])<=8192,"declaration")
        require(isinstance(r["license_files"],list) and len(r["license_files"])<=100
                and all(isinstance(x,str) and len(x)<=1024 for x in r["license_files"]),"declaration_files")
        result.append(dict(**row,source_url=r["url"],sidecar_sha256=r["metadata_sha256"],
                           declared_license=r["license"],declared_license_expression=r["license_expression"],
                           declared_license_files=r["license_files"],
                           actual_archive_notice_review=None,local_execution_authorized=None,
                           redistribution_authorized=None,approval_reference=None))
    return result

def check_receipt(doc,lock,rows,lock_sha):
    # Structural only. The caller must have independently authenticated the
    # external receipt and expected digest. No receipt is produced by this tool.
    install.validate_rights(doc,lock["wheels"],lock_sha)
    expected={r["filename"]:r for r in rows}
    require(all(r["source_url"]==expected[r["filename"]]["source_url"] for r in doc["rows"]),
            "receipt_source_mismatch")
    return dict(FLAGS,receipt_structure_valid=True,receipt_source_matches=True,
                declared_local_execution_approvals=len(doc["rows"]),
                declared_redistribution_approvals=sum(r["redistribution_authorized"] for r in doc["rows"]),
                external_authenticity_verified=False)

def originals():
    require(install.sha(ROOT/"tools/native_runtime_install.py")==INSTALL_SHA,"installer_source_pin")
    lock=read_pinned(LOCK,LOCK_SHA,65536)
    supply=read_pinned(SUPPLY,SUPPLY_SHA,1024**2)
    acquire=read_pinned(ACQUIRE,ACQUIRE_SHA,1024**2)
    require(acquire["lock_sha256"]==LOCK_SHA,"acquire_lock_pin")
    return lock,supply,acquire

def prepare():
    lock,supply,acquire=originals()
    rows=worksheet(lock,supply,acquire,35,241117600)
    data=dict(FLAGS,schema=1,scope="pending-local-rights-review-not-installer-receipt",
              lock_sha256=LOCK_SHA,supply_sha256=SUPPLY_SHA,acquisition_sha256=ACQUIRE_SHA,
              installer_sha256=INSTALL_SHA,actual_archive_notice_review_complete=False,
              pending_rows=len(rows),rows=rows)
    # Verify before publishing the review draft; the existing lock and wheelhouse
    # are never changed, and no installer-ready rights document is generated.
    require(originals()==(lock,supply,acquire),"originals_changed")
    OUT.mkdir(parents=True,exist_ok=False)
    digest=install.bootstrap.write_new(OUT/"pending-review.json",data)
    return dict(FLAGS,draft_sha256=digest,pending_rows=len(rows),
                declared_license_or_expression_missing=sum(not(r["declared_license"] or r["declared_license_expression"]) for r in rows),
                declared_license_files_missing=sum(not r["declared_license_files"] for r in rows),
                rights_receipt_present=RIGHTS.is_file(),actual_archive_notice_review_complete=False)

class Tests(unittest.TestCase):
    def fixture(self):
        rows=[dict(name=n,version={"torch":"2.11.0+cpu","transformers":"5.8.0"}.get(n,"1.0"),
                   filename=n+".whl",size=7,sha256="a"*64) for n in sorted(install.closure.ROOTS)]
        lock=dict(schema=2,target=install.closure.TARGET,roots=sorted(install.closure.ROOTS),wheels=rows)
        supply=dict(metadata_graph_complete=True,wheel_download_bytes=0,problems=[],lock_proposal=lock,
                    rows=[dict(r,sidecar_verified=True,metadata_sha256="b"*64,license="synthetic",
                        license_expression="",license_files=["LICENSE"],url=("https://download.pytorch.org/whl/cpu/" if r["name"]=="torch"
                        else "https://files.pythonhosted.org/packages/a/")+r["filename"]) for r in rows])
        acquire=dict(acquired=True,wheel_identity_verified=True,received_bytes=28,
                     rows=[dict(name=r["name"],filename=r["filename"],verified=True,expected_sha256=r["sha256"],
                         received_sha256=r["sha256"],received_bytes=7,expected_bytes=7) for r in rows])
        return lock,supply,acquire
    def test_pending_and_negative(self):
        import copy
        lock,supply,acquire=self.fixture()
        rows=worksheet(lock,supply,acquire,4,28)
        self.assertEqual(len(rows),4)
        self.assertTrue(all(r["local_execution_authorized"] is None and r["redistribution_authorized"] is None for r in rows))
        for field,val in (("received_bytes",True),("verified",False),("received_sha256","c"*64)):
            bad=copy.deepcopy(acquire);bad["rows"][0][field]=val
            with self.assertRaises(ValueError):worksheet(lock,supply,bad,4,28)
        with self.assertRaises(ValueError):check_receipt(dict(schema=1,scope="local-install-only",lock_sha256="a"*64,rows=rows),lock,rows,"a"*64)
    def test_external_assertion_not_authenticity(self):
        lock,supply,acquire=self.fixture();rows=worksheet(lock,supply,acquire,4,28)
        rights=dict(schema=1,scope="local-install-only",lock_sha256="c"*64,rows=[
            dict(filename=r["filename"],sha256=r["sha256"],source_url=r["source_url"],license_expression="synthetic",
                 local_execution_authorized=True,redistribution_authorized=False,approval_reference="fixture") for r in rows])
        self.assertFalse(check_receipt(rights,lock,rows,"c"*64)["local_execution_permission_verified"])
        rights["rows"][0]["source_url"]=rights["rows"][0]["source_url"].replace("/packages/a/","/packages/b/")
        with self.assertRaises(ValueError):check_receipt(rights,lock,rows,"c"*64)

def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true")
    g.add_argument("--prepare",action="store_true")
    g.add_argument("--check-receipt-sha256")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    try:
        if a.prepare:
            result=prepare()
        else:
            lock,supply,acquire=originals()
            rows=worksheet(lock,supply,acquire,35,241117600)
            result=check_receipt(read_pinned(RIGHTS,a.check_receipt_sha256,262144),lock,rows,LOCK_SHA)
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0
    except (OSError,ValueError,KeyError,TypeError) as e:
        print(json.dumps(dict(FLAGS,failure=type(e).__name__,receipt_structure_valid=False)))
        return 2
if __name__=="__main__":
    sys.exit(main())

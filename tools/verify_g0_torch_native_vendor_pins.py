#!/usr/bin/env python3
"""Offline validation of source pins only; does not fetch or read vendor files."""
import hashlib
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/evidence/g0-torch-native-vendor-pins-20261206.json"
RC_PATH = ROOT / "docs/evidence/g0-torch-rc-public-metadata-20261206.json"
RC_PIN = "19f357b2d69ad18de1b48bcf533dee96394f12b490a750fc917a327336e96425"
RAW = "5d9fd50da7701c7908b810b19c8a972a4c482310bb0a235476dd3300fc746e70"
CANON = "3ea123f9175aa3b00c2967f2a3436780111ac2a0832a2f1c30cb65175c37fd4b"
TORCH = "70d99e998b4955e0049d13a98d77ae1b14db1f45"
LINKS = {
    "google/XNNPACK": "XNNPACK",
    "pytorch/cpuinfo": "cpuinfo",
    "pytorch/fbgemm": "fbgemm",
    "pytorch/gloo": "gloo",
    "shibatch/sleef": "sleef",
    "intel/ideep": "ideep",
    "Maratyszcza/pthreadpool": "pthreadpool",
}
PINS = [
    ("pytorch/pytorch", ".gitmodules", "27976038d49424da0d71961b222dd2982fdea395", 4761, "ccb097b2b5687af7c43b81ab250cf4fdc6e00b0663db54a9360d97ed907a30df", "parent_gitmodules"),
    ("pytorch/pytorch", "cmake/Dependencies.cmake", "dac0d1f41c3bd2cc47c14b21a4e77f077e73fbfd", 63375, "3d365ea956da23cc2bbaa070e64c28c085f08069489e6dca58c4af6ccc128deb", "conditional_build_recipe"),
    ("pytorch/pytorch", "CMakeLists.txt", "188f08bb272f5d3d25706810c6245767b27ef87a", 56187, "9ddbecf663dbc0991905e12c0a18e0843b99c204fda9afcfbc583cbd4302564d", "conditional_build_recipe"),
    ("google/XNNPACK", "LICENSE", "aa0e3666823dc336c360c27d8d10abf5efd9c252", 1560, "63f519e15726f4c4f830bd958f694c84fecb4e0a4cacc527d2696bb71ef95ada", "BSD-3-Clause-style"),
    ("pytorch/cpuinfo", "LICENSE", "3f9a4f020cec01f29e5b9dce6630e02d82f2118d", 1424, "8e7e60636c3aa0cb03571a1a841ce5697f9551ff92b3c426c2561613d15ade70", "BSD-2-Clause-style"),
    ("pytorch/fbgemm", "LICENSE", "1c8dd93e668d0fee72d84557dd239e5bfde52a6c", 1535, "12c2370ec32e78115dcd71ba22cdcb1297320fdc4ade81f798136d42357c58b8", "BSD-3-Clause-style"),
    ("pytorch/gloo", "LICENSE", "221dd2a126789f1092239f05f9d1e976f12ea237", 1525, "2afbc572cf7f60888159bc2ca48ba58f8adec06682ae5de820d61449d1eeea81", "BSD-3-Clause-style"),
    ("shibatch/sleef", "LICENSE.txt", "36b7cd93cdfbac762f5be4c6ce276df2ea6305c2", 1338, "c9bff75738922193e67fa726fa225535870d2aa1059f91452c411736284ad566", "BSL-1.0"),
    ("intel/ideep", "LICENSE", "2956417a74d1013d7e83b15e2d8e42332db0a1d5", 1062, "a26add03107a53a605a89711b9b7dbd4f5dd668ae193a912e01a879366a23b0e", "MIT-style"),
    ("Maratyszcza/pthreadpool", "LICENSE", "27aa856e421b97959e3454523ce7108601f31677", 1378, "57814a606b4d0fb087d9a534919084b6c11b58a4174cb5a4aef200187780dc3a", "BSD-2-Clause-style"),
    ("intel/ideep", ".gitmodules", "49b42bf254aa54b51148a08b17c6c6774f83ddc0", 82, "f656ad15f441d51b16019d1ff781bde335508d66f034d59e61efd328f5fd18de", "nested_gitmodules"),
    ("uxlfoundation/oneDNN", "LICENSE", "4de7f5cf14b3c9f8fbb74f6935ba826dd77cc8c1", 11607, "e9fc874fc09801b9acf3411ba72394098473704d832d713404b6c4861a086318", "Apache-2.0"),
]
NESTED = {"parent":"third_party/ideep","parent_tree":"21e023a40e2ae827d5aa042b825cc67c057e88fd","path":"mkl-dnn","revision":"f1d471933dc852f956fd05389f9313c7148783d5"}

def require(ok, why):
    if not ok:
        raise ValueError(why)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate key")
        d[k]=v
    return d

def reject(value):
    raise ValueError("nonfinite JSON")

def parse(b):
    return json.loads(b,object_pairs_hook=unique,parse_constant=reject)

def semantics(d):
    require(set(d)=={"schema","baseline","scope","torch_candidate","source_tree","third_party_tree","direct_third_party_gitlinks","nested_gitlink","sources","limitations","actual_build_verified","actual_native_inclusion_verified","formal_g0_accepted","archive_notice_audit","execution_permission","redistribution_permission"},"schema")
    require(type(d["schema"]) is int and d["schema"]==1,"schema version")
    require(d["baseline"]=="68b531a2d7ee3622b75dbe84bbf16f4ec9b1c97d" and d["torch_candidate"]==TORCH,"baseline")
    require(d["source_tree"]=="0d76530f7677c77a95e99ffd1d479ec0a09f0ea7" and d["third_party_tree"]=="deb7238ef93bd10de709f1e4962c8eb8689f4258","tree pins")
    require(d["scope"]=="Bounded public source candidate pins only; no third-party source text retained or redistributed.","scope")
    require(all(d[k] is False for k in ("actual_build_verified","actual_native_inclusion_verified","formal_g0_accepted")),"acceptance promotion")
    require(all(d[k]=="0/35" for k in ("archive_notice_audit","execution_permission","redistribution_permission")),"rights promotion")
    require(len(d["direct_third_party_gitlinks"])==35,"gitlink census")
    links={}
    for row in d["direct_third_party_gitlinks"]:
        require(set(row)=={"path","revision"} and re.fullmatch(r"third_party/[A-Za-z0-9_.-]+",row["path"]) is not None,"gitlink schema")
        require(row["path"] not in links and re.fullmatch("[0-9a-f]{40}",row["revision"]) is not None,"gitlink identity")
        links[row["path"]]=row["revision"]
    require(d["nested_gitlink"]==NESTED,"nested gitlink")
    require(len(d["sources"])==len(PINS),"source census")
    for row,pin in zip(d["sources"],PINS):
        require(set(row)=={"repository","revision","path","blob","bytes","sha256","classification"},"source pin schema")
        require(tuple(row[k] for k in ("repository","path","blob","bytes","sha256","classification"))==pin and type(row["bytes"]) is int,"source pin")
        repo=row["repository"]
        expected=TORCH if repo=="pytorch/pytorch" else NESTED["revision"] if repo=="uxlfoundation/oneDNN" else links["third_party/"+LINKS[repo]]
        require(row["revision"]==expected,"gitlink/source binding")
    require(len(d["limitations"])==4,"limitations census")
    require(sha(json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode())==CANON,"complete semantic evidence pin")
    return {"source_pins":12,"license_pins":8,"direct_gitlinks":35,"nested_gitlinks_examined":1,"raw_source_reverified_offline":False,"actual_build_verified":False,"actual_native_inclusion_verified":False,"formal_g0_accepted":False,"archive_notice_audit":"0/35","execution_permission":"0/35","redistribution_permission":"0/35"}

def bind_rc(d, rc):
    require(rc["publisher"]["candidate_source_revision"]==d["torch_candidate"]
        and rc["publisher"]["source_tree"]==d["source_tree"]
        and rc["formal"]["actual_build_source_verified"] is False
        and rc["formal"]["actual_archive_notice_verified"] is False,"prior RC candidate and boundary")

def verify(b):
    require(len(b)<65536,"size")
    d=parse(b)
    require(sha(b)==RAW,"raw pin")
    require(sha(json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode())==CANON,"canonical pin")
    result=semantics(d)
    raw=RC_PATH.read_bytes()
    require(sha(raw)==RC_PIN,"prior RC pin")
    bind_rc(d,parse(raw))
    return result

class Tests(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(verify(EVIDENCE.read_bytes())["license_pins"],8)
    def mutation(self,fn,reason):
        d=parse(EVIDENCE.read_bytes())
        fn(d)
        with self.assertRaisesRegex(ValueError,reason):
            semantics(d)
    def test_raw(self):
        with self.assertRaisesRegex(ValueError,"raw pin"):
            verify(EVIDENCE.read_bytes()+b" ")
    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError,"duplicate key"):
            verify(b'{"a":1,"a":2}')
    def test_pin(self):
        self.mutation(lambda d:d["sources"][3].__setitem__("sha256","0"*64),"source pin")
    def test_gitlink(self):
        self.mutation(lambda d:next(r for r in d["direct_third_party_gitlinks"] if r["path"]=="third_party/XNNPACK").__setitem__("revision","0"*40),"gitlink/source binding")
    def test_nested(self):
        self.mutation(lambda d:d["nested_gitlink"].__setitem__("revision","0"*40),"nested gitlink")
    def test_rights(self):
        self.mutation(lambda d:d.__setitem__("execution_permission","1/35"),"rights promotion")
    def test_build(self):
        self.mutation(lambda d:d.__setitem__("actual_build_verified",True),"acceptance promotion")
    def test_missing(self):
        self.mutation(lambda d:d["sources"].pop(),"source census")
    def test_raw_source_forbidden(self):
        self.mutation(lambda d:d["sources"][0].__setitem__("raw_base64","YQ=="),"source pin schema")
    def test_unexamined_gitlink(self):
        self.mutation(lambda d:d["direct_third_party_gitlinks"][0].__setitem__("revision","0"*40),"complete semantic evidence pin")
    def test_limitations_changed(self):
        self.mutation(lambda d:d["limitations"].__setitem__(0,"All actual dependencies verified."),"complete semantic evidence pin")
    def test_rc_mismatch(self):
        d=parse(EVIDENCE.read_bytes());rc=parse(RC_PATH.read_bytes())
        rc["publisher"]["source_tree"]="0"*40
        with self.assertRaisesRegex(ValueError,"prior RC candidate"):
            bind_rc(d,rc)

if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:
        unittest.main(argv=[sys.argv[0]])
    elif not sys.argv[1:]:
        print(json.dumps(verify(EVIDENCE.read_bytes()),sort_keys=True))
    else:
        raise SystemExit("usage: verifier [--self-test]")


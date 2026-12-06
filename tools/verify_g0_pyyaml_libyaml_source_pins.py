#!/usr/bin/env python3
"""Verify fixed public PyYAML/LibYAML source pins; no raw source or wheel access."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

PATH = Path(__file__).resolve().parents[1] / "docs/evidence/g0-pyyaml-libyaml-source-pins-20261206.json"
RAW = "c0d3362a9c19dee27718f95cce2791efb65c5c37c5890cc1bcf0b46db3b9fb7a"
CANON = "94984bb1567bb614c7198ba370f4c8a35c36512fece99d79fe64c0550901cb68"
P = "49790e73684bebad1df05ef8d828fa12f685bffb"
L = "2c891fc7a770e8ba2fec34fc6b545c672beb37e6"
PINS = [
    ("yaml/pyyaml", P, ".github/workflows/ci.yaml", "06c033e634f04f6364e40d34fc9e229468b1ce9b", 24890, "5004399ff14a6683eb02e45882fc3ffc5e4d6b8bb78f5496a26269fe67dd6ea8"),
    ("yaml/pyyaml", P, "packaging/build/libyaml.sh", "74957cfb45f4d9bfd48785c0987cf5ec79a5059e", 1208, "8ca31fdc0d246ddc2fd050bdf15d385844d723b9bd4363d56ee89ef4af5fa118"),
    ("yaml/pyyaml", P, "packaging/_pyyaml_pep517.py", "5f390266320a5eb6c3c8314b218dc7a1652645cc", 1149, "eb8e054c96cf10ec659e9d88fe7c9b9950ce1cd10c570a8ba77c05d4b7491c45"),
    ("yaml/pyyaml", P, "pyproject.toml", "00ce069c6f896d8a7d42af6c9ec24b364c7f9d47", 240, "ed2365bda4f2d4d1a7195dc63411fcfe0b69d923454b356fc597815aa9747f68"),
    ("yaml/pyyaml", P, "setup.py", "098bacbe98dfad235ea80a187cd7239b4354c3e7", 12364, "8c64fd68b39ea04cc37ffea4a770579c966e8d8c845246144b0b6f18fc836edd"),
    ("yaml/libyaml", L, "License", "3d82c281ee8ceb45368153139f5935bd8d39c816", 1101, "c40112449f254b9753045925248313e9270efa36d226b22d82d4cc6c43c57f29"),
    ("yaml/libyaml", L, "configure.ac", "92426f04ec4347da5061927d2e9b3ad5442bb736", 2292, "697009f2d6989fc94a1331b2ee52ee9bc5d4599f419e13cc35ed93451fce1fda"),
]
LOCK = {"filename":"pyyaml-6.0.3-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl","sha256":"ba1cc08a7ccde2d2ec775841541641e4548226580ab850948cbfda66a1befcdc","bytes":807870}
LIBYAML = {"default_ref":"0.2.5","tag_object":"65d19898a301b817261003b00d1dcef00895a7b4","observed_commit":L,"tag_verified":False,"tag_verification_reason":"unsigned","source_license_classification":"MIT-style"}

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
    return json.loads(b, object_pairs_hook=unique, parse_constant=reject)

def canonical(d):
    return json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()

def semantics(d):
    require(type(d) is dict and set(d)=={"schema","baseline","scope","lock","pyyaml_candidate","pyyaml_tree","libyaml","sources","findings","remaining","actual_build_verified","actual_native_inclusion_verified","archive_notice_audit","execution_permission","redistribution_permission","formal_g0_accepted"},"schema")
    require(type(d["schema"]) is int and d["schema"]==1,"schema version")
    require(d["baseline"]=="cde76f57e57692820c5d61c2e1ed7d927ffd21b1","baseline")
    require(d["scope"]=="Public source pins only; no source bytes retained in deliverables.","scope")
    require(d["lock"]==LOCK and type(d["lock"]["bytes"]) is int,"lock pin")
    require(d["pyyaml_candidate"]==P and d["pyyaml_tree"]=="cc3c38cf19e65d75cecde7f40e0144813e480ce1","PyYAML candidate")
    require(d["libyaml"]==LIBYAML and d["libyaml"]["tag_verified"] is False,"LibYAML candidate/tag")
    require(all(d[k] is False for k in ("actual_build_verified","actual_native_inclusion_verified","formal_g0_accepted")),"acceptance promotion")
    require(all(d[k]=="0/35" for k in ("archive_notice_audit","execution_permission","redistribution_permission")),"rights promotion")
    require(type(d["sources"]) is list and len(d["sources"])==len(PINS),"source census")
    for r,p in zip(d["sources"],PINS):
        require(type(r) is dict and set(r)=={"repository","revision","path","blob","bytes","sha256"},"source schema")
        require(type(r["bytes"]) is int and tuple(r[k] for k in ("repository","revision","path","blob","bytes","sha256"))==p,"source pin")
    require(sha(canonical(d))==CANON,"complete semantic evidence pin")
    return {"source_pins":7,"libyaml_candidate_revision":L,"raw_source_reverified_offline":False,"actual_build_verified":False,"actual_native_inclusion_verified":False,"formal_g0_accepted":False,"archive_notice_audit":"0/35","execution_permission":"0/35","redistribution_permission":"0/35"}

def verify(b):
    require(type(b) is bytes and len(b)<65536,"size")
    d=parse(b)
    require(sha(b)==RAW,"raw pin")
    return semantics(d)

class Tests(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(verify(PATH.read_bytes())["source_pins"],7)
    def mutation(self,fn,reason):
        d=parse(PATH.read_bytes());fn(d)
        with self.assertRaisesRegex(ValueError,reason):
            semantics(d)
    def test_raw(self):
        with self.assertRaisesRegex(ValueError,"raw pin"):
            verify(PATH.read_bytes()+b" ")
    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError,"duplicate key"):
            verify(b'{"x":1,"x":2}')
    def test_source(self):
        self.mutation(lambda d:d["sources"][0].update(sha256="0"*64),"source pin")
    def test_missing(self):
        self.mutation(lambda d:d["sources"].pop(),"source census")
    def test_revision(self):
        self.mutation(lambda d:d["libyaml"].update(observed_commit="0"*40),"LibYAML candidate")
    def test_tag(self):
        self.mutation(lambda d:d["libyaml"].update(tag_verified=True),"LibYAML candidate")
    def test_build(self):
        self.mutation(lambda d:d.update(actual_build_verified=True),"acceptance promotion")
    def test_inclusion(self):
        self.mutation(lambda d:d.update(actual_native_inclusion_verified=True),"acceptance promotion")
    def test_rights(self):
        self.mutation(lambda d:d.update(redistribution_permission="1/35"),"rights promotion")
    def test_raw_source(self):
        self.mutation(lambda d:d["sources"][0].update(raw_base64="YQ=="),"source schema")
    def test_findings(self):
        self.mutation(lambda d:d["findings"].append("Actual link verified"),"complete semantic evidence pin")
    def test_lock(self):
        self.mutation(lambda d:d["lock"].update(sha256="0"*64),"lock pin")

if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:
        unittest.main(argv=[sys.argv[0]])
    elif not sys.argv[1:]:
        print(json.dumps(verify(PATH.read_bytes()),sort_keys=True))
    else:
        raise SystemExit("usage: verifier [--self-test]")


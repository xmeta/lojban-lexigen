#!/usr/bin/env python3
"""Verify fixed public native source delta; no archive or toolchain access."""
import base64
import hashlib
import json
import sys
import unittest
from pathlib import Path

PATH = Path(__file__).resolve().parents[1] / "docs/evidence/g0-numpy-native-source-delta-20261206.json"
RAW = "d0ad303f4f4fedfc9da704b1add16cdc2cabe26e84824658c4dbee1e00835099"
CANON = "94f4b2b4e3ab9cb94237203fc2005a501fdde49e8fb6bc893c66c13be793ab46"
OB = "b5456c1b41ea88d4e0041778aa8ec09ee2a111a0"
GF = "3dd38d9ce78b3890598cb0eff18a7bec50c06f5e"
GCC = "eafe83f2f20ef0c1e7703c361ba314b44574523c"
PKG = "2f333bd4a797eb3fbf1aff77668318ff126d351b"
PINS = [
    ("OpenMathLib/OpenBLAS", OB, "LICENSE", "22745000fc9132da66655b83e0a1659155db4f51", "190b5a9c8d9723fe958ad33916bd7346d96fab3c5ea90832bb02d854f620fcff"),
    ("OpenMathLib/OpenBLAS", OB, "lapack-netlib/LICENSE", "96b04c9885751071d9513ee9871b400d75379ea8", "978539245c405775bf347b1256c36df4daf8b69a64b099e94b1d53742201621e"),
    ("OpenMathLib/OpenBLAS", OB, "GotoBLAS_00License.txt", "56a0f740dac764eaab5b8fa150770392158bb68c", "38d9eb2e3d49d73fa12b18729a112fa949f7887c3ff12be23a02c0c97d9fb5b8"),
    ("MacPython/gfortran-install", GF, "LICENSE.md", "ae049019bfaec3130668d674da7cc3f65c548bf3", "c61a1562693532aa8657a8f2d1bfa805a6f897e222ac20ff333f8a273c71637a"),
    ("MacPython/gfortran-install", GF, "gfortran_utils.sh", "703c38568a12c7906af4ab8bcfebe643791d3c30", "65b84bc7c2e0a920546c85ec7da4b404f4b9eebae814b1137b639a1fe9d25395"),
    ("gcc-mirror/gcc", GCC, "libquadmath/COPYING.LIB", "ae23fcfda2da8599b52baff4c257847205d78c56", "32434afcc8666ba060e111d715bfdb6c2d5dd8a35fa4d3ab8ad67d8f850d2f2b"),
    ("gcc-mirror/gcc", GCC, "libgfortran/libgfortran.h", "c28b89eea0bd59c16df3375b35743d62241f38de", "36b091904f4afc7bfb0781902a27cc5ad9f2febf7a35cfd985af6d159fd5bfd1"),
    ("gcc-mirror/gcc", GCC, "libquadmath/quadmath.h", "2ab80e3aaa5b3c0f5182293f3cdf80bbffd5893f", "9de585afcdb73b15b304c64e2666038b4478396b687291794c85c0ea4aef0423"),
    ("gcc-mirror/gcc", GCC, "gcc/BASE-VER", "6d2890793d472568bda2a7937a2b3f6496a844e6", "9b51a4963779f4168662a3a6733563892ba7826bea61508c5e51cd2db3dfad11"),
    ("MacPython/openblas-libs", PKG, "LICENSE.txt", "b1dbb57acb876439b5b34e0a748403d57d6ef123", "8bcce7698314809161cc3c9a1bcad21af2c754f4219f269bbd0056b3a6e1f4a8"),
    ("MacPython/openblas-libs", PKG, ".github/workflows/posix.yml", "111508c7025c6382e1fa5a46c5c2cbed868f0909", "0d7cf9125e0f63bf773a458e1db4e96d29342202f9634ef52bfa44d1adca6331"),
]

def require(ok, why):
    if not ok:
        raise ValueError(why)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def unique(pairs):
    d = {}
    for k,v in pairs:
        require(k not in d, "duplicate key")
        d[k]=v
    return d

def reject(x):
    raise ValueError("nonfinite JSON")

def parse(b):
    return json.loads(b, object_pairs_hook=unique, parse_constant=reject)

def semantics(d):
    require(type(d["schema"]) is int and d["schema"]==1,"schema")
    require(d["scope"]=="Public fixed source text only; candidate revisions, not actual artifact build evidence.","scope")
    require(d["numpy_candidate"]=="c3d60fc8393f3ca3306b8ce8b6453d43737e3d90" and d["openblas_package_candidate"]=="0.3.30.0.7","candidate identity")
    require(all(d[k] is False for k in ("actual_native_inclusion_verified","actual_build_verified","formal_g0_accepted")),"acceptance promotion")
    require(all(d[k]=="0/35" for k in ("archive_notice_audit","execution_permission","redistribution_permission")),"rights promotion")
    require(len(d["sources"])==len(PINS),"source census")
    texts=[]
    for r,(repo,rev,path,blob,digest) in zip(d["sources"],PINS):
        require(set(r)=={"repository","revision","path","git_blob_sha1","raw_base64"},"source schema")
        require((r["repository"],r["revision"],r["path"],r["git_blob_sha1"])==(repo,rev,path,blob),"source identity")
        b=base64.b64decode(r["raw_base64"],validate=True)
        require(sha(b)==digest and hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==blob,"source pin")
        texts.append(b.decode("utf-8"))
    require("Neither the name of the OpenBLAS project" in texts[0],"OpenBLAS terms")
    require("Additional copyrights may follow" in texts[1] and "infringe any patent" in texts[1],"LAPACK terms")
    require("University of Texas at Austin" in texts[2],"GotoBLAS attribution")
    require("Matthew Brett, Isuru Fernando, Matti Picus" in texts[3],"helper attribution")
    require("No-op - already installed on manylinux image" in texts[4] and "gcc-11.3.0-2" in texts[4],"toolchain branch")
    require("Version 2.1, February 1999" in texts[5],"local LGPL text")
    require("GCC Runtime Library Exception, version" in texts[6] and "3.1" in texts[6],"Fortran exception")
    require("version 2 of the License, or (at your option) any later version" in texts[7],"quadmath header")
    require(texts[8].strip()=="8.5.0","GCC candidate version")
    require("BSD 2-Clause License" in texts[9],"packaging helper license")
    require("PLAT: x86_64, INTERFACE64: '1', MB_ML_VER: '2014'" in texts[10],"ILP64 recipe")
    return {"source_count":11,"actual_native_inclusion_verified":False,"actual_build_verified":False,"formal_g0_accepted":False,"archive_notice_audit":"0/35","execution_permission":"0/35","redistribution_permission":"0/35"}

def verify(b):
    require(len(b)<300000,"size")
    d=parse(b)
    require(sha(b)==RAW,"raw pin")
    require(sha(json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode())==CANON,"canonical pin")
    return semantics(d)

class Tests(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(verify(PATH.read_bytes())["source_count"],11)
    def test_raw(self):
        with self.assertRaisesRegex(ValueError,"raw pin"):
            verify(PATH.read_bytes()+b" ")
    def test_source(self):
        d=parse(PATH.read_bytes());d["sources"][0]["raw_base64"]="YQ=="
        with self.assertRaisesRegex(ValueError,"source pin"):
            semantics(d)
    def test_revision(self):
        d=parse(PATH.read_bytes());d["sources"][0]["revision"]="0"*40
        with self.assertRaisesRegex(ValueError,"source identity"):
            semantics(d)
    def test_inclusion(self):
        d=parse(PATH.read_bytes());d["actual_native_inclusion_verified"]=True
        with self.assertRaisesRegex(ValueError,"acceptance promotion"):
            semantics(d)
    def test_rights(self):
        d=parse(PATH.read_bytes());d["redistribution_permission"]="1/35"
        with self.assertRaisesRegex(ValueError,"rights promotion"):
            semantics(d)
    def test_census(self):
        d=parse(PATH.read_bytes());d["sources"].pop()
        with self.assertRaisesRegex(ValueError,"source census"):
            semantics(d)

if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:
        unittest.main(argv=[sys.argv[0]])
    elif not sys.argv[1:]:
        print(json.dumps(verify(PATH.read_bytes()),sort_keys=True))
    else:
        raise SystemExit("usage: verifier [--self-test]")


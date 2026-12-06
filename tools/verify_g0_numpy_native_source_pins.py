"""Verify public NumPy native candidate source pins without source or wheel retrieval."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = "docs/evidence/g0-numpy-native-source-pins-20261206.json"
RAW = "990cf3e0e5cdfcb3b9c825d85380e4ee4e3d848f77a165262f94c9bd5fdeb5cf"
CANON = "25411763c4b8991b899b431a741be5dbc3bc2d6c3eea891f1f52d85ee0141695"
OBSERVED_RAW = "d0ad303f4f4fedfc9da704b1add16cdc2cabe26e84824658c4dbee1e00835099"
PRIOR = "docs/evidence/g0-source-rights-supplement-20261206.json"
PRIOR_SHA = "db5c4755f4e791353ecb9c8f3dc6bb572096e209c18d13ca6dd74897e5f0eccf"
OB = "b5456c1b41ea88d4e0041778aa8ec09ee2a111a0"
GF = "3dd38d9ce78b3890598cb0eff18a7bec50c06f5e"
GCC = "eafe83f2f20ef0c1e7703c361ba314b44574523c"
PKG = "2f333bd4a797eb3fbf1aff77668318ff126d351b"
NP = "c3d60fc8393f3ca3306b8ce8b6453d43737e3d90"
PINS = [
    ("OpenMathLib/OpenBLAS", OB, "LICENSE", "22745000fc9132da66655b83e0a1659155db4f51", "190b5a9c8d9723fe958ad33916bd7346d96fab3c5ea90832bb02d854f620fcff", 1548),
    ("OpenMathLib/OpenBLAS", OB, "lapack-netlib/LICENSE", "96b04c9885751071d9513ee9871b400d75379ea8", "978539245c405775bf347b1256c36df4daf8b69a64b099e94b1d53742201621e", 2266),
    ("OpenMathLib/OpenBLAS", OB, "GotoBLAS_00License.txt", "56a0f740dac764eaab5b8fa150770392158bb68c", "38d9eb2e3d49d73fa12b18729a112fa949f7887c3ff12be23a02c0c97d9fb5b8", 1608),
    ("MacPython/gfortran-install", GF, "LICENSE.md", "ae049019bfaec3130668d674da7cc3f65c548bf3", "c61a1562693532aa8657a8f2d1bfa805a6f897e222ac20ff333f8a273c71637a", 1328),
    ("MacPython/gfortran-install", GF, "gfortran_utils.sh", "703c38568a12c7906af4ab8bcfebe643791d3c30", "65b84bc7c2e0a920546c85ec7da4b404f4b9eebae814b1137b639a1fe9d25395", 5901),
    ("gcc-mirror/gcc", GCC, "libquadmath/COPYING.LIB", "ae23fcfda2da8599b52baff4c257847205d78c56", "32434afcc8666ba060e111d715bfdb6c2d5dd8a35fa4d3ab8ad67d8f850d2f2b", 26440),
    ("gcc-mirror/gcc", GCC, "libgfortran/libgfortran.h", "c28b89eea0bd59c16df3375b35743d62241f38de", "36b091904f4afc7bfb0781902a27cc5ad9f2febf7a35cfd985af6d159fd5bfd1", 55358),
    ("gcc-mirror/gcc", GCC, "libquadmath/quadmath.h", "2ab80e3aaa5b3c0f5182293f3cdf80bbffd5893f", "9de585afcdb73b15b304c64e2666038b4478396b687291794c85c0ea4aef0423", 9248),
    ("gcc-mirror/gcc", GCC, "gcc/BASE-VER", "6d2890793d472568bda2a7937a2b3f6496a844e6", "9b51a4963779f4168662a3a6733563892ba7826bea61508c5e51cd2db3dfad11", 6),
    ("MacPython/openblas-libs", PKG, "LICENSE.txt", "b1dbb57acb876439b5b34e0a748403d57d6ef123", "8bcce7698314809161cc3c9a1bcad21af2c754f4219f269bbd0056b3a6e1f4a8", 1319),
    ("MacPython/openblas-libs", PKG, ".github/workflows/posix.yml", "111508c7025c6382e1fa5a46c5c2cbed868f0909", "0d7cf9125e0f63bf773a458e1db4e96d29342202f9634ef52bfa44d1adca6331", 4468),
]
FIELDS = ("repository", "revision", "path", "git_blob_sha1", "sha256", "bytes")
SCOPE = "Public source identity pins and bounded findings only; source bytes verified during observation and retained outside the repository; no actual artifact build evidence."

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def invalid(value):
    raise ValueError("non-finite JSON")

def parse(raw):
    require(type(raw) is bytes and len(raw) < 300000, "bounded JSON")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)

def canonical(d):
    return json.dumps(d, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")

def semantics(d, prior):
    require(set(d) == {"schema", "scope", "numpy_candidate", "openblas_package_candidate",
                        "findings", "remaining", "actual_native_inclusion_verified",
                        "actual_build_verified", "archive_notice_audit", "execution_permission",
                        "redistribution_permission", "formal_g0_accepted", "sources",
                        "raw_source_record_sha256", "raw_source_record_published", "prior"},
            "evidence schema")
    require(type(d["schema"]) is int and d["schema"] == 1 and d["scope"] == SCOPE,
            "scope/schema")
    require(d["numpy_candidate"] == NP and d["openblas_package_candidate"] == "0.3.30.0.7",
            "candidate revision")
    require(d["raw_source_record_sha256"] == OBSERVED_RAW and d["raw_source_record_published"] is False,
            "raw source boundary")
    require(d["prior"] == {"path": PRIOR, "sha256": PRIOR_SHA}, "prior reference")
    native = prior["native_build_boundaries"]["numpy"]
    ob = native["openblas_candidate"]
    require(native["candidate_source_revision"] == NP
            and native["resolved_source_revision_for_artifact_verified"] is False
            and ob["repository"] == "MacPython/openblas-libs" and ob["revision"] == PKG
            and ob["version"] == d["openblas_package_candidate"]
            and ob["actual_built_dependency_wheel_digest_verified"] is False,
            "prior NumPy/OpenBLAS candidate binding")
    require({(x["path"], x["revision"]) for x in ob["gitlinks"]}
            == {("OpenBLAS", OB), ("gfortran-install", GF)}
            and native["notice_refs"]["gcc_candidate"]["revision"] == GCC
            and native["notice_refs"]["gcc_candidate"]["actual_compiler_or_runtime_revision_verified"] is False,
            "prior gitlink/compiler binding")
    require(type(d["sources"]) is list and len(d["sources"]) == len(PINS),
            "source census")
    for row, expected in zip(d["sources"], PINS):
        require(set(row) == set(FIELDS) and type(row["bytes"]) is int
                and tuple(row[k] for k in FIELDS) == expected, "source pin")
    require(all(d[k] is False for k in ("actual_native_inclusion_verified", "actual_build_verified",
                                        "formal_g0_accepted")), "acceptance promotion")
    require(all(d[k] == "0/35" for k in ("archive_notice_audit", "execution_permission",
                                          "redistribution_permission")), "rights promotion")
    require(d["findings"] and d["remaining"] and all(type(x) is str and x
            for x in d["findings"] + d["remaining"]), "finding boundary")
    # Complete fixed semantic pin also binds interpretation/limitations.
    require(sha(canonical(d)) == CANON, "canonical evidence pin")
    return {"source_count": len(PINS), "actual_build_verified": False,
            "actual_native_inclusion_verified": False, "archive_notice_audit": "0/35",
            "execution_permission": "0/35", "redistribution_permission": "0/35",
            "formal_g0_accepted": False}

def read_prior():
    raw = (ROOT / PRIOR).read_bytes().replace(b"\r\n", b"\n")
    require(sha(raw) == PRIOR_SHA, "prior raw pin")
    return parse(raw)

def verify(raw):
    d = parse(raw)
    require(sha(raw) == RAW, "raw evidence pin")
    return semantics(d, read_prior())

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = (ROOT / PATH).read_bytes()
        cls.doc = parse(cls.raw)
        cls.prior = read_prior()

    def mutate(self, f):
        d = copy.deepcopy(self.doc)
        f(d)
        with self.assertRaises(ValueError):
            semantics(d, self.prior)

    def test_positive(self):
        self.assertEqual(verify(self.raw)["source_count"], 11)

    def test_raw_pin(self):
        with self.assertRaises(ValueError):
            verify(self.raw + b" ")

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            parse(b'{"a":1,"a":2}')

    def test_nonfinite(self):
        with self.assertRaises(ValueError):
            parse(b'{"a":NaN}')

    def test_source_replacement(self):
        self.mutate(lambda d: d["sources"][0].update(revision="0"*40))

    def test_source_census(self):
        self.mutate(lambda d: d["sources"].pop())

    def test_source_size(self):
        self.mutate(lambda d: d["sources"][0].update(bytes=True))

    def test_published_source_claim(self):
        self.mutate(lambda d: d.update(raw_source_record_published=True))

    def test_build_claim(self):
        self.mutate(lambda d: d.update(actual_build_verified=True))

    def test_native_inclusion_claim(self):
        self.mutate(lambda d: d.update(actual_native_inclusion_verified=True))

    def test_rights_claim(self):
        for field in ("archive_notice_audit", "execution_permission", "redistribution_permission"):
            with self.subTest(field=field):
                self.mutate(lambda d: d.update({field:"1/35"}))

    def test_prior_gitlink(self):
        prior = copy.deepcopy(self.prior)
        prior["native_build_boundaries"]["numpy"]["openblas_candidate"]["gitlinks"][0]["revision"] = "0"*40
        with self.assertRaises(ValueError):
            semantics(self.doc, prior)

    def test_unknown_source_field(self):
        self.mutate(lambda d: d["sources"][0].update(raw_base64="YQ=="))

    def test_finding_inflation(self):
        self.mutate(lambda d: d["findings"].append("Actual archive verified."))

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    if a.self_test:
        unittest.main(argv=[__file__], verbosity=2)
    else:
        print(json.dumps(verify((ROOT / PATH).read_bytes()), sort_keys=True))

"""Validate public commitment metadata only; never authorize test freeze.

The manifest contains no private case data or evidence contents. Hashes
and opaque evidence references are declarations, not verified attestations.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
MAX_BYTES = 65536
HEX = re.compile(r"[0-9a-f]{64}")
REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
STRATA = {str(i) for i in range(1,7)}
EVIDENCE = {"development_exposure_audit","group_disjointness","semantic_leakage_review",
            "rights","reviewer_competence","reviewer_independence","reviewer_blinding",
            "independent_custody"}
DIGESTS = {"test_commitment_sha256","development_commitment_sha256",
           "corpus_sha256","provenance_sha256","evaluation_contract_sha256",
           "selection_protocol_sha256","model_configuration_sha256"}

def exact(obj, keys):
    if not isinstance(obj,dict) or set(obj)!=keys:
        raise ValueError("unexpected or missing manifest fields")

def integer(value, expected):
    if type(value) is not int or value!=expected:
        raise ValueError("unexpected integer")

def digest(value):
    if not isinstance(value,str) or not HEX.fullmatch(value) or value=="0"*64:
        raise ValueError("invalid SHA-256 declaration")

def evidence(value):
    exact(value,{"reference","sha256"})
    if not isinstance(value["reference"],str) or not REFERENCE.fullmatch(value["reference"]):
        raise ValueError("invalid opaque evidence reference")
    digest(value["sha256"])

def validate(manifest, contract_sha256):
    exact(manifest,{"schema_version","scope","test_groups","development_groups",
                    "test_strata","development_strata","seed","reviewer_count",
                    "commitments","evidence"})
    integer(manifest["schema_version"],1)
    if manifest["scope"]!="public_commitment_only":
        raise ValueError("private evaluation data prohibited")
    integer(manifest["test_groups"],144)
    integer(manifest["development_groups"],96)
    for field,count in (("test_strata",24),("development_strata",16)):
        exact(manifest[field],STRATA)
        for n in manifest[field].values():integer(n,count)
    seed=manifest["seed"]
    if type(seed) is not int or not 0<=seed<2**64:
        raise ValueError("invalid seed")
    reviewers=manifest["reviewer_count"]
    if type(reviewers) is not int or not 2<=reviewers<=10000:
        raise ValueError("at least two declared reviewers required")
    commitments=manifest["commitments"]
    exact(commitments,DIGESTS)
    for value in commitments.values():digest(value)
    if commitments["test_commitment_sha256"]==commitments["development_commitment_sha256"]:
        raise ValueError("test and development commitments coincide")
    digest(contract_sha256)
    if commitments["evaluation_contract_sha256"]!=contract_sha256:
        raise ValueError("evaluation contract mismatch")
    refs=manifest["evidence"]
    exact(refs,EVIDENCE)
    for value in refs.values():evidence(value)
    return dict(structure_valid=True,freeze_allowed=False,test_groups=144,
                development_groups=96,declared_reviewers=reviewers,
                evidence_references=len(refs),contract_digest_matched=True,
                test_data_accessed=False,test_data_created=False,
                evidence_existence_verified=False,group_disjointness_verified=False,
                semantic_leakage_verified=False,rights_verified=False,
                reviewer_competence_verified=False,reviewer_independence_verified=False,
                reviewer_blinding_verified=False,independent_custody_verified=False,
                snapshot_content_verified=False,commitment_opening_verified=False,
                human_adjudication_required=True)

def unique(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError("duplicate JSON key")
        result[key]=value
    return result

def no_constant(_):
    raise ValueError("nonfinite JSON constant")

def parse(raw):
    if len(raw)>MAX_BYTES:raise ValueError("manifest exceeds size bound")
    return json.loads(raw.decode("utf8"),object_pairs_hook=unique,parse_constant=no_constant)

def verify_anchor(raw, manifest, expected_sha256, development_sha256, exposure_sha256):
    for value in (expected_sha256,development_sha256,exposure_sha256):digest(value)
    if hashlib.sha256(raw).hexdigest()!=expected_sha256:
        raise ValueError("registered manifest changed")
    if manifest["commitments"]["development_commitment_sha256"]!=development_sha256:
        raise ValueError("development commitment changed")
    if manifest["evidence"]["development_exposure_audit"]["sha256"]!=exposure_sha256:
        raise ValueError("development exposure commitment changed")

def run(path, expected_sha256=None, development_sha256=None, exposure_sha256=None):
    # The caller must supply only a public commitment manifest; no other
    # inputs or referenced evidence are opened by this CLI.
    p=Path(path).resolve()
    if p.name!="preregistration-manifest.json" or not p.is_file() or p.stat().st_size>MAX_BYTES:
        raise ValueError("expected public preregistration-manifest.json")
    raw=p.read_bytes()
    contract=hashlib.sha256((ROOT/"docs"/"EVALUATION_PROTOCOL.md").read_bytes()).hexdigest()
    manifest=parse(raw)
    result=validate(manifest,contract)
    anchors=(expected_sha256,development_sha256,exposure_sha256)
    if any(v is not None for v in anchors):
        verify_anchor(raw,manifest,*anchors)
    result["external_anchor_matched"]=all(v is not None for v in anchors)
    result["manifest_sha256"]=hashlib.sha256(raw).hexdigest()
    result["evaluation_contract_sha256"]=contract
    return result

class Tests(unittest.TestCase):
    def fixture(self):
        h=lambda s:hashlib.sha256(s.encode()).hexdigest()
        return dict(schema_version=1,scope="public_commitment_only",test_groups=144,
                    development_groups=96,test_strata={k:24 for k in STRATA},
                    development_strata={k:16 for k in STRATA},seed=123,
                    reviewer_count=2,commitments={k:h(k) for k in DIGESTS},
                    evidence={k:dict(reference="fixture:"+k,sha256=h(k)) for k in EVIDENCE})
    def check(self,m):
        return validate(m,self.fixture()["commitments"]["evaluation_contract_sha256"])
    def test_valid_structure_never_freeze(self):
        result=self.check(self.fixture())
        self.assertTrue(result["structure_valid"])
        self.assertFalse(result["freeze_allowed"])
        self.assertFalse(result["rights_verified"])
        self.assertFalse(result["reviewer_competence_verified"])
        self.assertFalse(result["test_data_accessed"])
    def test_bad_counts(self):
        for field,value in (("test_groups",143),("development_groups",95),
                            ("reviewer_count",1),("seed",True),("seed",-1),
                            ("schema_version",True)):
            m=self.fixture();m[field]=value
            with self.assertRaises(ValueError):self.check(m)
        for field in ("test_strata","development_strata"):
            m=self.fixture();m[field]["1"]+=1;m[field]["2"]-=1
            with self.assertRaises(ValueError):self.check(m)
    def test_commitments(self):
        for key in DIGESTS:
            m=self.fixture();m["commitments"][key]="bad"
            with self.assertRaises(ValueError):self.check(m)
        m=self.fixture();m["commitments"]["test_commitment_sha256"]=m["commitments"]["development_commitment_sha256"]
        with self.assertRaises(ValueError):self.check(m)
        m=self.fixture();m["commitments"]["evaluation_contract_sha256"]="a"*64
        with self.assertRaises(ValueError):self.check(m)
    def test_missing_evidence_and_private_fields(self):
        for key in EVIDENCE:
            m=self.fixture();del m["evidence"][key]
            with self.assertRaises(ValueError):self.check(m)
        for key in ("query","gold_sense_ids","cases","freeze_allowed","reviewer_names"):
            m=self.fixture();m[key]=[]
            with self.assertRaises(ValueError):self.check(m)
        m=self.fixture();m["evidence"]["rights"]["reference"]="../private.json"
        with self.assertRaises(ValueError):self.check(m)
        m=self.fixture();m["evidence"]["rights"]["sha256"]="0"*64
        with self.assertRaises(ValueError):self.check(m)
    def test_parser(self):
        for raw in (b'{"seed":1,"seed":2}',b'{"seed":NaN}',b"x"*(MAX_BYTES+1)):
            with self.assertRaises(ValueError):parse(raw)
    def test_anchor(self):
        m=self.fixture();raw=json.dumps(m).encode()
        h=hashlib.sha256(raw).hexdigest();d=m["commitments"]["development_commitment_sha256"];e=m["evidence"]["development_exposure_audit"]["sha256"]
        verify_anchor(raw,m,h,d,e)
        for bad in ((raw+b" ",m,h,d,e),(raw,m,h,"b"*64,e),(raw,m,h,d,"c"*64)):
            with self.assertRaises(ValueError):verify_anchor(*bad)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest",help="public preregistration-manifest.json only")
    p.add_argument("--expected-sha256")
    p.add_argument("--development-sha256")
    p.add_argument("--exposure-sha256")
    p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.manifest:p.error("--manifest required")
    try:
        print(json.dumps(run(a.manifest,a.expected_sha256,a.development_sha256,a.exposure_sha256),sort_keys=True))
    except (ValueError,OSError,TypeError,KeyError):
        print(json.dumps({"structure_valid":False,"freeze_allowed":False,"reason":"manifest validation failed"}))
        return 1
    return 0

if __name__=="__main__":sys.exit(main())

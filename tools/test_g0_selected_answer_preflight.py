"""Independent synthetic fixtures; copy only six verified public sources to scratch."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from g0_selected_answer_preflight import validate, sha, PINS, numeric_validator

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=Path(cls.tmp.name)
        for name in PINS:
            raw=Path(__file__).with_name(name+".py").read_bytes()
            (cls.root/(name+".py")).write_bytes(raw)
        numeric_validator(cls.root)
    def setUp(self):
        common=dict(schema=1,kind="public-synthetic",query_id="fixture-query")
        cs=[dict(candidate_id="fixture-a",candidate_sha256="a"*64),dict(candidate_id="fixture-b",candidate_sha256="b"*64)]
        obs=dict(outcome="novel",retrieval=None,appropriate=1,false_adoption=None,
            candidates=[dict(meaning=0,morphology=1,unknown_rafsi=0),dict(meaning=1,morphology=0,unknown_rafsi=0)],
            place=dict(query_valid=1,items=[1,1]),appropriate_abstention=None,appropriate_paraphrase=None)
        self.d={"observation":dict(common,stratum="5",observation=obs,candidate_identities=cs),
            "eligibility":dict(common,stratum="5",eligibility=dict(gold_count=0,place_items=2,overlay_fixture_queries=0)),
            "selection":dict(common,**cs[1],claimant="fixture-selector",ordered_candidates=copy.deepcopy(cs)),
            "semantic":dict(common,**cs[1],claimant="fixture-semantic",meaning=1,morphology=0,unknown_rafsi=0),
            "place":dict(common,**cs[1],claimant="fixture-place",query_valid=1,items=[1,1])}
    def args(self):
        d=copy.deepcopy(self.d)
        enc=lambda x:json.dumps(x,sort_keys=True).encode()
        for k in ("selection","semantic","place"):
            for ref in ("observation","eligibility"):
                d[k].setdefault(ref+"_sha256",sha(enc(d[ref])))
        raw={k:enc(v) for k,v in d.items()}
        return dict(evidence_bytes=raw,external_pins={k:sha(v) for k,v in raw.items()},source_dir=self.root)
    def check(self): return validate(**self.args())
    def bad(self,reason):
        with self.assertRaisesRegex(ValueError,reason):self.check()
    def test_positive(self):
        r=self.check()
        self.assertTrue(r["metadata_consistent"])
        for k,v in r.items():
            if type(v) is bool and k not in ("metadata_consistent","selected_joint_claims_consistent"):self.assertIs(v,False)
    def test_unselected_valid(self):
        for k in ("selection","semantic","place"):
            self.d[k].update(candidate_id="fixture-a",candidate_sha256="a"*64)
        self.d["semantic"].update(meaning=0,morphology=1)
        # Original numeric validator passes because candidate B is valid.
        numeric_validator(self.root)("5",self.d["eligibility"]["eligibility"],self.d["observation"]["observation"])
        self.bad("selected answer lacks")
    def test_wrong_digest(self):
        self.d["selection"]["candidate_sha256"]="c"*64;self.bad("selected candidate binding")
    def test_unknown(self):
        self.d["selection"]["candidate_id"]="fixture-unknown";self.bad("unknown selected")
    def test_duplicate_id(self):
        self.d["observation"]["candidate_identities"][0]["candidate_id"]="fixture-b";self.bad("duplicate/invalid")
    def test_duplicate_digest(self):
        self.d["observation"]["candidate_identities"][0]["candidate_sha256"]="b"*64;self.bad("duplicate/invalid")
    def test_order(self):
        self.d["selection"]["ordered_candidates"].reverse();self.bad("candidate order")
    def test_changed_candidate(self):
        self.d["observation"]["candidate_identities"][0]["candidate_sha256"]="c"*64;self.bad("candidate order")
    def test_semantic_mismatch(self):
        self.d["semantic"]["meaning"]=0;self.bad("selected semantic mismatch")
    def test_missing_semantic(self):
        self.d["semantic"]["meaning"]=None;self.bad("missing semantic")
    def test_place_mismatch(self):
        self.d["place"]["items"]=[1,0];self.bad("selected place mismatch")
    def test_place_candidate(self):
        self.d["place"].update(candidate_id="fixture-a",candidate_sha256="a"*64);self.bad("selected candidate binding")
    def test_missing_place(self):
        self.d["place"]["items"]=[1,None];self.bad("missing place")
    def test_missing_appropriate(self):
        self.d["observation"]["observation"]["appropriate"]=None;self.bad("complete novel")
    def test_claim_binding(self):
        self.d["semantic"]["eligibility_sha256"]="c"*64;self.bad("claim observation/eligibility")
    def test_claimant(self):
        self.d["place"]["claimant"]="fixture-semantic";self.bad("distinct claimant")
    def test_pin(self):
        a=self.args();a["external_pins"]["semantic"]="c"*64
        with self.assertRaisesRegex(ValueError,"external bytes pin"):validate(**a)
    def test_missing_claim(self):
        a=self.args();del a["evidence_bytes"]["place"]
        with self.assertRaisesRegex(ValueError,"evidence census"):validate(**a)
    def test_numeric_validator(self):
        self.d["eligibility"]["eligibility"]["gold_count"]=1;self.bad("gold count stratum")
    def test_no_real_scope(self):
        self.d["semantic"]["kind"]="external";self.bad("synthetic scope")
    def test_source_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for n in PINS:
                b=(self.root/(n+".py")).read_bytes()
                (root/(n+".py")).write_bytes(b+(b" " if n=="custodian_observation_reference" else b""))
            a=self.args();a["source_dir"]=root
            with self.assertRaisesRegex(ValueError,"public source pin"):validate(**a)

if __name__=="__main__":unittest.main()


"""Synthetic stage lineage fixtures; no actual source or projection files."""
import copy
import json
import unittest
from g0_common_snapshot_stage_lineage import validate,reference
from test_g0_common_snapshot_receipt import Tests as ReceiptFixture

class Tests(unittest.TestCase):
    def setUp(self):
        f=ReceiptFixture();f.setUp()
        pb,rb,eb=f.bundle()
        self.rights=rb
        raw=json.loads(pb);env=json.loads(eb)
        selected=copy.deepcopy(raw);selected["expected_stage"]="selected-definition"
        selected["expected_artifacts"]={"lexigen":"1"*64,"jbotci":"2"*64}
        se=copy.deepcopy(env);se["projection_stage"]="selected-definition"
        for p in se["projections"]:
            p["projection_stage"]="selected-definition"
            p["artifact_sha256"]=selected["expected_artifacts"][p["arm"]]
        self.p={"raw-import":raw,"selected-definition":selected}
        self.e={"raw-import":env,"selected-definition":se}
        self.claim_changes={}
    def args(self):
        m=reference();enc=lambda x:json.dumps(x,sort_keys=True).encode()
        bundles={};pins={}
        for stage in self.p:
            p=copy.deepcopy(self.p[stage]);eb=enc(self.e[stage]);p["envelope_sha256"]=m.sha(eb)
            pb=enc(p);bundles[stage]=dict(pins_bytes=pb,envelope_bytes=eb);pins[stage]=m.sha(pb)
        a,b=(self.p[s] for s in ("raw-import","selected-definition"))
        cs={}
        for arm in m.ARMS:
            d=dict(schema=1,arm=arm,evidence_kind=a["expected_evidence_kind"],purpose=m.PURPOSE,
                source=a["expected_source"],rights_sha256=a["rights_sha256"],issuer=a["expected_issuer"],
                producer=a["expected_producers"][arm],parent_stage="raw-import",selected_stage="selected-definition",
                parent_bundle_sha256=pins["raw-import"],selected_bundle_sha256=pins["selected-definition"],
                parent_artifact_sha256=a["expected_artifacts"][arm],selected_artifact_sha256=b["expected_artifacts"][arm],
                fields=list(m.FIELDS),decision="allow",claimant="fixture-independent")
            d.update(self.claim_changes.get(arm,{}));cs[arm]=enc(d)
        return dict(stage_bundles=bundles,stage_pins=pins,rights_bytes=self.rights,
                    derivation_bytes=cs,derivation_pins={k:m.sha(v) for k,v in cs.items()})
    def check(self):return validate(**self.args())
    def bad(self,reason):
        with self.assertRaisesRegex(ValueError,reason):self.check()
    def change(self,**kw):self.claim_changes["lexigen"]=kw
    def test_positive(self):
        r=self.check();self.assertTrue(r["metadata_consistent"])
        for k,v in r.items():
            if type(v) is bool and k!="metadata_consistent":self.assertIs(v,False)
        self.assertIsNone(r["actual_comparison"])
    def test_cross_arm(self):
        self.change(parent_artifact_sha256=self.p["raw-import"]["expected_artifacts"]["jbotci"]);self.bad("derivation artifact")
    def test_reuse(self):
        v=self.p["raw-import"]["expected_artifacts"]["lexigen"]
        self.p["selected-definition"]["expected_artifacts"]["jbotci"]=v
        self.e["selected-definition"]["projections"][1]["artifact_sha256"]=v
        self.bad("cross-stage artifact reuse")
    def test_stage_producer(self):
        self.p["selected-definition"]["expected_producers"]["lexigen"]["revision"]="3"*40
        self.e["selected-definition"]["projections"][0]["producer_revision"]="3"*40
        self.bad("cross-stage expected_producers")
    def test_claim_producer(self):
        self.change(producer={"identity":"fixture-left","revision":"3"*40});self.bad("derivation producer")
    def test_source(self):
        s=copy.deepcopy(self.p["raw-import"]["expected_source"]);s["revision"]="changed"
        self.change(source=s);self.bad("derivation source")
    def test_rights(self):
        self.change(rights_sha256="3"*64);self.bad("derivation source")
    def test_purpose(self):
        self.change(purpose="redistribution");self.bad("derivation source")
    def test_issuer(self):
        self.change(issuer="other");self.bad("derivation source")
    def test_fields(self):
        self.change(fields=["word"]*13);self.bad("derivation field")
    def test_denied(self):
        for v in ("deny","unknown"):
            self.change(decision=v);self.bad("denied/unknown")
    def test_claim_arm(self):
        self.change(arm="jbotci");self.bad("derivation arm")
    def test_bundle_binding(self):
        self.change(parent_bundle_sha256="3"*64);self.bad("derivation stage")
    def test_stage(self):
        self.change(parent_stage="selected-definition");self.bad("derivation stage")
    def test_self_claim(self):
        self.change(claimant="fixture-left");self.bad("independent claimant")
    def test_unknown_key(self):
        self.change(formal_g0_accepted=True);self.bad("schema keys")
    def test_missing_claim(self):
        a=self.args();del a["derivation_bytes"]["lexigen"]
        with self.assertRaisesRegex(ValueError,"claim census"):validate(**a)
    def test_duplicate_claim(self):
        a=self.args();a["derivation_pins"]["lexigen"]=a["derivation_pins"]["jbotci"]
        with self.assertRaisesRegex(ValueError,"distinct derivation"):validate(**a)
    def test_pin(self):
        a=self.args();a["stage_pins"]["raw-import"]="3"*64
        with self.assertRaisesRegex(ValueError,"external byte pin"):validate(**a)
    def test_claim_pin(self):
        a=self.args();a["derivation_pins"]["lexigen"]="3"*64
        with self.assertRaisesRegex(ValueError,"external byte pin"):validate(**a)

if __name__=="__main__":unittest.main()


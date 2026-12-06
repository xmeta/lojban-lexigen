"""Independent synthetic mutation tests; never reads real input files."""
import copy
import json
import unittest
import contextlib
import io
from pathlib import Path
import tempfile
from unittest.mock import patch
import g0_common_snapshot_receipt as receipt
from g0_common_snapshot_receipt import validate, sha

FIELDS = "definition_id word word_type definition notes score gloss_keywords place_keywords etymology jargon selmaho rafsi experimental_rafsi".split()
PURPOSE="local-common-snapshot-comparison-counts-only"

class Tests(unittest.TestCase):
    def setUp(self):
        self.s=dict(source_id="fixture",language="en",revision="fixture-v1",snapshot_sha256="a"*64,source_row_count=3)
        self.p={"lexigen":{"identity":"fixture-left","revision":"b"*40},"jbotci":{"identity":"fixture-right","revision":"c"*40}}
        self.a={"lexigen":"d"*64,"jbotci":"e"*64}
        self.r=dict(schema=1,purpose=PURPOSE,source=copy.deepcopy(self.s),issuer="fixture-issuer",evidence_kind="synthetic",
            fields=[dict(field=f,purpose=PURPOSE,decision="allow",privacy_review="cleared",evidence_sha256="f"*64) for f in FIELDS])
        self.e=dict(schema=1,purpose=PURPOSE,source=copy.deepcopy(self.s),evidence_kind="synthetic",projection_stage="raw-import",
            projections=[dict(arm=k,producer_identity=v["identity"],producer_revision=v["revision"],artifact_sha256=self.a[k],
                source=copy.deepcopy(self.s),projection_stage="raw-import",fields=FIELDS[:]) for k,v in self.p.items()])
    def inputs(self):
        rb=json.dumps(self.r).encode()
        e=copy.deepcopy(self.e)
        e.setdefault("rights_receipt_sha256",sha(rb))
        for p in e["projections"]:
            p.setdefault("rights_receipt_sha256",sha(rb))
        eb=json.dumps(e).encode()
        return dict(rights_bytes=rb,rights_sha256=sha(rb),envelope_bytes=eb,envelope_sha256=sha(eb),
                    expected_source=self.s,expected_producers=self.p,expected_artifacts=self.a,
                    expected_issuer="fixture-issuer",expected_evidence_kind="synthetic",expected_stage="raw-import")
    def check(self, **kw):
        args=self.inputs();args.update(kw);return validate(**args)
    def bad(self, reason):
        with self.assertRaisesRegex(ValueError,reason):
            self.check()
    def test_positive(self):
        r=self.check()
        self.assertTrue(r["metadata_consistent"])
        for k in ("rights_authenticated","producer_independence_authenticated","artifact_bytes_verified","source_bytes_verified","comparison_authorized","formal_g0_accepted"):
            self.assertIs(r[k],False)
        self.assertIsNone(r["actual_comparison"])
    def test_rights_pin(self):
        with self.assertRaisesRegex(ValueError,"external byte pin"):
            self.check(rights_sha256="1"*64)
    def test_envelope_pin(self):
        with self.assertRaisesRegex(ValueError,"external byte pin"):
            self.check(envelope_sha256="1"*64)
    def test_missing(self):
        self.r["fields"].pop();self.bad("field census")
    def test_duplicate_conflict(self):
        self.r["fields"][1]=dict(self.r["fields"][0],decision="deny");self.bad("duplicate/unknown")
    def test_deny(self):
        self.r["fields"][0]["decision"]="deny";self.bad("conflicting")
    def test_unknown(self):
        self.r["fields"][0]["field"]="user";self.bad("duplicate/unknown")
    def test_privacy(self):
        self.r["fields"][0]["privacy_review"]="unknown";self.bad("conflicting")
    def test_purpose(self):
        self.r["fields"][0]["purpose"]="redistribution";self.bad("conflicting")
    def test_missing_evidence(self):
        self.r["fields"][0]["evidence_sha256"]="";self.bad("conflicting")
    def test_source_revision(self):
        self.r["source"]["revision"]="other";self.bad("rights source mismatch")
    def test_source_digest(self):
        self.e["projections"][1]["source"]["snapshot_sha256"]="1"*64;self.bad("projection source")
    def test_source_count(self):
        self.e["source"]["source_row_count"]=4;self.bad("envelope source")
    def test_same_producer(self):
        self.p["jbotci"]["identity"]="FIXTURE-LEFT";self.bad("distinct producers")
    def test_same_artifact(self):
        self.a["jbotci"]=self.a["lexigen"];self.bad("distinct artifacts")
    def test_wrong_producer(self):
        self.e["projections"][0]["producer_revision"]="1"*40;self.bad("producer binding")
    def test_wrong_artifact(self):
        self.e["projections"][0]["artifact_sha256"]="1"*64;self.bad("artifact binding")
    def test_duplicate_arm(self):
        self.e["projections"][1]["arm"]="lexigen";self.bad("duplicate/unknown arm")
    def test_projection_scope(self):
        self.e["projections"][0]["fields"].append("user");self.bad("field scope")
    def test_stage(self):
        self.e["projections"][0]["projection_stage"]="selected-definition";self.bad("projection stage")
    def test_rights_binding(self):
        self.e["projections"][0]["rights_receipt_sha256"]="1"*64;self.bad("projection source/rights")
    def test_unknown_key(self):
        self.r["formal_g0_accepted"]=True;self.bad("schema keys")
    def test_duplicate_json(self):
        raw=b'{"schema":1,"schema":1}'
        with self.assertRaisesRegex(ValueError,"duplicate JSON key"):
            self.check(rights_bytes=raw,rights_sha256=sha(raw))
    def test_nonfinite(self):
        raw=b'{"schema":NaN}'
        with self.assertRaisesRegex(ValueError,"nonfinite"):
            self.check(rights_bytes=raw,rights_sha256=sha(raw))

    def bundle(self):
        a=self.inputs();rb=a.pop("rights_bytes");eb=a.pop("envelope_bytes")
        pb=json.dumps(dict(a,schema=1,purpose=PURPOSE)).encode()
        return pb,rb,eb

    def test_bundle_pin(self):
        pb,rb,eb=self.bundle()
        result=receipt.validate_bundle(pins_bytes=pb,pins_sha256=sha(pb),rights_bytes=rb,envelope_bytes=eb)
        self.assertFalse(result["comparison_authorized"])
        with self.assertRaisesRegex(ValueError,"external byte pin"):
            receipt.validate_bundle(pins_bytes=pb+b" ",pins_sha256=sha(pb),rights_bytes=rb,envelope_bytes=eb)

    def test_unknown_bundle_pin(self):
        pb,rb,eb=self.bundle();p=json.loads(pb);p["unknown"]=True;pb=json.dumps(p).encode()
        with self.assertRaisesRegex(ValueError,"schema keys"):
            receipt.validate_bundle(pins_bytes=pb,pins_sha256=sha(pb),rights_bytes=rb,envelope_bytes=eb)

    def test_issuer_binding(self):
        self.r["issuer"]="other";self.bad("issuer/evidence kind binding")

    def test_external_kind_promotion(self):
        self.r["evidence_kind"]=self.e["evidence_kind"]="external-claim";self.bad("issuer/evidence kind binding")

    def test_complete_stage_change(self):
        self.e["projection_stage"]="selected-definition"
        for p in self.e["projections"]:p["projection_stage"]="selected-definition"
        self.bad("stage binding")

    def test_cli_metadata_only(self):
        pb,rb,eb=self.bundle()
        with tempfile.TemporaryDirectory() as d:
            files=[Path(d)/n for n in ("pins.json","rights.json","envelope.json")]
            for p,b in zip(files,(pb,rb,eb)):p.write_bytes(b)
            args=["--pins",str(files[0]),"--pins-sha256",sha(pb),"--rights",str(files[1]),"--envelope",str(files[2])]
            with patch.object(receipt,"check_source_pins",return_value=3),contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(receipt.main(args),0)
                self.assertFalse(json.loads(out.getvalue())["comparison_authorized"])
            self.assertEqual([p.read_bytes() for p in files],[pb,rb,eb])
            with patch.object(receipt,"check_source_pins",return_value=3),contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(receipt.main(args[:-2]),2)

    def test_source_pin_missing(self):
        with tempfile.TemporaryDirectory() as d,self.assertRaisesRegex(ValueError,"regular metadata file"):
            receipt.check_source_pins(Path(d))

if __name__=="__main__":
    unittest.main()


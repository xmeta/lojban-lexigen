"""Independent synthetic receipt tests; no payload files."""
import copy
import json
import base64
import io
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import sys
import types
import unittest
from unittest.mock import patch
import g0_model_runtime_rights_receipt as model
from g0_model_runtime_rights_receipt import profiles,validate,sha,runtime_profile_check,main

# Load only verified integrated source and the exact integrated test fixture.
dep=model.fixed_module("tools/g0_selected_closure_semantics.py")
fixture_path=model.ROOT/"tools/test_g0_selected_closure_semantics.py"
fixture_bytes=model.pinned_read(fixture_path,(
    "f40dd674af2ed57b55e74aecf994565c76eafd2e",
    "88bdfa29b5b8462fae1da57261281b1ea34fe74984c71097918dc54a26d94be4"))
dependency=types.ModuleType("_fixed_closure_semantics_fixture")
dependency.__file__=str(fixture_path)
with patch.dict(sys.modules,{"g0_selected_closure_semantics":dep}):
    exec(compile(fixture_bytes,str(fixture_path),"exec",dont_inherit=True),dependency.__dict__)

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.profiles=profiles()
    def setUp(self):
        p=self.profiles["bekko/a8m"]
        self.s=dict(schema=1,evidence_kind="synthetic",profile="bekko/a8m",
            repository=p["repository"],revision=p["revision"],purpose="local-offline-runtime-selection",
            producer="fixture-producer",files=copy.deepcopy(list(p["files"].values())),
            conversion_lineage={"status":"unknown"})
        self.c={}
        for f in self.s["files"]:
            for purpose in ("execute","redistribute"):
                self.c[f["path"]+"|"+purpose]=dict(schema=1,evidence_kind="synthetic",
                    profile=self.s["profile"],repository=self.s["repository"],revision=self.s["revision"],
                    producer=self.s["producer"],claimant="fixture-rights",purpose=purpose,
                    file=copy.deepcopy(f),decision="allow" if purpose=="execute" else "unknown")
    def args(self):
        enc=lambda x:json.dumps(x,sort_keys=True).encode()
        sb=enc(self.s);c=copy.deepcopy(self.c)
        for v in c.values():v.setdefault("selection_sha256",sha(sb))
        cb={k:enc(v) for k,v in c.items()}
        return dict(selection_bytes=sb,selection_sha256=sha(sb),claim_bytes=cb,claim_pins={k:sha(v) for k,v in cb.items()})
    def check(self):return validate(**self.args())
    def bad(self,reason):
        with self.assertRaisesRegex(ValueError,reason):self.check()
    def test_positive(self):
        r=self.check()
        self.assertTrue(r["metadata_consistent"])
        self.assertTrue(r["execute_claims_all_allow"])
        self.assertFalse(r["redistribute_claims_all_allow"])
        for k in ("claimant_authenticated","rights_authenticated","actual_payload_verified","conversion_lineage_verified","training_data_rights_verified","execution_authorized","redistribution_authorized","selected_release_profile_frozen","formal_g0_accepted"):
            self.assertIs(r[k],False)
    def test_all_profiles(self):
        self.assertEqual(len(self.profiles),5)
        self.assertEqual(sum(len(p["files"]) for p in self.profiles.values()),33)
        self.assertIsNone(self.profiles["qwen/0.6b"]["files"]["config.json"]["configured_sha256"])
    def test_wrong_revision(self):
        self.s["revision"]="0"*40;self.bad("profile identity")
    def test_wrong_repo(self):
        self.s["repository"]="fixture/other";self.bad("profile identity")
    def test_missing_file(self):
        self.s["files"].pop();self.bad("file census")
    def test_duplicate_file(self):
        self.s["files"][1]=self.s["files"][0];self.bad("duplicate/unknown file")
    def test_oid(self):
        self.s["files"][0]["git_oid"]="0"*40;self.bad("file identity")
    def test_sha(self):
        self.s["files"][0]["configured_sha256"]="a"*64;self.bad("file identity")
    def test_size(self):
        self.s["files"][0]["size"]+=1;self.bad("file identity")
    def test_missing_claim(self):
        self.c.pop(next(iter(self.c)));self.bad("claim census")
    def test_wrong_purpose(self):
        self.c["tokenizer.json|execute"]["purpose"]="redistribute";self.bad("claim file/purpose")
    def test_wrong_file(self):
        self.c["tokenizer.json|execute"]["file"]=self.s["files"][0]
        self.c["tokenizer.json|execute"]["claimant"]="fixture-other-rights"
        self.bad("claim file/purpose")
    def test_duplicate_claim(self):
        self.c["tokenizer.json|execute"]=copy.deepcopy(self.c["onnx/model.onnx|execute"])
        self.bad("distinct claim pins")
    def test_wrong_producer(self):
        self.c["tokenizer.json|execute"]["producer"]="other";self.bad("claim selection")
    def test_self_claim(self):
        self.c["tokenizer.json|execute"]["claimant"]="FIXTURE-PRODUCER";self.bad("independent claimant")
    def test_wrong_pin(self):
        a=self.args();a["claim_pins"]["tokenizer.json|execute"]="a"*64
        with self.assertRaisesRegex(ValueError,"external byte pin"):validate(**a)
    def test_deny(self):
        self.c["tokenizer.json|execute"]["decision"]="deny"
        self.assertFalse(self.check()["execute_claims_all_allow"])
    def test_lineage_missing(self):
        self.s["conversion_lineage"]["status"]="external-claim";self.bad("claim census")
    def test_lineage_external(self):
        self.s["conversion_lineage"]["status"]="external-claim"
        c=copy.deepcopy(self.c["tokenizer.json|execute"])
        del c["file"];del c["decision"]
        c.update(purpose="conversion-lineage",lineage_evidence_sha256="a"*64)
        self.c["conversion-lineage"]=c
        r=self.check();self.assertEqual(r["conversion_lineage_claim_status"],"external-claim")
        self.assertFalse(r["conversion_lineage_verified"])
    def test_lineage_promotion(self):
        self.s["conversion_lineage"]["status"]="verified";self.bad("conversion status")
    def test_selection_binding(self):
        self.c["tokenizer.json|execute"]["selection_sha256"]="a"*64;self.bad("claim selection")
    def test_extra_rights_claim(self):
        self.s["execution_authorized"]=True;self.bad("schema")

    def qwen(self):
        profile="qwen/0.6b";p=self.profiles[profile]
        self.s.update(profile=profile,repository=p["repository"],revision=p["revision"],
                      files=copy.deepcopy(list(p["files"].values())))
        self.c={}
        for f in self.s["files"]:
            for purpose in ("execute","redistribute"):
                self.c[f["path"]+"|"+purpose]=dict(schema=1,evidence_kind="synthetic",
                    profile=profile,repository=p["repository"],revision=p["revision"],
                    producer=self.s["producer"],claimant="fixture-rights",purpose=purpose,
                    file=copy.deepcopy(f),decision="allow" if purpose=="execute" else "unknown")

    def dep_inputs(self):
        dependency.Tests.setUpClass()
        t=dependency.Tests();t.setUp()
        return t.positive()

    def test_joint_profile(self):
        self.qwen();out=runtime_profile_check(**self.args(),**self.dep_inputs())
        self.assertTrue(out["selected_runtime_claims_consistent"])
        self.assertEqual(out["dependency_profile"],"qwen_generation")
        self.assertEqual(out["selected_wheel_metadata_identity_count"],34)
        self.assertEqual(out["dependency_semantics"]["marker_checks"],706)
        self.assertEqual(out["dependency_semantics"]["active_version_checks"],43)
        self.assertTrue(out["provenance_ledger_reverified"])
        self.assertEqual(out["provenance_ledger_metadata_identity_count"],35)
        self.assertEqual(out["provenance_sidecar_identity_count"],35)
        self.assertEqual(out["provenance_publish_metadata_counts"],{"present-metadata-only":15,"missing":19,"external-index":1})
        self.assertEqual(out["provenance_public_exact_size_count"],32)
        self.assertFalse(out["independent_crypto_verified"])
        self.assertEqual(out["selected_wheel_execution_permissions"],0)
        self.assertEqual(out["selected_wheel_redistribution_permissions"],0)
        self.assertEqual(len({r["name"] for r in out["selected_wheel_ledger_rows"]}),34)
        for row in out["selected_wheel_ledger_rows"]:
            self.assertEqual(row["artifact_metadata_identity"],"verified-fixed-metadata")
            self.assertEqual(row["source_build_binding"],"conditional")
            self.assertEqual(row["actual_archive_notice_status"],"missing")
            self.assertFalse(row["execution_permission"])
            self.assertFalse(row["redistribution_permission"])
            self.assertFalse(row["independent_crypto_verified"])
        by_name={row["name"]:row for row in out["selected_wheel_ledger_rows"]}
        self.assertEqual(by_name["numpy"]["public_size_evidence_status"],"fixed-lock-size; public-rounded-only")
        self.assertEqual(by_name["httpx"]["publish_attestation_metadata_status"],"missing")
        self.assertEqual(by_name["torch"]["publish_attestation_metadata_status"],"external-index")
        for k in ("execution_authorized","redistribution_authorized","actual_payload_verified",
                  "runtime_verified","native_linkage_verified","sbom_verified","formal_g0_accepted"):
            self.assertIs(out[k],False)

    def test_joint_wrong_profile(self):
        with self.assertRaisesRegex(ValueError,"profile mismatch"):
            runtime_profile_check(**self.args(),**self.dep_inputs())

    def test_joint_denied(self):
        self.qwen()
        self.c[next(k for k in self.c if k.endswith("|execute"))]["decision"]="unknown"
        with self.assertRaisesRegex(ValueError,"incomplete or denied"):
            runtime_profile_check(**self.args(),**self.dep_inputs())

    def test_joint_evidence_kind(self):
        self.qwen()
        self.s["evidence_kind"]="external-claim"
        for c in self.c.values():c["evidence_kind"]="external-claim"
        with self.assertRaisesRegex(ValueError,"evidence kind"):
            runtime_profile_check(**self.args(),**self.dep_inputs())

    def test_joint_wheel_identity(self):
        d=self.dep_inputs()
        r=dep.base.parse(d["receipt_bytes"])
        r["nodes"][0]["wheel_sha256"]="1"*64
        with self.assertRaisesRegex(ValueError,"selected wheel ledger artifact identity"):
            model.wheel_rights_projection(r)

    def test_provenance_row_semantic_rejection(self):
        # Bypass only the outer byte pin in this negative unit test by
        # operating on parsed, independently captured fixed documents.
        def rows(path):
            return {r["name"]:r for r in json.loads(model.fixed_read(path))["rows"]}
        provenance=rows(model.PROVENANCE_PATH)
        lock=rows("docs/evidence/g0-fixed-wheel-lock-projection.json")
        pep=rows("docs/evidence/g0-pep658-dependency-declarations-20261206.json")
        rights=rows("docs/evidence/g0-wheel-source-rights.json")
        name="annotated_doc"
        for field,value,reason in (
                ("filename","wrong.whl","provenance row identity"),
                ("version","99.0","provenance row identity"),
                ("lock_sha256","1"*64,"provenance row identity"),
                ("lock_size_bytes",1,"provenance row identity"),
                ("previous_pep658_sidecar_sha256","2"*64,"provenance sidecar identity"),
                ("local_execution_authorized",True,"provenance permission promotion"),
                ("redistribution_authorized",True,"provenance permission promotion"),
                ("actual_archive_RECORD_NOTICE_audit_completed",True,"provenance permission promotion"),
                ("independent_cryptographic_verification_performed",True,"provenance permission promotion")):
            with self.subTest(field=field):
                changed=copy.deepcopy(provenance[name]);changed[field]=value
                with self.assertRaisesRegex(ValueError,reason):
                    model.provenance_row(changed,lock[name],pep[name],rights[name])
        # The older NumPy predicate must bind its literal subject, not just
        # trust the summary's attestation_subject_matches_lock flag.
        name="numpy";changed=copy.deepcopy(provenance[name])
        changed["provenance"]["subject"][0]["digest"]["sha256"]="3"*64
        with self.assertRaisesRegex(ValueError,"historical NumPy subject identity"):
            model.provenance_row(changed,lock[name],pep[name],rights[name])
        name="torch";changed=copy.deepcopy(provenance[name])
        changed["index_core_metadata_sha256"]="sha256="+"4"*64
        with self.assertRaisesRegex(ValueError,"external index metadata"):
            model.provenance_row(changed,lock[name],pep[name],rights[name])

    def test_pinned_verifiers_preexecution(self):
        for name in ("tools/verify_g0_model_artifact_metadata.py","tools/g0_selected_closure_semantics.py"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();(root/"tools").mkdir()
                (root/name).write_bytes(b'raise AssertionError("untrusted source executed")\n')
                with patch.object(model,"ROOT",root), \
                     patch("builtins.compile",side_effect=AssertionError("compiled unpinned source")) as comp, \
                     patch("builtins.exec",side_effect=AssertionError("executed unpinned source")) as exe:
                    with self.assertRaisesRegex(ValueError,"fixed source pin"):model.fixed_module(name)
                    comp.assert_not_called();exe.assert_not_called()

    def test_shadowed_verifiers_ignored(self):
        fake=types.ModuleType("g0_selected_closure_semantics")
        fake.validate=lambda **kw:self.fail("shadow verifier executed")
        with patch.dict(sys.modules,{"g0_selected_closure_semantics":fake,
                "_fixed_g0_selected_closure_semantics":fake}):
            real=model.fixed_module("tools/g0_selected_closure_semantics.py")
            self.assertIsNot(real,fake)
            self.assertTrue(real.validate(**self.dep_inputs())["bounded_marker_version_consistent"])

    def test_joint_cli(self):
        self.qwen();a=self.args();d=self.dep_inputs()
        enc=lambda b:base64.b64encode(b).decode("ascii")
        b=dict(schema=1,purpose=self.s["purpose"],selection=enc(a["selection_bytes"]),
               selection_sha256=a["selection_sha256"],claims={k:enc(x) for k,x in a["claim_bytes"].items()},
               claim_pins=a["claim_pins"],dependency=dict(target=enc(d["target_bytes"]),
                   target_sha256=d["target_sha256"],receipt=enc(d["receipt_bytes"]),receipt_sha256=d["receipt_sha256"]))
        with tempfile.TemporaryDirectory(prefix="public-model-receipt-") as td:
            path=Path(td)/"bundle.json";raw=json.dumps(b,sort_keys=True).encode();path.write_bytes(raw)
            argv=["--bundle",str(path),"--bundle-sha256",sha(raw)]
            with redirect_stdout(io.StringIO()) as out:self.assertEqual(main(argv),0)
            self.assertTrue(json.loads(out.getvalue())["selected_runtime_claims_consistent"])
            self.assertEqual(path.read_bytes(),raw)
            path.write_bytes(raw+b" ")
            with redirect_stdout(io.StringIO()) as out:self.assertEqual(main(argv),2)
            self.assertFalse(json.loads(out.getvalue())["execution_authorized"])

if __name__=="__main__":unittest.main()


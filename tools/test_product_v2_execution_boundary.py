"""Synthetic full-chain integration tests using real pinned prior fixtures."""
import base64
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import product_v2_execution_boundary as v
import product_runtime_admission_v2 as r
import test_product_runtime_admission_v2 as runtime_fixture
import test_verify_product_quality_chain_v2 as quality_fixture
import test_verify_product_user_trusted_chain_v2 as live
import product_user_session_v2 as session


def packed(doc):
    b = v.canonical(doc)
    return dict(action_bytes=b, action_sha256=v.sha(b))


def prospective(inputs):
    out = r.evaluate(**inputs)
    return dict(schema=1, scope=v.SCOPE, source_revision=v.BASE, mode="prospective",
                evidence_kind=out["evidence_kind"], operation="resolve", attempt=1, step=-1, runtime_role="candidate-only",
                request_sha256="1"*64, packet_sha256=None, approval_sha256=None,
                base_db_sha256=None, runtime_policy_sha256=inputs["policy_sha256"],
                runtime_input_binding_sha256=out["runtime_input_binding_sha256"],
                quality_bundle_sha256=None, offline_required=True)


class Tests(unittest.TestCase):
    def test_prospective_denial(self):
        inputs = runtime_fixture.fixture_inputs()
        doc = prospective(inputs)
        args = dict(packed(doc), runtime_inputs=inputs)
        for op, step in (("resolve",-1), ("adopt",0), ("edit",1), ("revoke",1), ("revoke",2)):
            a = dict(doc, operation=op, step=step)
            if op != "resolve":
                a.update(packet_sha256="2"*64, approval_sha256="3"*64, base_db_sha256="4"*64)
            out = v.evaluate(**packed(a), runtime_inputs=inputs)
            for k in ("execution_authorized","mutation_authorized","operation_capability",
                      "historical_synthetic_quality_metadata_consistent","actual_runtime_use_verified","action_packet_metadata_bound",
                      "formal_g0_accepted","formal_gate","freeze","freeze_allowed"):
                self.assertIs(out[k], False)
            with self.assertRaises(PermissionError):
                v.require_execution(**packed(a), runtime_inputs=inputs)
        for change in ({"offline_required":False},{"offline_required":1},
                       {"runtime_input_binding_sha256":"a"*64},{"runtime_policy_sha256":"b"*64},
                       {"quality_bundle_sha256":"c"*64},{"execution_authorized":True},
                       {"evidence_kind":"external-claim"},{"step":True},{"operation":"arbitrary"},
                       {"packet_sha256":"d"*64},{"source_revision":"0"*40},{"runtime_role":"actual-use"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                v.evaluate(**packed(dict(doc,**change)), runtime_inputs=inputs)
        with self.assertRaises(ValueError):
            v.evaluate(**dict(args, action_sha256="f"*64))
        raw = args["action_bytes"].replace(b'"schema": 1',b'"schema": 1, "schema": 1')
        with self.assertRaises(ValueError):
            v.evaluate(action_bytes=raw,action_sha256=v.sha(raw),runtime_inputs=inputs)
        enc = lambda b: base64.b64encode(b).decode("ascii")
        serialized = {k: enc(x) if k in v.RUNTIME_RAW else x for k,x in inputs.items()}
        serialized["claim_bytes"] = {k: enc(x) for k,x in inputs["claim_bytes"].items()}
        bundle = v.canonical(dict(action_bytes=enc(args["action_bytes"]),
                                  action_sha256=args["action_sha256"],runtime_inputs=serialized))
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(v.cli(bundle,v.sha(bundle)),2)
        self.assertFalse(json.loads(output.getvalue())["execution_authorized"])
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(v.cli(bundle,"f"*64),2)
        self.assertFalse(json.loads(output.getvalue())["operation_capability"])

    def test_joint_historical_real_chain(self):
        inputs = runtime_fixture.fixture_inputs()
        def run(n, step, p, docs, pins, result):
            q = quality_fixture.pack(*quality_fixture.make_inputs(result))
            packet, _, _, pp, ap, _ = live.v.read_stage(n,step,p)
            pkt = live.raw.ls.strict_json(packet)
            a = dict(prospective(inputs),mode="historical-synthetic",operation=pkt["operation"],
                attempt=n,step=step,request_sha256=p["request_sha256"],packet_sha256=pp,
                approval_sha256=ap,base_db_sha256=pkt["base_db_sha256"],
                quality_bundle_sha256=q["quality_bundle_sha256"])
            kwargs = dict(runtime_inputs=inputs,n=n,step=step,chain_pins=p,
                          trust_documents=docs,trust_pins=pins,quality_inputs=q)
            before = live.census(live.a.ROOT)
            with live.readonly():
                out = v.audit_historical(**packed(a),**kwargs)
            self.assertEqual(live.census(live.a.ROOT),before)
            self.assertTrue(out["action_packet_metadata_bound"])
            self.assertTrue(out["historical_synthetic_quality_metadata_consistent"])
            self.assertFalse(out["actual_runtime_use_verified"])
            self.assertFalse(out["execution_authorized"])
            self.assertFalse(out["mutation_authorized"])
            self.assertEqual(out["quality"]["synthetic_lookup_diagnostics"]["active_lookup_successes"],2)
            self.assertEqual(out["quality"]["synthetic_lookup_diagnostics"]["revoked_absence_checks"],1)
            for change in ({"packet_sha256":"a"*64},{"approval_sha256":"b"*64},
                           {"request_sha256":"c"*64},{"quality_bundle_sha256":"d"*64},
                           {"base_db_sha256":"e"*64}):
                with self.subTest(change=change),live.readonly(),self.assertRaises(ValueError):
                    v.audit_historical(**packed(dict(a,**change)),**kwargs)
            # Each stage uses the actual prepared local approval contract. No
            # fabricated completed receipt or DB write is accepted by this layer.
            for i in range(step+1):
                raw, approval, _, pp, ap, _ = live.v.read_stage(n,i,p)
                pkt = live.raw.ls.strict_json(raw)
                approved = live.raw.ls.strict_json(approval)
                s = session.ReviewSession(raw,pp)
                s.display()
                if i == 0:
                    s.plan(raw,candidate_word=approved["candidate"]["word"],
                           definition=approved["definition"],sense_id=approved["sense_id"])
                else:
                    s.plan(raw)
                prepared = s.consent(raw,confirmed=True)
                self.assertEqual(prepared["approval_bytes"],approval)
                prospective_action = dict(a,mode="prospective",quality_bundle_sha256=None,
                    operation="adopt" if i == 0 else pkt["operation"], step=i,
                    packet_sha256=pp,approval_sha256=ap,base_db_sha256=pkt["base_db_sha256"])
                with live.readonly():
                    checked=v.evaluate_prepared(**packed(prospective_action),runtime_inputs=inputs,
                        packet_bytes=raw,approval_bytes=prepared["approval_bytes"])
                    self.assertTrue(checked["approval_metadata_consistent"])
                    self.assertFalse(checked["mutation_authorized"])
                    self.assertFalse(checked["user_identity_authenticated"])
                    with self.assertRaises(ValueError):
                        v.evaluate_prepared(**packed(dict(prospective_action,base_db_sha256="9"*64)),
                            runtime_inputs=inputs,packet_bytes=raw,approval_bytes=approval)
                    with self.assertRaises(ValueError):
                        v.evaluate_prepared(**packed(prospective_action),runtime_inputs=inputs,
                            packet_bytes=raw,approval_bytes=approval+b" ")
            with tempfile.TemporaryDirectory(prefix="v2-preview-") as tmp:
                path = Path(tmp)/"packet.json"
                path.write_bytes(raw)
                for answer, expected in (("拒否","承認拒否"),("同意","形式整合性を確認")):
                    with live.readonly(),patch("builtins.input",return_value=answer),redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(v.review_cli(path,pp,inputs),2)
                    self.assertIn(expected,output.getvalue())
                    self.assertEqual(path.read_bytes(),raw)
                    self.assertEqual(list(Path(tmp).iterdir()),[path])
            self.assertEqual(live.census(live.a.ROOT),before)
        live.exercise_live(run)


if __name__ == "__main__":
    unittest.main()

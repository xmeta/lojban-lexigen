"""Actual prior v2 fixture plus new isolated synthetic transaction service.

Uses the already accepted public synthetic packet chain. The new sandbox is
a separate database, not the historical DB or its operational successor.
No native process, model, real dictionary or test set.
"""
import copy
import base64
import json
import unittest
from unittest.mock import patch

import product_v2_authorized_service as service
import product_v2_execution_boundary as boundary
import product_synthetic_transaction_v2 as tx
import test_product_runtime_admission_v2 as runtime_fixture
import test_product_v2_execution_boundary as prior
import test_verify_product_user_trusted_chain_v2 as live
import test_verify_product_quality_chain_v2 as quality_fixture


def stage_args(n,i,p,docs,pins,inputs,*,session_confirm):
    raw,approval,_,pp,ap,_=live.v.read_stage(n,i,p)
    pkt=live.raw.ls.strict_json(raw)
    apdoc=live.raw.ls.strict_json(approval)
    selected = dict(candidate_word=apdoc["candidate"]["word"],
                    definition=apdoc["definition"],sense_id=apdoc["sense_id"]) if i==0 else {}
    s,display,proposal=service.prepare_session(raw,pp,**selected)
    if not session_confirm(i,display,proposal):
        assert s.consent(raw,confirmed=False) is None
        return None
    prepared=s.consent(raw,confirmed=True)
    assert prepared["approval_bytes"]==approval and prepared["approval_sha256"]==ap
    a=dict(prior.prospective(inputs),operation="adopt" if i==0 else pkt["operation"],attempt=n,step=i,
           request_sha256=p["request_sha256"],packet_sha256=pp,approval_sha256=ap,
           base_db_sha256=pkt["base_db_sha256"])
    return dict(prior.packed(a),runtime_inputs=inputs,prepared_session=s,
                documents=dict(docs[i],packet=raw,approval=prepared["approval_bytes"]),
                external_pins=dict(pins[i],packet=pp,approval=ap))


def production_bundle(args):
    enc=lambda b:base64.b64encode(b).decode("ascii")
    r=args["runtime_inputs"]
    ri={k:enc(v) if k in boundary.RUNTIME_RAW else v for k,v in r.items()}
    ri["claim_bytes"]={k:enc(v) for k,v in r["claim_bytes"].items()}
    return boundary.canonical(dict(request=dict(action_bytes=enc(args["action_bytes"]),
        action_sha256=args["action_sha256"],runtime_inputs=ri),
        trust_documents={k:enc(v) for k,v in args["documents"].items()},trust_pins=args["external_pins"]))


def demo(confirm, observe):
    """Fixed public synthetic chain only; no user-supplied paths or payloads.

    This interactive demo obtains explicit local consent for each additional
    sandbox operation. The old fixture itself uses fixed simulated approvals.
    """
    inputs=runtime_fixture.fixture_inputs()
    completed=[]
    def run(n,step,p,docs,pins,result):
        with tx.Sandbox() as sandbox:
            for i in range(3):
                args=stage_args(n,i,p,docs,pins,inputs,session_confirm=confirm)
                if args is None:
                    observe(i,None)
                    return
                out=service.apply_synthetic(sandbox,**args)
                observe(i,out["synthetic_transaction"])
                completed.append(i)
    live.exercise_live(run)
    return len(completed)


class Tests(unittest.TestCase):
    def test_actual_packet_authorized_sandbox(self):
        inputs=runtime_fixture.fixture_inputs()
        def run(n,step,p,docs,pins,result):
            q=quality_fixture.pack(*quality_fixture.make_inputs(result))
            raw,approval,_,pp,ap,_=live.v.read_stage(n,step,p)
            pkt=live.raw.ls.strict_json(raw)
            hist=dict(prior.prospective(inputs),mode="historical-synthetic",operation=pkt["operation"],
                attempt=n,step=step,request_sha256=p["request_sha256"],packet_sha256=pp,
                approval_sha256=ap,base_db_sha256=pkt["base_db_sha256"],
                quality_bundle_sha256=q["quality_bundle_sha256"])
            with live.readonly():
                audit=boundary.audit_historical(**prior.packed(hist),runtime_inputs=inputs,n=n,step=step,
                    chain_pins=p,trust_documents=docs,trust_pins=pins,quality_inputs=q)
            self.assertTrue(audit["historical_synthetic_quality_metadata_consistent"])
            self.assertFalse(audit["execution_authorized"])
            before=live.census(live.a.ROOT)
            with tx.Sandbox() as sandbox:
                first=None; word=None; sid=None
                for i in range(3):
                    self.assertIsNone(stage_args(n,i,p,docs,pins,inputs,session_confirm=lambda *_:False))
                    args=stage_args(n,i,p,docs,pins,inputs,session_confirm=lambda *_:True)
                    self.assertIsNotNone(args)
                    assess_args={k:v for k,v in args.items() if k!="prepared_session"}
                    with live.readonly():
                        checked=service.assess(**assess_args)
                        self.assertFalse(checked["production_authorized"])
                        self.assertFalse(checked["user_identity_authenticated"])
                        with self.assertRaises(PermissionError):
                            service.require_production(**assess_args)
                        bundle=production_bundle(assess_args)
                        with self.assertRaises(PermissionError):
                            service.production_route(checked["operation"],bundle,service.sha(bundle))
                        with self.assertRaises(ValueError):
                            service.production_route("resolve",bundle,service.sha(bundle))
                        with self.assertRaises(ValueError):
                            service.production_route(checked["operation"],bundle,"f"*64)
                    b=checked["binding"];sid=b["sense_id"]
                    old=sandbox.connect().history(sid)
                    with self.assertRaises(ValueError):
                        service.apply_synthetic(sandbox,**dict(args,prepared_session=None))
                    self.assertEqual(sandbox.connect().history(sid),old)
                    # Coherently repin a malicious external result, not just its hash.
                    invalid=copy.deepcopy(args)
                    result_doc=json.loads(invalid["documents"]["result"])
                    result_doc["nonce_status"]="used"
                    invalid["documents"]["result"]=live.canonical(result_doc)
                    invalid["external_pins"]["result"]=live.sha(invalid["documents"]["result"])
                    with self.assertRaises(ValueError):
                        service.apply_synthetic(sandbox,**invalid)
                    self.assertEqual(sandbox.connect().history(sid),old)
                    invalid=copy.deepcopy(args)
                    invalid["documents"]["approval"]+=b" "
                    with self.assertRaises(ValueError):
                        service.apply_synthetic(sandbox,**invalid)
                    self.assertEqual(sandbox.connect().history(sid),old)
                    out=service.apply_synthetic(sandbox,**args)
                    t=out["synthetic_transaction"];word=t["word"]
                    self.assertTrue(t["synthetic_transaction_committed"])
                    self.assertEqual(t["revision"],i+1)
                    self.assertFalse(t["production_authorized"])
                    self.assertFalse(out["mutation_authorized"])
                    self.assertEqual(len(sandbox.connect().history(sid)),i+1)
                    if i==2:
                        self.assertIsNone(sandbox.connect().lookup(word))
                    else:
                        self.assertEqual(sandbox.connect().lookup(word)["definition"],t["definition"])
                    committed=sandbox.connect().history(sid)
                    with self.assertRaises(ValueError):
                        service.apply_synthetic(sandbox,**args)
                    self.assertEqual(sandbox.connect().history(sid),committed)
                    if first is None:first=args
                with self.assertRaises(ValueError):
                    service.apply_synthetic(sandbox,**first)
                self.assertIsNone(sandbox.connect().lookup(word))
                self.assertEqual(len(sandbox.connect().history(sid)),3)
            self.assertEqual(live.census(live.a.ROOT),before)
        live.exercise_live(run)

    def test_demo_refusal(self):
        seen=[]
        self.assertEqual(demo(lambda i,*_:False,lambda i,out:seen.append((i,out))),0)
        self.assertEqual(seen,[(0,None)])

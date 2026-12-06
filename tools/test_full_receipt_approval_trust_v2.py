"""Connect the existing full synthetic v2 receipts to the trust preflight.

No fabricated packet projection: all positive cases use exact canonical bytes
written and accepted by the unchanged synthetic host/child lineage fixture.
External verifier assertions are synthetic and independently constructed here.
"""
import copy
import io
import json
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import preflight_approval_trust_v2 as v
import test_product_user_lifecycle_v2 as lineage
import test_preflight_approval_trust_v2 as trust_tests

a=v.a;l=v.l;raw=v.raw
sha=v.sha;canonical=v.canonical
FALSE_FLAGS=("operational","mutation_authorized","user_identity_authenticated",
    "signature_cryptographically_verified","trust_anchor_authenticated","independent_pin_origin_verified",
    "synthetic_origin_excluded","wall_clock_authenticated","revocation_live_verified","nonce_consumed",
    "replay_prevention_enforced","db_or_predecessor_verified","auto_published")


def external_documents(stage):
    """Independent synthetic verifier fixture using actual accepted host pins.

    Do not call approval_binding to generate the expected binding; derive it
    from the accepted step, host receipt and independently observed pin census.
    """
    p=stage["packet"];ap=stage["approval"];step=stage["step"]
    binding=dict(approval_scope=a.SCOPE if step==0 else l.SCOPE,
        attempt=stage["attempt"],step=step,operation=stage["operation"],
        sense_id=ap["sense_id"] if step==0 else ap["current"]["sense_id"],
        packet_sha256=stage["pp"],approval_sha256=stage["ap"],
        base_db_sha256=stage["host_base"],lineage=copy.deepcopy(stage["lineage"]))
    common=dict(scope=v.SCOPE,mode="synthetic")
    identities=dict(subject_id="chain-fixture-subject",issuer_id="chain-fixture-issuer",
        key_id="chain-fixture-key",algorithm="synthetic-external-signature-result",
        key_sha256=sha(b"fixture-only-key"))
    sources=dict(verifier_id="chain-fixture-verifier",time_source_id="chain-fixture-time",
        revocation_source_id="chain-fixture-revocation",replay_source_id="chain-fixture-replay")
    policy=dict(common,**identities,**sources,operations=[stage["operation"]],
        not_before=100,not_after=1000,max_approval_validity_seconds=100,max_result_age_seconds=10)
    policy_pin=sha(canonical(policy))
    nonce=sha(("synthetic-nonce-"+str(step)).encode("ascii"))
    context=dict(common,policy_sha256=policy_pin,binding=copy.deepcopy(binding),
        nonce=nonce,signature_sha256=sha(b"synthetic-signature-"+stage["approval_raw"]),
        evaluated_at=150,time_source_id=sources["time_source_id"],time_evidence_sha256=sha(b"fixture-time"))
    subject=dict(common,**identities,policy_sha256=policy_pin,binding=copy.deepcopy(binding),
        nonce=nonce,not_before=120,not_after=200)
    result=dict(common,**identities,**sources,policy_sha256=policy_pin,context_sha256=sha(canonical(context)),
        subject_sha256=sha(canonical(subject)),signature_sha256=context["signature_sha256"],
        signature_verified=True,key_status="not_revoked",approval_status="not_revoked",nonce_status="unused",
        nonce=nonce,checked_at=145,revocation_checked_at=145,replay_checked_at=145,
        time_evidence_sha256=context["time_evidence_sha256"],
        revocation_evidence_sha256=sha(b"fixture-revocation-status"),
        replay_evidence_sha256=sha(b"fixture-replay-status"))
    return dict(policy=policy,context=context,subject=subject,result=result,packet=p,approval=ap)


class FullReceiptTrustTests(unittest.TestCase):
    def collect(self):
        stages={};original=l.verify_completed;withdrawn=[]
        def capture(n,step,p,pp,ap,ep):
            if step==0:
                folder=a.output(n);packet_path=a.review_dir(n)/"packet.json";approval_path=a.approval_path(n)
            else:
                folder=l.output(n,step);packet_path=l.review_dir(n,step)/"packet.json";approval_path=l.approval_path(n,step)
            packet_raw=raw.raw_file(packet_path,expected=pp)
            approval_raw=raw.raw_file(approval_path,expected=ap)
            packet=a.read_canonical(packet_path,pp);approval=a.read_canonical(approval_path,ap)
            receipt=a.read(folder/"evidence.json",ep)
            admission=a.read(folder/"admission.json",receipt["admission_sha256"])
            self.assertEqual(packet_raw,canonical(packet));self.assertEqual(approval_raw,canonical(approval))
            self.assertEqual(receipt["pins"],p);self.assertEqual(receipt["packet_sha256"],pp)
            self.assertEqual(receipt["approval_sha256"],ap)
            self.assertTrue(receipt["complete"]);self.assertFalse(receipt["quarantined"])
            self.assertEqual(admission["packet"],packet);self.assertEqual(admission["approval"],approval)
            self.assertEqual(packet["base_db_sha256"],a.db_hash(folder/"initial.sqlite"))
            self.assertEqual(receipt["candidate_db_sha256"],a.db_hash(folder/"candidate.sqlite"))
            self.assertEqual(set(packet["pins"]),set(p))
            self.assertEqual(packet["pins"],p)
            stages[step]=dict(attempt=n,step=step,operation="adopt" if step==0 else packet["operation"],
                pp=pp,ap=ap,ep=ep,packet=packet,approval=approval,packet_raw=packet_raw,
                approval_raw=approval_raw,host_base=a.db_hash(folder/"initial.sqlite"),
                candidate_db=receipt["candidate_db_sha256"],lineage=copy.deepcopy(p))
        def observe(n,p,pp,ap,ep,step=1):
            accepted=original(n,p,pp,ap,ep,step)
            if step not in stages:
                if step==1:
                    capture(n,0,{k:p[k] for k in a.PINS},p["adoption_packet_sha256"],
                            p["adoption_approval_sha256"],p["adoption_evidence_sha256"])
                capture(n,step,p,pp,ap,ep)
            if step==2 and not withdrawn:
                # Existing full validator, not the pure preflight, must fail
                # when a predecessor approval disappears or changes on disk.
                path=l.approval_path(n,1);before=raw.raw_file(path)
                try:
                    path.unlink()
                    with self.assertRaises((ValueError,OSError)):original(n,p,pp,ap,ep,step)
                    withdrawn.append("missing")
                    path.write_bytes(canonical(dict(stages[1]["approval"],confirm_local_lifecycle=False)))
                    with self.assertRaises((ValueError,OSError)):original(n,p,pp,ap,ep,step)
                    withdrawn.append("altered")
                finally:
                    path.write_bytes(before)
            return accepted
        fixture=lineage.LineageTests()
        try:
            with patch.object(l,"verify_completed",side_effect=observe):
                fixture.test_actual_adoption_receipt_to_edit_revoke()
        finally:
            # Release all fixture root/source mocks before preflight, so
            # the actual fixed public source map is checked in production code.
            fixture.doCleanups()
        self.assertEqual(set(stages),{0,1,2});self.assertEqual(withdrawn,["missing","altered"])
        self.assertEqual(stages[1]["host_base"],stages[0]["candidate_db"])
        self.assertEqual(stages[2]["host_base"],stages[1]["candidate_db"])
        for suffix,key in (("packet","pp"),("approval","ap"),("evidence","ep")):
            self.assertEqual(stages[1]["lineage"]["adoption_"+suffix+"_sha256"],stages[0][key])
            self.assertEqual(stages[2]["lineage"]["prior_lifecycle_"+suffix+"_sha256"],stages[1][key])
            self.assertEqual(stages[2]["lineage"]["adoption_"+suffix+"_sha256"],stages[0][key])
        return stages

    def assert_rejected(self,d,reason=None,reseal=False):
        docs,pins=trust_tests.reseal(d) if reseal else trust_tests.encode(d)
        with self.assertRaises(ValueError) as caught:v.preflight(docs,pins)
        if reason:self.assertIn(reason,str(caught.exception))

    def test_full_synthetic_receipt_trust_integration(self):
        def forbidden(*args,**kwargs):raise AssertionError("unexpected operational entrypoint")
        with patch.object(subprocess,"Popen",side_effect=forbidden):
            stages=self.collect()
        documents={step:external_documents(stage) for step,stage in stages.items()}
        with ExitStack() as guard:
            for obj,name in ((sqlite3,"connect"),(subprocess,"Popen"),(raw,"_capture"),
                (a,"packet"),(l,"packet"),(a,"verify_completed"),(l,"verify_completed"),
                (a,"host"),(l,"host"),(a,"child"),(l,"child"),(a,"state"),(l,"state")):
                guard.enter_context(patch.object(obj,name,side_effect=forbidden))
            for step,d in documents.items():
                with self.subTest(step=step):
                    docs,pins=trust_tests.encode(d)
                    stage=stages[step]
                    self.assertEqual(docs["packet"],stage["packet_raw"])
                    self.assertEqual(docs["approval"],stage["approval_raw"])
                    self.assertEqual((pins["packet"],pins["approval"]),(stage["pp"],stage["ap"]))
                    out=v.preflight(docs,pins)
                    self.assertTrue(out["consistent_with_supplied_evidence"]);self.assertTrue(out["synthetic"])
                    self.assertTrue(all(out[k] is False for k in FALSE_FLAGS))
                    self.assertEqual(out["binding"],d["context"]["binding"])
                    self.assertEqual(len(out["source_sha256"]),29)
                    # Every external result explicitly withdrawn/revoked or
                    # stale must fail despite recomputed synthetic document pins.
                    for key,value in (("approval_status","revoked"),("nonce_status","used")):
                        bad=copy.deepcopy(d);bad["result"][key]=value
                        self.assert_rejected(bad,"external_result_status")
                    bad=copy.deepcopy(d);bad["context"]["evaluated_at"]=156
                    self.assert_rejected(bad,"external_time_window",True)
            # Wrong selected candidate: even a freshly hashed approval with
            # a fabricated matching external binding cannot pass the actual
            # adoption approval validator.
            bad=copy.deepcopy(documents[0])
            bad["approval"]["candidate"]["score"]+=1
            for k in ("context","subject"):
                bad[k]["binding"]["approval_sha256"]=sha(canonical(bad["approval"]))
            self.assert_rejected(bad,"candidate_not_reviewed",True)
            # Use the exact previous approval bytes, not fabricated fields.
            bad=copy.deepcopy(documents[2]);bad["approval"]=documents[1]["approval"]
            for k in ("context","subject"):
                bad[k]["binding"]["approval_sha256"]=stages[1]["ap"]
            self.assert_rejected(bad,"explicit_lifecycle_approval",True)
            # Independently expected predecessor pin must match current full
            # packet, even when context/subject/result are all re-pinned.
            bad=copy.deepcopy(documents[2])
            for k in ("context","subject"):
                bad[k]["binding"]["lineage"]["prior_lifecycle_approval_sha256"]=stages[0]["ap"]
            self.assert_rejected(bad,"operation_binding",True)
            # Actual CLI document loader rejects a withdrawn approval file;
            # test with temporary copies of the exact prior-stage documents.
            with tempfile.TemporaryDirectory(prefix="synthetic-full-trust-") as tmp:
                root=Path(tmp);docs,pins=trust_tests.encode(documents[1]);argv=[]
                for k,data in docs.items():
                    path=root/(k+".json");path.write_bytes(data)
                    argv.extend(("--document",k+"="+str(path),"--pin",k+"="+pins[k]))
                def census():return {p.name:p.read_bytes() for p in root.iterdir()}
                before=census()
                with redirect_stdout(io.StringIO()) as stream:self.assertEqual(v.main(argv),0)
                self.assertFalse(json.loads(stream.getvalue())["mutation_authorized"])
                self.assertEqual(census(),before)
                (root/"approval.json").unlink()
                before=census()
                with redirect_stdout(io.StringIO()) as stream:self.assertEqual(v.main(argv),2)
                result=json.loads(stream.getvalue())
                self.assertFalse(result["consistent_with_supplied_evidence"])
                self.assertFalse(result["mutation_authorized"])
                self.assertEqual(census(),before)


if __name__=="__main__":
    unittest.main()

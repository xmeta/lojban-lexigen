"""Synthetic-only unit tests; no signature service, clock, DB or native process."""
import copy
import io
import json
from contextlib import redirect_stdout
import sqlite3
import subprocess
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import preflight_approval_trust_v2 as v

a=v.a;l=v.l
sha=v.sha;canonical=v.canonical
def h(s):return sha(s.encode("ascii"))


def encode(d):
    docs={k:canonical(x) for k,x in d.items()}
    return docs,{k:sha(x) for k,x in docs.items()}


def fixture(step=0,operation=None,mode="synthetic"):
    candidate=dict(word="melnau",components=["melbi","nanmu"],rafsi=["mel","nau"],score=100)
    existing=[dict(candidate_id="s0",row=dict(word="melbi",gloss="mixed fixture")),
              dict(candidate_id="s1",row=dict(word="nanmu",gloss="other mixed fixture"))]
    packet=dict(scope=a.SCOPE if step==0 else l.SCOPE,attempt=1,
        base_db_sha256=h("prior-db"),pins={k:h(k) for k in (a.PINS if step==0 else l.pin_fields(step))},
        dismissed_existing_ids=["s0","s1"],existing_candidates=existing)
    if step==0:
        packet.update(approval_status="unapproved",candidates=[candidate])
        approval=dict(scope=a.SCOPE,packet_sha256=sha(canonical(packet)),base_db_sha256=packet["base_db_sha256"],
            resolve_evidence_sha256=packet["pins"]["resolve_evidence_sha256"],candidate=candidate,
            definition="synthetic old",sense_id="fixture-id",confirm_local_adoption=True)
    else:
        operation=operation or ("edit" if step==1 else "revoke")
        first=dict(sense_id="fixture-id",revision=1,action="approved",word="melnau",definition="synthetic old",
                   evidence={"fixture_only":True})
        prefix=[first]
        if step==2:
            prefix.append(dict(first,revision=2,action="edited",definition="synthetic edited"))
        packet.update(step=step,operation=operation,new_definition="synthetic edited" if operation=="edit" else None,
            current=prefix[-1],history_prefix=prefix,row_id=3,approval_status="approved_local_only",
            prior_scope=a.SCOPE if step==1 else l.SCOPE,query_scope=a.v2.SCOPE)
        approval=l.approval_fields(packet,sha(canonical(packet)))
    binding=v.approval_binding(packet,approval,sha(canonical(packet)),sha(canonical(approval)))
    common=dict(scope=v.SCOPE,mode=mode)
    identities=dict(subject_id="fixture-subject",issuer_id="fixture-issuer",key_id="fixture-key",
                    algorithm="fixture-external-algorithm",key_sha256=h("key"))
    sources=dict(verifier_id="fixture-verifier",time_source_id="fixture-clock",
                 revocation_source_id="fixture-revocations",replay_source_id="fixture-nonces")
    policy=dict(common,**identities,**sources,operations=["adopt","edit","revoke"],
                not_before=100,not_after=1000,max_approval_validity_seconds=100,max_result_age_seconds=10)
    pp=sha(canonical(policy))
    context=dict(common,policy_sha256=pp,binding=copy.deepcopy(binding),nonce=h("nonce"),
                 signature_sha256=h("signature"),evaluated_at=150,time_source_id=sources["time_source_id"],
                 time_evidence_sha256=h("time"))
    subject=dict(common,**identities,policy_sha256=pp,binding=copy.deepcopy(binding),nonce=context["nonce"],
                 not_before=120,not_after=200)
    result=dict(common,**identities,**sources,policy_sha256=pp,context_sha256=sha(canonical(context)),
                subject_sha256=sha(canonical(subject)),signature_sha256=context["signature_sha256"],
                signature_verified=True,key_status="not_revoked",approval_status="not_revoked",nonce_status="unused",
                nonce=context["nonce"],checked_at=145,revocation_checked_at=145,replay_checked_at=145,
                time_evidence_sha256=context["time_evidence_sha256"],revocation_evidence_sha256=h("revocations"),
                replay_evidence_sha256=h("nonce-state"))
    return dict(policy=policy,context=context,subject=subject,result=result,packet=packet,approval=approval)


def reseal(d):
    # Re-pin dependency hashes only, NOT independently expected binding,
    # identities, statuses, nonce, times or policy content.
    pp=sha(canonical(d["policy"]))
    for k in ("context","subject","result"):d[k]["policy_sha256"]=pp
    d["result"]["context_sha256"]=sha(canonical(d["context"]))
    d["result"]["subject_sha256"]=sha(canonical(d["subject"]))
    return encode(d)


class Tests(unittest.TestCase):
    def check(self,d):
        return v.preflight(*encode(d))

    def bad(self,d,changes,reason=None,reseal_links=False):
        d=copy.deepcopy(d)
        for name,key,value in changes:d[name][key]=value
        args=reseal(d) if reseal_links else encode(d)
        with self.assertRaises(ValueError) as raised:v.preflight(*args)
        if reason:self.assertIn(reason,str(raised.exception))

    def test_fixed_sources(self):
        src=v.sources()
        self.assertEqual(len(src),29)
        self.assertTrue(all(src[k]==h for k,h in v.FIXED.items()))
        inherited={k:value for k,value in src.items() if k!="preflight_approval_trust_v2.py"}
        with patch.object(l,"sources",return_value=dict(inherited,**{"product_user_lifecycle_v2.py":"0"*64})):
            with self.assertRaises(ValueError):v.sources()

    def test_all_supported_operations_and_no_side_effects(self):
        def forbidden(*args,**kwargs):raise AssertionError("operational call")
        flags=("operational","mutation_authorized","user_identity_authenticated",
               "signature_cryptographically_verified","trust_anchor_authenticated","independent_pin_origin_verified",
               "synthetic_origin_excluded","wall_clock_authenticated","revocation_live_verified","nonce_consumed",
               "replay_prevention_enforced","db_or_predecessor_verified","auto_published")
        with patch.object(sqlite3,"connect",side_effect=forbidden),patch.object(subprocess,"Popen",side_effect=forbidden), \
             patch.object(a,"packet",side_effect=forbidden),patch.object(l,"packet",side_effect=forbidden), \
             patch.object(a,"verify_completed",side_effect=forbidden),patch.object(l,"verify_completed",side_effect=forbidden):
            for step,op in ((0,"adopt"),(1,"edit"),(1,"revoke"),(2,"revoke")):
                with self.subTest(step=step,op=op):
                    d=fixture(step,op)
                    out=self.check(d)
                    self.assertTrue(out["consistent_with_supplied_evidence"])
                    self.assertTrue(out["synthetic"])
                    self.assertEqual((out["binding"]["step"],out["binding"]["operation"]),(step,op))
                    self.assertEqual(out["binding"]["lineage"],d["packet"]["pins"])
                    self.assertEqual(out["external_result_age_seconds"],5)
                    self.assertTrue(all(out[k] is False for k in flags))
            # Even coherently repinned external-labelled synthetic data cannot
            # establish genuine external origin or mutation authorization.
            out=self.check(fixture(mode="external_assertion"))
            self.assertTrue(out["consistent_with_supplied_evidence"])
            self.assertTrue(all(out[k] is False for k in flags))

    def test_external_pin_census_and_canonical(self):
        docs,pins=encode(fixture())
        for k in v.NAMES:
            for p in ({n:h for n,h in pins.items() if n!=k},dict(pins,**{k:"0"*64})):
                with self.subTest(k=k),self.assertRaises(ValueError):v.preflight(docs,p)
            d=dict(docs,**{k:docs[k]+b" "})
            with self.assertRaises(ValueError):v.preflight(d,dict(pins,**{k:sha(d[k])}))
        with self.assertRaises(ValueError):v.preflight(docs,dict(pins,unknown="0"*64))
        data=b'{"scope":"x","scope":"y"}\n'
        with self.assertRaises(ValueError):v.preflight(dict(docs,policy=data),dict(pins,policy=sha(data)))
        with self.assertRaises(ValueError):v.preflight(dict(docs,policy=b"x"*(v.MAX_BYTES+1)),pins)

    def test_mixed_modes_and_self_verifier(self):
        d=fixture()
        self.bad(d,[("subject","mode","external_assertion")],"scope_mode",True)
        self.bad(d,[("result","scope",a.SCOPE)],"scope_mode",True)
        self.bad(d,[("policy","verifier_id",d["policy"]["issuer_id"]),
                    ("result","verifier_id",d["policy"]["issuer_id"])],"self_verifier",True)
        self.bad(d,[("policy","verifier_id",d["policy"]["subject_id"]),
                    ("result","verifier_id",d["policy"]["subject_id"])],"self_verifier",True)

    def test_signature_identity_and_external_sources(self):
        d=fixture()
        for name,key,value in (
            ("result","signature_verified",False),("result","signature_verified",1),
            ("result","signature_sha256",h("wrong-signature")),("result","subject_sha256",h("wrong-subject")),
            ("result","context_sha256",h("wrong-context")),("result","policy_sha256",h("wrong-policy")),
            ("subject","key_sha256",h("wrong-key")),("result","issuer_id","other-issuer"),
            ("subject","subject_id","other-subject"),("result","algorithm","other-algorithm"),
            ("result","key_id","other-key"),("result","verifier_id","other-verifier"),
            ("context","time_source_id","other-clock"),("result","revocation_source_id","other-status"),
            ("result","replay_source_id","other-replay"),("result","time_evidence_sha256",h("wrong-time"))):
            with self.subTest(name=name,key=key):
                self.bad(d,[(name,key,value)],reseal_links=key not in ("subject_sha256","context_sha256","policy_sha256"))
        # Unknown self-asserted authorization fields are refused.
        self.bad(d,[("result","authorized",True)],"schema:result")
        self.bad(d,[("approval","signature_verified",True)])

    def test_time_boundaries_and_stale_result(self):
        d=fixture()
        for name,key,value in (("context","evaluated_at",200),("context","evaluated_at",144),
                               ("context","evaluated_at",156),("context","evaluated_at",True),
                               ("subject","not_before",146),("subject","not_after",241),
                               ("policy","max_approval_validity_seconds",79),("policy","max_result_age_seconds",4),
                               ("policy","not_after",199),("policy","not_before",121),
                               ("result","revocation_checked_at",144),("result","replay_checked_at",144),
                               ("result","checked_at",151)):
            with self.subTest(name=name,key=key):
                self.bad(d,[(name,key,value)],reseal_links=True)
        for now in (145,155):
            f=fixture();f["context"]["evaluated_at"]=now
            self.assertTrue(v.preflight(*reseal(f))["consistent_with_supplied_evidence"])
        f=fixture();f["subject"]["not_before"]=145;f["context"]["evaluated_at"]=145
        self.assertTrue(v.preflight(*reseal(f))["consistent_with_supplied_evidence"])

    def test_revocation_nonce_and_replay_evidence(self):
        d=fixture()
        for key,value in (("key_status","revoked"),("key_status","unknown"),("approval_status","revoked"),
                          ("approval_status","unknown"),("nonce_status","used"),("nonce_status","unknown"),
                          ("nonce",h("wrong-nonce")),("revocation_evidence_sha256",""),
                          ("replay_evidence_sha256",None)):
            with self.subTest(key=key,value=value):self.bad(d,[("result",key,value)],reseal_links=True)
        self.bad(d,[("subject","nonce",h("another-nonce"))],reseal_links=True)

    def test_operation_db_lineage_and_approval_binding(self):
        for step,op in ((0,"adopt"),(1,"edit"),(1,"revoke"),(2,"revoke")):
            d=fixture(step,op)
            for key,value in (("base_db_sha256",h("wrong-db")),("attempt",2),("step",3),
                              ("operation","other"),("sense_id","other-id"),("approval_sha256",h("wrong-approval")),
                              ("packet_sha256",h("wrong-packet")),("lineage",{})):
                with self.subTest(step=step,key=key):
                    binding=dict(d["context"]["binding"],**{key:value})
                    self.bad(d,[("context","binding",binding),("subject","binding",binding)],
                             "operation_binding",True)
            self.bad(d,[("policy","operations",["edit" if op!="edit" else "revoke"])],"operation_binding",True)
            self.bad(d,[("approval","scope",a.x.SCOPE)],reseal_links=True)
            self.bad(d,[("packet","pins",{})],reseal_links=True)
            self.bad(d,[("packet","dismissed_existing_ids",[])],reseal_links=True)
            if step:
                self.bad(d,[("approval","prior_evidence_sha256",h("wrong-predecessor"))],reseal_links=True)
                self.bad(d,[("approval","confirm_local_lifecycle",False)],reseal_links=True)
            else:
                self.bad(d,[("approval","confirm_local_adoption",False)],reseal_links=True)
                self.bad(d,[("approval","resolve_evidence_sha256",h("wrong-resolve"))],reseal_links=True)

    def test_actual_approval_validators_called(self):
        with patch.object(a,"validate_approval",wraps=a.validate_approval) as aa, \
             patch.object(l,"validate_approval",wraps=l.validate_approval) as ll:
            self.check(fixture());self.check(fixture(1,"edit"));self.check(fixture(2))
            self.assertGreaterEqual(aa.call_count,1);self.assertGreaterEqual(ll.call_count,2)

    def test_cli_census_and_output(self):
        docs,pins=encode(fixture())
        with tempfile.TemporaryDirectory(prefix="synthetic-trust-preflight-") as tmp:
            argv=[]
            for k,data in docs.items():
                path=Path(tmp)/ (k+".json");path.write_bytes(data)
                argv.extend(("--document",k+"="+str(path),"--pin",k+"="+pins[k]))
            before={p.name:p.read_bytes() for p in Path(tmp).iterdir()}
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(v.main(argv),0)
            result=json.loads(out.getvalue())
            self.assertTrue(result["consistent_with_supplied_evidence"]);self.assertFalse(result["mutation_authorized"])
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(v.main(argv+["--pin","approval="+pins["approval"]]),2)
            self.assertFalse(json.loads(out.getvalue())["mutation_authorized"])
            self.assertEqual(before,{p.name:p.read_bytes() for p in Path(tmp).iterdir()})


if __name__=="__main__":
    unittest.main()

"""Nonoperational v2 approval trust/freshness evidence consistency preflight.

All six canonical JSON documents and their SHA256 pins must be supplied
independently by the caller. No trust anchors, cryptography, clock, revocation
service or replay ledger are implemented here. A verifier's pinned result is
an external assertion, not evidence of this program authenticating anyone.
No DB access or mutation; no output can authorize an operational runner.
"""
import argparse
import json
from pathlib import Path
import re
import sys

if __name__=="__main__":
    sys.dont_write_bytecode=True
import product_user_adoption_v2 as a
import product_user_lifecycle_v2 as l

SCOPE="v2 approval external trust and freshness consistency preflight; nonoperational"
NAMES={"policy","context","subject","result","packet","approval"}
MAX_BYTES=2**20
MAX_TIME=253402300799  # representable UTC Unix seconds, not a clock policy
FIXED={
    "product_user_adoption_v2.py":"974ec54e38dae59bf4d36159ad237f8f8e7169d1529c64e5b4259da038ca231b",
    "product_user_adoption_v2.sh":"7226afa8f78c4ecd2559f4f7022aaa2ddd33e22701c21b8eb889e266915ce6eb",
    "product_user_lifecycle_v2.py":"dd814258ffd832bc6f3c5b8397f7390377fb07e90fea4dd91324390165329656",
    "product_user_lifecycle_v2.sh":"f61ae2c8a828fc9802ff5a79739f1e79e308e96c8ee040d95f0efaaa64d35b2d",
}
raw=a.raw
require=a.require
equal=a.equal
canonical=a.u.canonical
sha=raw.sha
IDENTITIES={"subject_id","issuer_id","key_id","algorithm"}
SOURCES={"verifier_id","time_source_id","revocation_source_id","replay_source_id"}
OPERATIONS={"adopt","edit","revoke"}
COMMON={"scope","mode"}
POLICY=COMMON|IDENTITIES|SOURCES|{"key_sha256","operations","not_before","not_after",
                                     "max_approval_validity_seconds","max_result_age_seconds"}
CONTEXT=COMMON|{"policy_sha256","binding","nonce","signature_sha256","evaluated_at",
                "time_source_id","time_evidence_sha256"}
SUBJECT=COMMON|IDENTITIES|{"key_sha256","policy_sha256","binding","nonce","not_before","not_after"}
RESULT=COMMON|IDENTITIES|SOURCES|{"key_sha256","policy_sha256","context_sha256","subject_sha256",
        "signature_sha256","signature_verified","key_status","approval_status","nonce_status",
        "nonce","checked_at","revocation_checked_at","replay_checked_at","time_evidence_sha256",
        "revocation_evidence_sha256","replay_evidence_sha256"}


def sources():
    require(Path(__file__).resolve()==a.ROOT/"tools/preflight_approval_trust_v2.py"
            and a.ROOT==l.ROOT,"preflight_source_root")
    src=l.sources()
    require(len(src)==28 and all(src.get(k)==v for k,v in FIXED.items()),"preflight_fixed_sources")
    return dict(src,**{"preflight_approval_trust_v2.py":
        a.b.digest(a.b.safe_under(a.ROOT,"tools/preflight_approval_trust_v2.py"),MAX_BYTES)})


def schema(doc,fields,label):
    require(isinstance(doc,dict) and set(doc)==fields,label)


def identity(value):
    return isinstance(value,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/@+\-]{0,127}",value) is not None


def time_value(value):
    return type(value) is int and 0<=value<=MAX_TIME


def load_documents(documents,pins):
    require(isinstance(documents,dict) and set(documents)==NAMES and isinstance(pins,dict)
            and set(pins)==NAMES and all(raw.hash_ok(h) for h in pins.values()),"preflight_external_pins")
    result={}
    for name in sorted(NAMES):
        data=documents[name]
        require(type(data) is bytes and 0<len(data)<=MAX_BYTES and sha(data)==pins[name],
                "preflight_document_pin:"+name)
        value=raw.ls.strict_json(data)
        require(isinstance(value,dict) and canonical(value)==data,"preflight_canonical:"+name)
        result[name]=value
    return result


def approval_binding(packet,approval,packet_pin,approval_pin):
    """Use actual v2 pure approval validators, never operational receipt readers."""
    n=packet["attempt"]
    require(raw.hash_ok(packet["base_db_sha256"]),"preflight_db_pin")
    if packet["scope"]==a.SCOPE:
        require("step" not in packet and "operation" not in packet,"preflight_adoption_scope")
        a.pins_ok(n,packet["pins"])
        a.validate_approval(approval,packet,packet_pin)
        operation="adopt";step=0;sense=approval["sense_id"]
    elif packet["scope"]==l.SCOPE:
        step=packet["step"];operation=packet["operation"]
        l.pins_ok(n,packet["pins"],step)
        require(packet["prior_scope"]==(a.SCOPE if step==1 else l.SCOPE)
                and packet["query_scope"]==a.v2.SCOPE
                and packet["approval_status"]=="approved_local_only","preflight_lifecycle_scope")
        l.validate_approval(approval,packet,packet_pin)
        sense=packet["current"]["sense_id"]
    else:
        raise ValueError("preflight_approval_scope")
    require(isinstance(sense,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}",sense),
            "preflight_sense_identity")
    existing=packet["existing_candidates"];dismissed=packet["dismissed_existing_ids"]
    require(isinstance(existing,list) and isinstance(dismissed,list) and bool(existing)
            and all(isinstance(row,dict) and identity(row.get("candidate_id")) for row in existing)
            and all(identity(i) for i in dismissed),"preflight_dismissal_shape")
    require(len(existing)==len(dismissed)==len(set(dismissed)) and
            {row["candidate_id"] for row in existing}==set(dismissed),"preflight_dismissal_census")
    return dict(approval_scope=packet["scope"],attempt=n,step=step,operation=operation,sense_id=sense,
                packet_sha256=packet_pin,approval_sha256=approval_pin,base_db_sha256=packet["base_db_sha256"],
                lineage=packet["pins"])


def preflight(documents,pins):
    """Return consistency only; caller must establish independent pin provenance.

    A fully fabricated but internally coherent external assertion cannot be
    distinguished from genuine external evidence by this function. Even a
    positive result never authenticates identity/time, consumes a nonce, or
    proves that the actual DB or operational predecessor still matches.
    """
    src=sources()
    d=load_documents(documents,pins)
    p,c,s,r=(d[k] for k in ("policy","context","subject","result"))
    for doc,fields,name in ((p,POLICY,"policy"),(c,CONTEXT,"context"),
                             (s,SUBJECT,"subject"),(r,RESULT,"result")):
        schema(doc,fields,"preflight_schema:"+name)
        require(doc["scope"]==SCOPE and doc["mode"]==p["mode"]
                and p["mode"] in ("synthetic","external_assertion"),"preflight_scope_mode")
    require(all(identity(p[k]) for k in IDENTITIES|SOURCES) and raw.hash_ok(p["key_sha256"]),
            "preflight_policy_identity")
    # Reject explicitly self-issued verification results; distinct labels are
    # necessary here, but never proof of organizational independence.
    require(p["verifier_id"] not in (p["issuer_id"],p["subject_id"]),"preflight_self_verifier")
    require(isinstance(p["operations"],list) and bool(p["operations"])
            and all(isinstance(op,str) and op in OPERATIONS for op in p["operations"])
            and len(p["operations"])==len(set(p["operations"])),"preflight_policy_operations")
    require(all(time_value(p[k]) for k in ("not_before","not_after","max_approval_validity_seconds",
                                           "max_result_age_seconds")) and p["not_before"]<p["not_after"]
            and p["max_approval_validity_seconds"]>0,"preflight_policy_time")
    binding=approval_binding(d["packet"],d["approval"],pins["packet"],pins["approval"])
    require(binding["operation"] in p["operations"] and equal(c["binding"],binding)
            and equal(s["binding"],binding),"preflight_operation_binding")
    require(all(doc["policy_sha256"]==pins["policy"] for doc in (c,s,r))
            and r["context_sha256"]==pins["context"] and r["subject_sha256"]==pins["subject"],
            "preflight_policy_result_binding")
    require(all(s[k]==r[k]==p[k] for k in IDENTITIES|{"key_sha256"})
            and all(r[k]==p[k] for k in SOURCES) and c["time_source_id"]==p["time_source_id"],
            "preflight_external_identity_binding")
    require(all(raw.hash_ok(c[k]) for k in ("nonce","signature_sha256","time_evidence_sha256"))
            and c["nonce"]==s["nonce"]==r["nonce"] and c["signature_sha256"]==r["signature_sha256"]
            and c["time_evidence_sha256"]==r["time_evidence_sha256"]
            and all(raw.hash_ok(r[k]) for k in ("revocation_evidence_sha256","replay_evidence_sha256")),
            "preflight_external_evidence_binding")
    require(r["signature_verified"] is True and r["key_status"]=="not_revoked"
            and r["approval_status"]=="not_revoked" and r["nonce_status"]=="unused",
            "preflight_external_result_status")
    now=c["evaluated_at"];start=s["not_before"];end=s["not_after"];checked=r["checked_at"]
    require(all(time_value(t) for t in (now,start,end,checked,r["revocation_checked_at"],r["replay_checked_at"])),
            "preflight_external_time_type")
    # Half-open intervals, zero implicit skew. All limits are explicit policy
    # inputs, and evaluated_at is supplied, never sampled from the system.
    require(p["not_before"]<=start<=checked<=now<end<=p["not_after"]
            and end-start<=p["max_approval_validity_seconds"]
            and r["revocation_checked_at"]==r["replay_checked_at"]==checked
            and now-checked<=p["max_result_age_seconds"],"preflight_external_time_window")
    require(sources()==src,"preflight_sources_changed")
    return dict(scope=SCOPE,mode=p["mode"],consistent_with_supplied_evidence=True,
        synthetic=p["mode"]=="synthetic",operational=False,mutation_authorized=False,
        user_identity_authenticated=False,signature_cryptographically_verified=False,
        trust_anchor_authenticated=False,independent_pin_origin_verified=False,synthetic_origin_excluded=False,
        wall_clock_authenticated=False,revocation_live_verified=False,nonce_consumed=False,
        replay_prevention_enforced=False,db_or_predecessor_verified=False,auto_published=False,
        external_pins=dict(pins),source_sha256=src,binding=binding,
        evaluated_at=now,not_before=start,not_after=end,external_result_checked_at=checked,
        external_result_age_seconds=now-checked,
        external_claims=dict(subject_id=p["subject_id"],issuer_id=p["issuer_id"],key_id=p["key_id"],
            key_sha256=p["key_sha256"],algorithm=p["algorithm"],verifier_id=p["verifier_id"],
            signature_verified=r["signature_verified"],key_status=r["key_status"],
            approval_status=r["approval_status"],nonce_status=r["nonce_status"]))


def pairs(values):
    result={}
    for value in values:
        name,sep,item=value.partition("=")
        require(bool(sep) and name in NAMES and name not in result and bool(item),"preflight_argument_census")
        result[name]=item
    require(set(result)==NAMES,"preflight_argument_census")
    return result


def main(argv=None):
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    parser.add_argument("--document",action="append",required=True,metavar="NAME=JSON_PATH")
    parser.add_argument("--pin",action="append",required=True,metavar="NAME=SHA256")
    args=parser.parse_args(argv)
    try:
        pins=pairs(args.pin);paths=pairs(args.document)
        require(all(raw.hash_ok(v) for v in pins.values()),"preflight_external_pins")
        docs={}
        for name,path in paths.items():
            p=Path(path).absolute()
            require(p.suffix.lower()==".json","preflight_json_path")
            docs[name]=raw.raw_file(p,maximum=MAX_BYTES,expected=pins[name])
        out=preflight(docs,pins)
        code=0
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError) as exc:
        out=dict(scope=SCOPE,consistent_with_supplied_evidence=False,operational=False,mutation_authorized=False,
                 error=type(exc).__name__)
        code=2
    print(json.dumps(out,sort_keys=True,ensure_ascii=True,allow_nan=False))
    return code


if __name__=="__main__":
    sys.exit(main())

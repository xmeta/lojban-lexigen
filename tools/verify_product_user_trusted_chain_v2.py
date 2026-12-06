"""Read-only integration of the accepted v2 chain and external trust evidence.

All accepted stages must have separately pinned external policy/context/
subject/result documents. Original packet and approval bytes are read only
from the chain's fixed paths with the independently supplied chain pins.
No external assertion becomes authentication or operational authorization.
Duplicate detection is local to this supplied chain, not a replay ledger.
"""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

if __name__=="__main__":
    sys.dont_write_bytecode=True
import verify_product_user_chain_v2 as chain
if __name__=="__main__":
    sys.addaudithook(chain.reject_side_effect)
import preflight_approval_trust_v2 as trust

a=chain.a;l=chain.l;raw=chain.raw
require=chain.require;equal=chain.equal
canonical=trust.canonical;sha=raw.sha
SCOPE="accepted v2 historical chain and external approval consistency; nonoperational"
ROOT=chain.ROOT
EXTERNAL={"policy","context","subject","result"}
MAX_BUNDLE=12*2**20
FIXED={"verify_product_user_chain_v2.py":"6e84f0ed0ba2c8df7e95bcda2bf947aad81763db16501b11e89934c026c3b98e",
       "preflight_approval_trust_v2.py":"ef03ef5ce23d5d190e7320365797da375e62a92b94c7cabc385ef742e4ce0e96"}
FALSE_FLAGS=("operational","mutation_authorized","user_identity_authenticated",
    "signature_cryptographically_verified","trust_anchor_authenticated","independent_pin_origin_verified",
    "synthetic_origin_excluded","wall_clock_authenticated","revocation_live_verified","nonce_consumed",
    "replay_prevention_enforced","db_or_predecessor_verified","auto_published")


def sources():
    require(ROOT==chain.ROOT==a.ROOT==l.ROOT and
        Path(__file__).resolve()==ROOT/"tools/verify_product_user_trusted_chain_v2.py",
        "trusted_chain_source_root")
    c=chain.sources();t=trust.sources()
    require(len(c)==len(t)==29 and len(set(c)&set(t))==28
            and all(c[k]==t[k] for k in set(c)&set(t)),"trusted_chain_inherited_sources")
    src=dict(c,**t)
    require(all(src.get(k)==h for k,h in FIXED.items()),"trusted_chain_fixed_sources")
    return dict(src,**{"verify_product_user_trusted_chain_v2.py":
        a.b.digest(a.b.safe_under(ROOT,"tools/verify_product_user_trusted_chain_v2.py"),2**20)})


def external_census(step,documents,external_pins):
    require(type(step) is int and step in (0,1,2),"trusted_chain_step")
    expected=set(range(step+1))
    for bundle in (documents,external_pins):
        require(isinstance(bundle,dict) and all(type(k) is int for k in bundle)
                and set(bundle)==expected,"trusted_chain_stage_census")
        require(all(isinstance(v,dict) and set(v)==EXTERNAL for v in bundle.values()),
                "trusted_chain_external_census")
    for i in expected:
        require(all(type(documents[i][k]) is bytes and 0<len(documents[i][k])<=trust.MAX_BYTES
                    and raw.hash_ok(external_pins[i][k]) and sha(documents[i][k])==external_pins[i][k]
                    for k in EXTERNAL),"trusted_chain_external_pin")


def read_stage(n,i,p):
    folder,packet_path,approval_path=chain.paths(n,i)
    pp,ap,ep=chain.trio(p,"adoption" if i==0 else "step"+str(i))
    packet=raw.raw_file(packet_path,expected=pp)
    approval=raw.raw_file(approval_path,expected=ap)
    receipt=a.read(folder/"evidence.json",ep)
    return packet,approval,receipt,pp,ap,ep


def stage_check(n,i,p,documents,pins):
    packet,approval,receipt,pp,ap,ep=read_stage(n,i,p)
    all_docs=dict(documents,packet=packet,approval=approval)
    all_pins=dict(pins,packet=pp,approval=ap)
    result=trust.preflight(all_docs,all_pins)
    require(result["consistent_with_supplied_evidence"] is True and
            all(result[k] is False for k in FALSE_FLAGS) and equal(result["external_pins"],all_pins),
            "trusted_chain_preflight_boundary")
    b=result["binding"];pkt=raw.ls.strict_json(packet);approved=raw.ls.strict_json(approval)
    expected_pins={k:p[k] for k in a.PINS} if i==0 else chain.lifecycle_pins(p,i)
    operation="adopt" if i==0 else pkt["operation"]
    require(b["attempt"]==n and b["step"]==i and b["operation"]==operation
            and b["approval_scope"]==(a.SCOPE if i==0 else l.SCOPE)
            and equal(b["lineage"],expected_pins)
            and b["packet_sha256"]==pp and b["approval_sha256"]==ap
            and b["base_db_sha256"]==pkt["base_db_sha256"],"trusted_chain_stage_binding")
    require(receipt["scope"]==b["approval_scope"] and receipt["attempt"]==n
            and receipt["packet_sha256"]==pp and receipt["approval_sha256"]==ap
            and equal(receipt["pins"],expected_pins) and receipt["complete"] is True
            and receipt["quarantined"] is False and raw.hash_ok(receipt["candidate_db_sha256"]),
            "trusted_chain_receipt_binding")
    context=raw.ls.strict_json(documents["context"])
    return dict(step=i,operation=operation,packet_sha256=pp,approval_sha256=ap,evidence_sha256=ep,
        base_db_sha256=b["base_db_sha256"],candidate_db_sha256=receipt["candidate_db_sha256"],
        nonce=context["nonce"],signature_sha256=context["signature_sha256"],
        time_source_id=context["time_source_id"],time_evidence_sha256=context["time_evidence_sha256"],
        trust=result),pkt,approved


def verify(n,step,p,documents,external_pins):
    """Revalidate actual historical chain and all stage external assertions.

    Inputs: chain.verify's exact chain pins, and two mappings from integer
    stage to the four external canonical documents (bytes) and SHA256 pins.
    Result is a summary of historical validation and assertion consistency,
    not authority to mutate, nor a claim of current identity/time/replay state.
    """
    chain.pins_ok(n,step,p);external_census(step,documents,external_pins)
    src=sources()
    stages=[];adoption_packet=None;adoption_approval=None
    for i in range(step+1):
        stage,pkt,approved=stage_check(n,i,p,documents[i],external_pins[i])
        if i==0:adoption_packet=pkt;adoption_approval=approved
        else:
            require(stage["base_db_sha256"]==stages[-1]["candidate_db_sha256"] and
                    stage["trust"]["binding"]["sense_id"]==stages[0]["trust"]["binding"]["sense_id"],
                    "trusted_chain_predecessor")
        stages.append(stage)
    # Uniqueness across the supplied chain, never a global replay assertion.
    for k in ("nonce","signature_sha256","packet_sha256","approval_sha256","evidence_sha256"):
        require(len({s[k] for s in stages})==len(stages),"trusted_chain_duplicate:"+k)
    for k in ("subject","result"):
        require(len({external_pins[i][k] for i in range(step+1)})==len(stages),"trusted_chain_duplicate:"+k)
    first=stages[0]
    for s in stages:
        require(s["trust"]["mode"]==first["trust"]["mode"] and
                s["trust"]["evaluated_at"]==first["trust"]["evaluated_at"] and
                s["time_source_id"]==first["time_source_id"] and
                s["time_evidence_sha256"]==first["time_evidence_sha256"],
                "trusted_chain_common_evaluation")
    historical=chain.verify(n,step,p)
    require(historical["verified"] is True and historical["read_only"] is True
            and historical["scope"]==chain.SCOPE and historical["attempt"]==n and historical["step"]==step
            and equal(historical["external_pins"],p)
            and all(historical[k] is False for k in ("auto_published","latest_state_verified",
                "live_operational_admission_verified","user_identity_authenticated","approval_time_authenticated")),
            "trusted_chain_historical_boundary")
    keys=("step","operation","packet_sha256","approval_sha256","evidence_sha256",
          "base_db_sha256","candidate_db_sha256")
    require(equal(historical["stages"],[{k:s[k] for k in keys} for s in stages]),
            "trusted_chain_historical_stage_binding")
    require(equal(historical["dismissed_existing_ids"],adoption_packet["dismissed_existing_ids"])
            and equal(historical["existing_candidates"],adoption_packet["existing_candidates"])
            and historical["history"][0]["sense_id"]==adoption_approval["sense_id"]
            and historical["history"][0]["word"]==adoption_approval["candidate"]["word"]
            and historical["history"][0]["definition"]==adoption_approval["definition"],
            "trusted_chain_selected_candidate")
    # Re-read exact stage documents/receipts and external claims after the
    # historical validator's own complete revalidation. No mutable input
    # is trusted merely because it passed an earlier check.
    for i,prior in enumerate(stages):
        current,_,_=stage_check(n,i,p,documents[i],external_pins[i])
        require(equal(current,prior),"trusted_chain_changed_during_read")
    require(sources()==src,"trusted_chain_sources_changed")
    chain_sha=sha(canonical(historical))
    binding=dict(attempt=n,step=0,operation="adopt",candidate=adoption_approval["candidate"],
        candidates=adoption_packet["candidates"],sense_id=adoption_approval["sense_id"],
        definition=adoption_approval["definition"],packet_sha256=first["packet_sha256"],
        approval_sha256=first["approval_sha256"],evidence_sha256=first["evidence_sha256"],
        base_db_sha256=first["base_db_sha256"],candidate_db_sha256=first["candidate_db_sha256"],
        chain_sha256=chain_sha,resolve_evidence_sha256=adoption_packet["pins"]["resolve_evidence_sha256"],
        request=adoption_packet["request"])
    for k in ("request_sha256","corpus_sha256","provenance_sha256","baseline_sha256","replay_sha256","decision_sha256",
              "product_elf_sha256"):
        require(raw.hash_ok(adoption_packet[k]),"trusted_chain_selected_pin:"+k)
        binding[k]=adoption_packet[k]
    return dict(scope=SCOPE,verified=True,read_only=True,consistent_with_supplied_evidence=True,
        selected_snapshot_only=True,latest_state_verified=False,live_operational_admission_verified=False,
        approval_time_authenticated=False,synthetic=first["trust"]["synthetic"],
        mode=first["trust"]["mode"],attempt=n,step=step,chain_sha256=chain_sha,
        adoption_packet_sha256=first["packet_sha256"],adoption_approval_sha256=first["approval_sha256"],
        adoption_evidence_sha256=first["evidence_sha256"],
        selected_adoption_binding=binding,selected_adoption_binding_sha256=sha(canonical(binding)),
        evaluated_at=first["trust"]["evaluated_at"],historical_chain=historical,
        supplied_chain_duplicates_absent=True,stages=stages,chain_pins=dict(p),
        external_pins={str(i):dict(external_pins[i]) for i in range(step+1)},
        source_sha256=src,**{k:False for k in FALSE_FLAGS})


def read_bundle(path,pin,n,step,p):
    data=raw.raw_file(path,maximum=MAX_BUNDLE,expected=pin)
    bundle=raw.ls.strict_json(data)
    require(isinstance(bundle,dict) and set(bundle)=={"scope","attempt","step","chain_pins","stages"}
            and canonical(bundle)==data and bundle["scope"]==SCOPE and type(bundle["attempt"]) is int
            and type(bundle["step"]) is int and bundle["attempt"]==n and bundle["step"]==step
            and equal(bundle["chain_pins"],p),"trusted_chain_bundle_binding")
    rows=bundle["stages"]
    require(isinstance(rows,dict) and set(rows)=={str(i) for i in range(step+1)},"trusted_chain_bundle_stages")
    documents={};pins={}
    for i in range(step+1):
        row=rows[str(i)]
        require(isinstance(row,dict) and set(row)=={"documents","pins"} and
                isinstance(row["documents"],dict) and set(row["documents"])==EXTERNAL,
                "trusted_chain_bundle_schema")
        documents[i]={k:canonical(v) for k,v in row["documents"].items()}
        pins[i]=row["pins"]
    external_census(step,documents,pins)
    return documents,pins


def main(argv=None):
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    parser.add_argument("--attempt",type=int,required=True,action=chain.Once)
    parser.add_argument("--step",type=int,choices=(0,1,2),required=True,action=chain.Once)
    for k in sorted(chain.ALL_PINS):
        parser.add_argument("--"+k.replace("_","-"),action=chain.Once)
    parser.add_argument("--bundle",required=True,type=Path,action=chain.Once)
    parser.add_argument("--bundle-sha256",required=True,action=chain.Once)
    args=parser.parse_args(argv)
    try:
        p={k:getattr(args,k) for k in chain.ALL_PINS if getattr(args,k) is not None}
        chain.pins_ok(args.attempt,args.step,p)
        require(raw.hash_ok(args.bundle_sha256),"trusted_chain_bundle_pin")
        docs,pins=read_bundle(args.bundle.absolute(),args.bundle_sha256,args.attempt,args.step,p)
        out=verify(args.attempt,args.step,p,docs,pins)
        # Detect a replaced/withdrawn bundle as well as withdrawn stage docs.
        require(equal(read_bundle(args.bundle.absolute(),args.bundle_sha256,args.attempt,args.step,p)[1],pins),
                "trusted_chain_bundle_changed")
        code=0
    except (ValueError,OSError,KeyError,TypeError,AttributeError,OverflowError,RecursionError,sqlite3.Error) as exc:
        out=dict(scope=SCOPE,verified=False,consistent_with_supplied_evidence=False,operational=False,
                 mutation_authorized=False,error=type(exc).__name__)
        code=2
    print(json.dumps(out,sort_keys=True,ensure_ascii=True,allow_nan=False))
    return code


if __name__=="__main__":
    sys.exit(main())

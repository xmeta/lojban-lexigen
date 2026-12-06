"""CI-only public synthetic v2 mixed nonexact dismissal -> adoption -> lifecycle.

Real CI Rust test bridge for morphology/analyze/approve-multi; distinct public
product binary for import, pin rejection, edit/revoke, lookup/history/export.
Only temporary synthetic inputs. This tests the pure v2 decision, approval and
independent SQL/CLI validators, NOT operational R/Q receipts or host admission.
The fixture packet projections and fixture evidence digests are intentionally
not passed to any operational packet/host/verify_completed entrypoint.
"""
import argparse
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile
from unittest.mock import patch

import product_user_adoption_v2 as a
import product_user_lifecycle_v2 as l
import product_user_query_resolve_v2 as v
import product_user_query_dismissal_v2 as policy

raw=a.raw
require=a.require
equal=a.equal
canonical=a.u.canonical
sha=raw.sha
SCOPE="public synthetic v2 mixed nonexact chain; not an operational receipt"


def rejected(fn,label):
    try:
        fn()
    except ValueError:
        return
    raise ValueError(label)


def record(path,doc):
    return raw.write_new(path,canonical(doc))


def evidence(folder,name,**fields):
    # These are independent synthetic fixture records, not R/Q receipts.
    return record(folder/(name+".json"),dict(scope=SCOPE,stage=name,**fields))


def readonly(db):
    return db.as_uri()+"?mode=ro&immutable=1"


def assert_pins(pins):
    require(all(a.db_hash(path)==pin for path,pin in pins.items()),"immutable_fixture_snapshot")


def run(binary,harness,folder):
    require(len(l.sources())==28,"fixed_v2_source_map")
    g=folder/"gismu.txt";rf=folder/"rafsi.txt";base=folder/"base.sqlite"
    morph=(raw.write_new(g,b"melbi\nnanmu\nnamcu"),raw.write_new(rf,b"mel melbi\nnau nanmu\nna'u namcu"))
    # Exact query matches neither word nor entire gloss. Two existing senses
    # deliberately share the FTS term, and explicit hints select both roots.
    rows=[dict(source_id="fixture",sense_id=sid,word=word,language="ja",kind="gismu",gloss=gloss)
          for sid,word,gloss in (("m","melbi","zzmixfixture beautiful"),
                                  ("m2","melbi","zzmixfixture pretty"),
                                  ("n","nanmu","man"))]
    rp=folder/"rows.json";mp=folder/"manifest.json"
    rows_pin=raw.write_new(rp,raw.wire(rows))
    raw.write_new(mp,raw.wire(dict(schema_version=1,sha256=rows_pin,row_count=len(rows),source_id="fixture",
        language="ja",canonical_url="https://example.invalid/fixture",revision="synthetic-v2",
        license_status="local_use_permitted")))
    calls={"actual_cli":0,"test_only_rust_bridge":0}
    def call(*args,fixture=False,ok=True):
        argv=list(map(str,args))
        env=dict(os.environ)
        env.pop("LEXIGEN_PUBLIC_FIXTURE_ARGS",None)
        if fixture:
            require(argv[0] in ("analyze","decompose-multi","approve-multi"),"fixture_operation")
            calls["test_only_rust_bridge"]+=1
            env["LEXIGEN_PUBLIC_FIXTURE_ARGS"]=raw.wire(argv).decode("utf-8")
            cmd=[str(harness),"--exact","public_fixture_bridge","--nocapture"]
        else:
            calls["actual_cli"]+=1
            cmd=[str(binary),*argv]
        proc=subprocess.run(cmd,cwd=folder,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
        require(len(proc.stdout)<=2**20 and len(proc.stderr)<=2**20,"fixture_stream_bound")
        if fixture:
            require(proc.returncode==0 and not proc.stderr,"bridge_exit")
            prefix=b"PUBLIC_FIXTURE_RESPONSE "
            lines=[x[len(prefix):] for x in proc.stdout.splitlines() if x.startswith(prefix)]
            require(len(lines)==1,"bridge_response")
            envelope=raw.ls.strict_json(lines[0])
            require(set(envelope)=={"ok","value"} and envelope["ok"] is ok,"bridge_status:"+argv[0])
            # Same deterministic value encoding for independently captured
            # reviewed/fresh bridge results. Not a production stdout receipt.
            data=raw.wire(envelope["value"])
        else:
            require(proc.returncode==(0 if ok else 1) and not (proc.stderr if ok else proc.stdout),
                    "actual_cli_exit:"+argv[0])
            data=proc.stdout if ok else proc.stderr
        value=raw.ls.strict_json(data)
        if not ok:require(isinstance(value,dict) and isinstance(value.get("error"),str),"error_envelope")
        return data,value

    require(call("import",base,mp,rp)[1]["imported"]==len(rows),"fixture_import")
    bp=a.db_hash(base);sealed={base:bp}
    spec=v.v1.request(dict(query="zzmixfixture",hints=["melbi","nanmu"],retrieval="lexical",
                           index_sha256=None,embedding_sha256=None))
    args=("analyze",readonly(base),g,rf,spec["query"])
    hints=spec["hints"]
    require(call(*args,"--baseline",*hints,ok=False)[1]["error"]=="dictionary hash mismatch",
            "production_analyze_pin_refusal")
    reviewed,old=call(*args,"--baseline",*hints,fixture=True)
    fresh,baseline=call(*args,"--baseline",*hints,fixture=True)
    v.v1.baseline_value(old,spec);v.v1.baseline_value(baseline,spec)
    require(reviewed==fresh,"fresh_bridge_baseline")
    req=baseline["request"];existing=baseline["result"]["existing_candidates"]
    require({r["row"]["sense_id"] for r in req["existing"]}=={"m","m2"} and len(req["existing"])==2,
            "nonexact_fixture_census")
    ids=[next(r["id"] for r in req["roots"] if r["row"]["word"]==word) for word in ("melbi","nanmu")]
    dismissed=[r["id"] for r in req["existing"]]
    request_pin=evidence(folder,"request",request=spec,base_db_sha256=bp,morphology_sha256=list(morph))
    baseline_pin=evidence(folder,"baseline",request_sha256=request_pin,reviewed_sha256=sha(reviewed),
                          request_identity=req,base_db_sha256=bp)
    selection=dict(scope=policy.SCOPE,request_sha256=request_pin,baseline_evidence_sha256=baseline_pin,
        baseline_request_sha256=baseline["request_sha256"],baseline_stdout_sha256=sha(reviewed),
        mode="compose",dismissed_existing_ids=dismissed,ids=ids,relation="modifier_of_head",
        definition="zzv2oldfixture")
    sp=record(folder/"selection.json",selection)
    def prepare(data,pin,old_bytes=reviewed,fresh_bytes=fresh):
        return policy.prepare(data,reviewed_baseline_raw=old_bytes,fresh_baseline_raw=fresh_bytes,
                              request_sha256=request_pin,baseline_evidence_sha256=baseline_pin,selection_sha256=pin)
    draft=prepare(raw.raw_file(folder/"selection.json",expected=sp),sp)
    require(draft["approval_status"]=="unapproved" and draft["adoption_eligible"] is False
            and draft["auto_published"] is False and equal(draft["dismissed_existing_ids"],dismissed),
            "dismissal_not_approval")
    for bad in (dict(selection,dismissed_existing_ids=dismissed[:-1]),
                dict(selection,dismissed_existing_ids=[dismissed[0]]*2),
                dict(selection,baseline_request_sha256="0"*64)):
        data=canonical(bad)
        rejected(lambda:prepare(data,sha(data)),"bad_dismissal_accepted")
    rejected(lambda:prepare(canonical(selection),sp,fresh_bytes=fresh+b" "),"changed_baseline_accepted")
    # Exact-word baseline must remain ineligible even with a full explicit
    # dismissal. Obtain it from Rust, rather than fabricating the envelope.
    exact_raw,exact=call("analyze",readonly(base),g,rf,"melbi","--baseline",*hints,fixture=True)
    exact_sel=dict(selection,baseline_request_sha256=exact["request_sha256"],
                   baseline_stdout_sha256=sha(exact_raw),
                   dismissed_existing_ids=[r["id"] for r in exact["request"]["existing"]],
                   ids=[next(r["id"] for r in exact["request"]["roots"] if r["row"]["word"]==word)
                        for word in ("melbi","nanmu")])
    data=canonical(exact_sel)
    rejected(lambda:prepare(data,sha(data),exact_raw,exact_raw),"exact_dismissal_accepted")

    dp=folder/"decision.json"
    decision_pin=record(dp,draft["decision"])
    replay,result=call(*args,dp,*hints,fixture=True)
    v.resolved_value(result,spec,baseline,draft["decision"],morph)
    rr=result["result"]
    require(rr["outcome"]=="ambiguous" and rr["approval_status"]=="unapproved"
            and equal(rr["existing_candidates"],existing) and rr["new_candidates"],"mixed_nonexact_result")
    rejected(lambda:v.resolved_value(dict(result,result=dict(rr,existing_candidates=[])),
                spec,baseline,draft["decision"],morph),"missing_replay_evidence_accepted")
    candidate=next(c for c in rr["new_candidates"] if c["word"]=="melnau")
    require(candidate["components"]==["melbi","nanmu"],"selected_compose_candidate")
    assert_pins(sealed)
    # Scope-limited projection of a reviewed test result for the v2 pure
    # approval validator. Never create a fake operational resolve receipt.
    resolve_pin=evidence(folder,"resolve",baseline_sha256=sha(fresh),selection_sha256=sp,
                         decision_sha256=decision_pin,replay_sha256=sha(replay),
                         dismissed_existing_ids=dismissed,existing_candidates=existing)
    pkt=dict(scope=a.SCOPE,attempt=1,pins={"resolve_evidence_sha256":resolve_pin},
        base_db_sha256=bp,request=spec,baseline_sha256=sha(fresh),replay_sha256=sha(replay),
        decision_sha256=decision_pin,candidates=rr["new_candidates"],dismissed_existing_ids=dismissed,
        existing_candidates=existing,approval_status="unapproved")
    packet_path=folder/"adoption-packet-projection.json";pp=record(packet_path,pkt)
    approval=dict(scope=a.SCOPE,packet_sha256=pp,resolve_evidence_sha256=resolve_pin,base_db_sha256=bp,
        candidate=candidate,definition=selection["definition"],sense_id="public-v2-nonexact",confirm_local_adoption=True)
    ap_path=folder/"adoption-approval.json";ap_pin=record(ap_path,approval)
    def review():
        return a.validate_approval(a.read_canonical(ap_path,ap_pin),a.read_canonical(packet_path,pp),pp)
    review()
    for bad in (dict(approval,scope=a.x.SCOPE),dict(approval,resolve_evidence_sha256="0"*64),
                dict(approval,confirm_local_adoption=False),dict(approval,candidate=dict(candidate,score=candidate["score"]+1))):
        rejected(lambda:a.validate_approval(bad,pkt,pp),"bad_v2_approval_accepted")

    adopted=folder/"adopted.sqlite"
    a.x.u.ck.copy_checkpoint(base,adopted,bp)
    mutate=("approve-multi",adopted,g,rf,candidate["word"],approval["definition"],approval["sense_id"],*candidate["components"])
    require(call(*mutate,"--approve",ok=False)[1]["error"]=="dictionary hash mismatch","production_approval_pin_refusal")
    call(*mutate,fixture=True,ok=False)
    require(a.db_hash(adopted)==bp,"approval_refusal_mutation")
    # Only the synthetic morphology hashes are overridden in this Python
    # test process; no Rust production pin or source file is altered.
    with patch.dict(raw.old.PINS,{a.x.G:morph[0],a.x.R:morph[1]}):
        aa=("analyze",readonly(adopted),g,rf,spec["query"])
        braw,again=call(*aa,"--baseline",*hints,fixture=True)
        rraw,resolved=call(*aa,dp,*hints,fixture=True)
        v.v1.baseline_value(again,spec)
        require(equal(v.resolved_value(resolved,spec,again,draft["decision"],morph),result),"fresh_replay_parity")
        a.check_cli("baseline",braw,pkt,approval)
        a.check_cli("replay",rraw,pkt,approval)
        dec,_=call("decompose-multi",g,rf,candidate["word"],fixture=True)
        a.check_cli("decompose",dec,pkt,approval)
        require(a.db_hash(adopted)==bp and raw.sha(raw.raw_file(dp))==decision_pin,"pre_mutation_binding")
        review()
        approved,_=call(*mutate,"--approve",fixture=True)
        a.check_cli("approve",approved,pkt,approval)
        z=a.state(base,adopted,approval)
        sealed[adopted]=a.db_hash(adopted)
        word=candidate["word"];sid=approval["sense_id"]
        def readings(db):
            uri=readonly(db)
            return (call("lookup",uri,word)[0],call("history",uri,sid)[0],
                    call("export-approved",uri,"--local-export")[0])
        for stage,data in zip(("lookup","history","export"),readings(adopted)):
            a.check_cli(stage,data,pkt,approval,z)
        assert_pins(sealed)
        adoption_pin=evidence(folder,"adoption",packet_sha256=pp,approval_sha256=ap_pin,
                              db_sha256=sealed[adopted],dismissed_existing_ids=dismissed,existing_candidates=existing)
        # A complete lineage of fixture digests, not an operational admission.
        # Only the pure lifecycle approval and independent SQL/CLI validators
        # are called; never route a fixture into the operational runner.
        pins={"adoption_packet_sha256":pp,"adoption_approval_sha256":ap_pin,
              "adoption_evidence_sha256":adoption_pin,"resolve_evidence_sha256":resolve_pin}
        current=z["revision"];prefix=[current];ident=z["row_id"];prior=adopted
        prior_approval=None
        for step,operation in ((1,"edit"),(2,"revoke")):
            pin=sealed[prior]
            require(l.current_state(prior,current,prefix)==ident,"live_predecessor")
            new="zzv2newfixture" if operation=="edit" else None
            life=dict(scope=l.SCOPE,attempt=1,step=step,pins=dict(pins),base_db_sha256=pin,
                operation=operation,new_definition=new,current=current,history_prefix=list(prefix),row_id=ident,
                dismissed_existing_ids=dismissed,existing_candidates=existing)
            l.validate_prefix(life)
            lp_path=folder/("lifecycle-packet-projection-"+str(step)+".json");lpp=record(lp_path,life)
            lap=l.approval_fields(life,lpp)
            la_path=folder/("lifecycle-approval-"+str(step)+".json");lap_pin=record(la_path,lap)
            for bad in (dict(lap,dismissed_existing_ids=[]),dict(lap,existing_candidates=[]),
                        dict(lap,prior_evidence_sha256="0"*64),dict(lap,scope=l.legacy.SCOPE)):
                rejected(lambda:l.validate_approval(bad,life,lpp),"bad_lifecycle_approval_accepted")
            if prior_approval is not None:
                rejected(lambda:l.validate_approval(prior_approval,life,lpp),"stale_lifecycle_approval_accepted")
            target=folder/("lifecycle-"+str(step)+".sqlite")
            a.x.u.ck.copy_checkpoint(prior,target,pin)
            if operation=="edit":
                call("edit-approved",target,sid,"0",new,"--approve",ok=False)
                command=("edit-approved",target,sid,str(current["revision"]),new,"--approve")
            else:
                call("revoke-approved",target,sid,"1","--revoke",ok=False)
                command=("revoke-approved",target,sid,str(current["revision"]),"--revoke")
            require(a.db_hash(target)==pin,"stale_mutation_changed_db")
            l.validate_approval(a.read_canonical(la_path,lap_pin),a.read_canonical(lp_path,lpp),lpp)
            assert_pins(sealed)
            mutation,_=call(*command)
            z=l.state(prior,target,life)
            sealed[target]=a.db_hash(target)
            for stage,data in zip(l.STAGES,(mutation,*readings(target))):
                l.check_cli(stage,data,life,z)
            require(equal(z["history"],prefix+[l.next_revision(life)]),"history_prefix_preserved")
            assert_pins(sealed)
            e=evidence(folder,"lifecycle-"+str(step),packet_sha256=lpp,approval_sha256=lap_pin,
                       db_sha256=sealed[target],dismissed_existing_ids=dismissed,existing_candidates=existing)
            pins.update(prior_lifecycle_packet_sha256=lpp,prior_lifecycle_approval_sha256=lap_pin,
                        prior_lifecycle_evidence_sha256=e)
            prior_approval=lap;prefix=z["history"];current=prefix[-1];prior=target
        require([rev["action"] for rev in prefix]==["approved","edited","revoked"]
                and all(equal(rev["evidence"],prefix[0]["evidence"]) for rev in prefix)
                and not any(row["sense_id"]==sid and row["source_id"]=="approved" for row in z["lookup"]["candidates"])
                and not z["exports"],"final_revoked_state")
    assert_pins(sealed)
    print(raw.wire(dict(scope=SCOPE,**calls,full_dismissal_verified=True,history_revisions=[1,2,3],
        immutable_snapshots=len(sealed),actual_cli_lookup_history_export_verified=True,
        fixture_morphology_only=True,production_morphology_success=False,operational_receipt_verified=False,
        real_q_elf_executed=False,auto_published=False,model_inference=False,formal_quality_gate=False,
        formal_performance_gate=False)).decode("utf-8"))


def valid_ci_harness(debug, harness):
    """Accept only the standard Cargo layout or observed runner build layout."""
    try:
        parts=harness.relative_to(debug).parts
    except ValueError:
        return False
    if len(parts)==2 and parts[0]=="deps":
        return re.fullmatch(r"product_public_fixture-[0-9a-f]{16}",parts[1]) is not None
    if len(parts)==5 and parts[:2]==("build","lexigen") and parts[3]=="out":
        h=parts[2]
        return re.fullmatch(r"[0-9a-f]{16}",h) is not None and parts[4]=="product_public_fixture-"+h
    return False


def namespace_self_test():
    debug=PurePosixPath("/fixture/target/debug")
    h="95065b6a2ffb9f0e"
    for path in (debug/"deps"/("product_public_fixture-"+h),
                 debug/"build"/"lexigen"/h/"out"/("product_public_fixture-"+h)):
        require(valid_ci_harness(debug,path),"valid fixture layout rejected")
    for path in (debug/"deps"/("lexigen-"+h),debug/"deps"/"product_public_fixture-other",
                 debug/"build"/"other"/h/"out"/("product_public_fixture-"+h),
                 debug/"build"/"lexigen"/h/"out"/("product_public_fixture-"+"a"*16),
                 debug.parent/"release"/"deps"/("product_public_fixture-"+h),
                 PurePosixPath("/operational/Q/product_public_fixture-"+h)):
        require(not valid_ci_harness(debug,path),"invalid fixture layout accepted")
    return {"valid_layouts":2,"invalid_layouts":6}


def main():
    p=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    p.add_argument("--binary",type=Path)
    p.add_argument("--fixture-harness",type=Path)
    p.add_argument("--self-test",action="store_true")
    args=p.parse_args()
    checks=namespace_self_test()
    if args.self_test:
        require(args.binary is None and args.fixture_harness is None,"self-test accepts no executable")
        print(raw.wire(checks).decode("utf-8"));return
    require(args.binary is not None and args.fixture_harness is not None,"both CI executables required")
    binary=args.binary.resolve(strict=True);harness=args.fixture_harness.resolve(strict=True)
    require(sys.platform=="linux" and binary.is_file() and harness.is_file() and binary!=harness
            and os.access(binary,os.X_OK) and os.access(harness,os.X_OK),"explicit_distinct_ci_executables")
    # Reject accidental use of the operational Q executable or arbitrary
    # executables outside the same CI-built target/debug tree.
    expected=(a.ROOT/"target/debug/lexigen").resolve()
    require(binary==expected and valid_ci_harness(expected.parent,harness),
            "ci_executable_namespace: "+str(binary)+" / "+str(harness))
    with tempfile.TemporaryDirectory(prefix="lexigen-public-v2-chain-") as tmp:
        run(binary,harness,Path(tmp).resolve())


if __name__=="__main__":
    main()

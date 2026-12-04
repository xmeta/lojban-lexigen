"""Public synthetic inputs, real CI-supplied lexigen CLI; no model or private data."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import tempfile
from contextlib import closing

import local_semantic as ls
import sqlite_vectors as sv
import product_workflow_checkpoints as cp
import product_native_user_lifecycle as lifecycle
import product_user_query as uq
import product_user_query_adoption as uqad
import product_user_query_lifecycle as uql


def require(ok,label):
    if not ok:
        raise ValueError(label)


def raw(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path,value):
    path.write_bytes(raw(value))
    return path


def artifact(texts):
    unit=[1.0]+[0.0]*383
    return dict(model="a8m",model_revision="c721113d59a1d91b447450324f51c4b3332c924a",
        model_sha256="96d8cc6199e96357b21b2fb12f6d7ffd2d4abc7b182fe94b5468fbd6dc819af7",
        tokenizer_sha256="8bd47075711f75a143d1b78e01a41cc65c1c591b00d3cfeffc23db07adce1392",
        input_template="identity (no prefix)",pooling="attention-mask mean then L2 normalization",
        dimensions=384,max_length=512,batch_size=1,intra_op_threads=2,inter_op_threads=1,
        runtime=dict(providers=["CPUExecutionProvider"],onnxruntime="fixture",numpy="fixture",
                     tokenizers="fixture",python="fixture"),
        ordered_text_sha256=sha(raw(texts)),sample_count=len(texts),vectors=[unit for _ in texts])


def fixture_index(db,path,emb):
    # Public schema/validation/hash primitives, not sv.build(): that API
    # invokes the real encoder and resource sampler, prohibited here.
    with closing(sv.open_read(db)) as src,closing(sqlite3.connect(path)) as dst:
        rows=[dict(zip(sv.COLUMNS,r)) for r in src.execute(sv.ROWS_SQL)]
        require(emb["sample_count"]==len(rows)==len(emb["vectors"]) and
                emb["ordered_text_sha256"]==sha(raw([r["gloss"] for r in rows])),"fixture_index_inputs")
        dst.executescript(sv.SCHEMA)
        h=hashlib.sha256()
        for row,vec in zip(rows,emb["vectors"]):
            blob=struct.pack("<384f",*vec);sv.check_vector(blob)
            record=(row["source_id"],row["sense_id"],sv.sha(sv.canonical(row)),
                    sv.sha(row["gloss"].encode()),sv.sha(blob),blob)
            sv.frame(h,record[:-1]);dst.execute("INSERT INTO vectors VALUES(?,?,?,?,?,?)",record)
        profile={k:v for k,v in emb.items() if k not in ("sample_count","vectors","ordered_text_sha256")}
        meta=dict(schema_version=1,profile=profile,row_count=len(rows),corpus_sha256=sv.sha(sv.canonical(rows)),
                  provenance_sha256=sv.provenance(src),index_sha256=h.hexdigest())
        dst.execute("INSERT INTO metadata VALUES(1,?)",(sv.canonical(meta).decode(),));dst.commit()
        require(sv.validate_old(dst)==meta,"fixture_index_integrity")
    return path


def state(db):
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
        require(c.execute("PRAGMA quick_check").fetchall()==[("ok",)],"integrity")
        return {table:c.execute("SELECT * FROM "+table+" ORDER BY "+order).fetchall()
                for table,order in (("senses","id"),("snapshots","sha256"),
                ("snapshot_senses","sha256,sense_row"),("approval_evidence","sense_row"),
                ("approval_history","sense_id,revision"),("search_fts","rowid"))} | {
                "fts":c.execute("SELECT rowid,tokens FROM search_fts ORDER BY rowid").fetchall()}


def unchanged_base(before,after):
    for k in ("senses","snapshots","snapshot_senses","fts"):
        require(before[k]==after[k],"base_changed:"+k)


def status(v,expected):
    require(v["result"]["model_status"]==expected,"model_status:"+expected)
    require(all(v["result"][k]=="unknown" for k in ("semantic_status","syntax_status","place_status"))
            and v["result"]["approval_status"]=="unapproved","untrusted_certification")
    ls.validate_worker_request(v)


def run(binary,folder,harness):
    db=folder/"dict.sqlite";g=folder/"gismu.txt";rf=folder/"rafsi.txt"
    g.write_bytes(b"melbi\nnanmu\nnamcu");rf.write_bytes(b"mel melbi\nnau nanmu\nna'u namcu")
    rows=[dict(source_id="fixture",sense_id=k,word=w,language="ja",kind="gismu",gloss=d)
          for k,w,d in (("m","melbi","x1 美しい beautiful to x2 shared"),("m2","melbi","x1 きれい pretty shared"),("n","nanmu","x1 男性 man contextonly"))]
    rp=save(folder/"rows.json",rows)
    manifest=dict(schema_version=1,sha256=sha(rp.read_bytes()),row_count=len(rows),source_id="fixture",
                  language="ja",canonical_url="https://example.invalid/fixture",revision="synthetic-1",
                  license_status="local_use_permitted")
    mp=save(folder/"manifest.json",manifest)
    calls=0
    fixture_calls=0
    def call(*args,ok=True,production=False):
        nonlocal calls,fixture_calls
        if not production and args[0] in ("analyze","analyze-index","compose-multi","decompose-multi","approve-multi"):
            fixture_calls+=1
            env=dict(os.environ,LEXIGEN_PUBLIC_FIXTURE_ARGS=raw(list(map(str,args))).decode())
            p=subprocess.run([str(harness),"--exact","public_fixture_bridge","--nocapture"],cwd=folder,
                             env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
            require(p.returncode==0 and not p.stderr and len(p.stdout)<=2**20,"fixture_harness_exit")
            prefix=b"PUBLIC_FIXTURE_RESPONSE "
            lines=[line[len(prefix):] for line in p.stdout.splitlines() if line.startswith(prefix)]
            require(len(lines)==1,"fixture_harness_response")
            result=ls.strict_json(lines[0])
            require(set(result)=={"ok","value"} and result["ok"] is ok,"fixture_harness_status:"+args[0])
            return result["value"]
        calls+=1
        p=subprocess.run([str(binary),*map(str,args)],cwd=folder,stdin=subprocess.DEVNULL,
                         capture_output=True,timeout=10)
        require(len(p.stdout)<=2**20 and len(p.stderr)<=2**20,"output_bound")
        require(p.returncode==(0 if ok else 1),"exit:"+str(args[0]))
        require(not (p.stderr if ok else p.stdout),"unexpected_stream")
        v=ls.strict_json(p.stdout if ok else p.stderr)
        if not ok:require(isinstance(v,dict) and isinstance(v.get("error"),str),"error_envelope")
        return v
    def reject(*args):
        before=state(db)
        call(*args,ok=False)
        require(state(db)==before,"rejected_mutation")
    def lookup(q,expected=None):
        v=call("lookup",db,q)
        require(v["query"]==q and v["semantic_status"]=="unknown" and v["retrieval"]=="lexical_only","lookup_contract")
        if expected is None:
            require(v["candidates"]==[] and v["outcome"]=="abstain","unexpected_hit")
        else:
            require(v["candidates"][0]["word"]==expected and v["outcome"]=="ambiguous","lookup_word")
        return v
    require(call("import",db,mp,rp)["imported"]==len(rows),"import_count")
    base=state(db)
    require(len(base["senses"])==len(rows) and len(base["snapshots"])==1 and len(base["snapshot_senses"])==len(rows)
            and len(base["fts"])==len(rows) and not base["approval_history"] and not base["approval_evidence"],"initial_db")
    reference=folder/"base.sqlite"
    cp.copy_checkpoint(db,reference,sha(db.read_bytes()))
    copies=[]
    def checkpoint(name):
        path=folder/(name+".sqlite")
        cp.copy_checkpoint(db,path,sha(db.read_bytes()));copies.append(path)
    checkpoint("initial")
    v=lookup("beautiful","melbi")
    require(v["provenance"][0]["manifests"] and v["provenance"][0]["approval"] is None,"import_provenance")
    jp=lookup("美しい","melbi")
    require(jp["candidates"][0]["sense_id"]=="m","japanese_sense")
    # Actual Q resident protocol, not a formal latency test.
    queries=[("美しい",jp),("beautiful",v),("美しい",jp)]
    payload=b"".join(raw(dict(id=i,query=q))+b"\n" for i,(q,_) in enumerate(queries,1))
    proc=subprocess.run([str(binary),"lookup-resident",str(db)],cwd=folder,input=payload,capture_output=True,timeout=10)
    calls+=1
    require(proc.returncode==0 and not proc.stderr and len(proc.stdout)<=2**20,"resident_process")
    frames=[ls.strict_json(line) for line in proc.stdout.splitlines()]
    require(frames==[dict(id=i,result=result) for i,(_,result) in enumerate(queries,1)],"resident_full_parity")
    lookup("zzsyntheticunmatched")
    context=call("context-candidates",db,"shared","pretty")
    require(context["outcome"]=="ambiguous" and context["selected_existing"]==[] and
            context["semantic_status"]=="unknown" and context["approval_status"]=="unapproved" and
            [x["row"]["sense_id"] for x in context["candidates"]]==["m2","m"],"context_overlap")
    hard=call("context-candidates",db,"shared","contextonly")
    require({x["row"]["sense_id"] for x in hard["candidates"]}=={"m","m2"} and
            all(x["context_rank"] is None for x in hard["candidates"]),"context_only_negative")
    reject("context-candidates",db,"shared","")
    # Actual product must reject non-pinned public synthetic G/R files.
    # The test-only Rust fixture below never substitutes the production pin.
    for cmd in (["analyze",db,g,rf,"beautiful","--baseline"],
                ["compose-multi",db,g,rf,"zzsyntheticunmatched","melbi","nanmu"],
                ["decompose-multi",g,rf,"melnau"],
                ["approve-multi",db,g,rf,"melnau","synthetic","pin-reject","melbi","nanmu","--approve"]):
        require(call(*cmd,ok=False,production=True)["error"]=="dictionary hash mismatch","production_pin_rejection")
    require(state(db)==base,"pin_rejection_mutation")
    args=["analyze",db,g,rf,"beautiful"]
    fresh=call(*args,"--baseline");status(fresh,"not_requested")
    missing=call(*args,folder/"missing.json");status(missing,"missing_invalid_or_stale_decision")
    require(missing["request_sha256"]==fresh["request_sha256"] and missing["result"]["existing_candidates"]==fresh["result"]["existing_candidates"],"fallback_parity")
    selected=next(x["id"] for x in fresh["request"]["existing"] if x["row"]["word"]=="melbi")
    selection=dict(decision="existing",existing_ids=[selected],component_ids=[],relation="",definition="",
                   places=[],examples=[],uncertainty="unknown")
    decision=dict(request_sha256=fresh["request_sha256"],selection=selection)
    dp=save(folder/"decision.json",decision)
    resolved=call(*args,dp);status(resolved,"untrusted_decision_validated")
    require(resolved["result"]["outcome"]=="existing_candidate" and
            resolved["result"]["selected_existing"][0]["candidate_id"]==selected,"valid_selection")
    jargs=["analyze",db,g,rf,"美しい"]
    jreq=call(*jargs,"--baseline");status(jreq,"not_requested")
    jid=next(x["id"] for x in jreq["request"]["existing"] if x["row"]["sense_id"]=="m")
    jselection=dict(selection,existing_ids=[jid],places=[dict(index=1,role="美しさの主体",component_id=jid,component_place=1)],examples=["da melbi"])
    jdecision=dict(request_sha256=jreq["request_sha256"],selection=jselection)
    jresolved=call(*jargs,save(folder/"jp-decision.json",jdecision));status(jresolved,"untrusted_decision_validated")
    detail=jresolved["result"]["grounded_detail_drafts"][0]
    require(detail["word"]=="melbi" and len(detail["place_hypotheses"])==2 and detail["example_templates"]==["da melbi","da melbi de"] and
            detail["example_status"]=="unverified_template" and all(detail[k]=="unknown" for k in ("semantic_status","syntax_status","place_status")),"grounded_detail")
    place=jresolved["result"]["proposed_place_evidence"][0]
    require(place["marker_mentioned"] is True and place["status"]=="unverified_role_mapping" and place["sense_id"]=="m","place_evidence")
    bad_place=copy.deepcopy(jdecision);bad_place["selection"]["places"][0]["component_id"]="s999"
    status(call(*jargs,save(folder/"jp-bad-place.json",bad_place)),"invalid_decision")
    bad=copy.deepcopy(decision);bad["selection"]["existing_ids"]=["s999"]
    invalid=call(*args,save(folder/"invalid.json",bad));status(invalid,"invalid_decision")
    require(not invalid["result"].get("selected_existing") and not invalid["result"]["new_candidates"],"invalid_selection")
    bad["request_sha256"]="0"*64
    status(call(*args,save(folder/"stale.json",bad)),"missing_invalid_or_stale_decision")
    require(state(db)==base,"analysis_mutation")

    # Explicit synthetic vectors, no embedding runtime. Use actual CLI's
    # ordered index-input, then its build-index and hybrid contracts.
    texts=call("index-input",db)
    require(len(texts)==len(rows) and set(texts)=={x["gloss"] for x in rows},"index_texts")
    ep=save(folder/"embeddings.json",artifact(texts))
    idx=save(folder/"index.json",call("build-index",db,ep))
    qe=save(folder/"query.json",artifact(["beautiful"]))
    hybrid=call("hybrid",db,"beautiful",idx,qe)
    require(hybrid["outcome"]=="ambiguous" and any(x["row"]["word"]=="melbi" for x in hybrid["candidates"]),"hybrid")
    reject("hybrid",db,"different query",idx,qe)
    si=fixture_index(db,folder/"index.vectors.sqlite",artifact(texts))
    require(call("analyze-index",db,g,rf,"beautiful",si,qe,"--baseline",ok=False,production=True)["error"]==
            "dictionary hash mismatch","production_index_pin_rejection")
    ranked=call("hybrid-sqlite",db,"beautiful",si,qe)
    require(ranked["retrieval"]=="sqlite_fp32_rrf" and ranked["outcome"]=="ambiguous" and
            {x["row"]["sense_id"] for x in ranked["candidates"]}=={"m","m2","n"},"sqlite_hybrid")
    ia=["analyze-index",db,g,rf,"beautiful",si,qe]
    baseline=call(*ia,"--baseline");status(baseline,"not_requested")
    require(baseline["index_status"]=="validated_index" and baseline["request"]["retrieval"]=="hybrid","indexed_request")
    selected=next(x["id"] for x in baseline["request"]["existing"] if x["row"]["sense_id"]=="m")
    good=dict(request_sha256=baseline["request_sha256"],selection=dict(selection,existing_ids=[selected]))
    match=call(*ia,save(folder/"indexed-good.json",good));status(match,"untrusted_decision_validated")
    require(match["index_status"]=="validated_index" and match["request_sha256"]==baseline["request_sha256"]
            and match["result"]["selected_existing"][0]["candidate_id"]==selected,"indexed_match")
    bad=copy.deepcopy(good);bad["selection"]["existing_ids"]=["s999"]
    refused=call(*ia,save(folder/"indexed-bad.json",bad));status(refused,"invalid_decision")
    require(refused["index_status"]=="validated_index" and not refused["result"].get("selected_existing")
            and not refused["result"]["new_candidates"],"indexed_invalid")
    bad["request_sha256"]="0"*64
    stale=call(*ia,save(folder/"indexed-stale.json",bad));status(stale,"missing_invalid_or_stale_decision")
    require(stale["index_status"]=="validated_index" and stale["request_sha256"]==baseline["request_sha256"],"indexed_stale")
    fallback=call("analyze-index",db,g,rf,"beautiful",folder/"missing-index.sqlite",qe,"--baseline")
    status(fallback,"not_requested")
    require(fallback["index_status"]=="index_unavailable_invalid_or_stale_lexical_fallback" and
            fallback["request_sha256"]==fresh["request_sha256"],"index_fallback")
    require(state(db)==base,"index_mutation")

    # User-directed entry uses fresh current-Q request IDs and independently
    # supplied selection, not the fixed previously exposed W query. These
    # analyzer calls use the test-only morphology bridge; production hash
    # refusal above is still mandatory.
    def user_spec(query,hints=None,index=None,embedding=None):
        return uq.request(dict(query=query,hints=hints or [],retrieval="hybrid" if index else "lexical",
            index_sha256=sha(index.read_bytes()) if index else None,
            embedding_sha256=sha(embedding.read_bytes()) if embedding else None))
    def user_selection(b,spec,mode,ids,relation="",definition=""):
        return dict(scope=uq.SCOPE,request_sha256="a"*64,baseline_evidence_sha256="b"*64,
            baseline_request_sha256=b["request_sha256"],mode=mode,ids=ids,relation=relation,definition=definition)
    def rejected(fn):
        try:fn()
        except ValueError:return
        raise ValueError("user_query_negative_accepted")
    morph=(sha(g.read_bytes()),sha(rf.read_bytes()))
    spec=user_spec("美しい",["男性"])
    user_args=["analyze",db,g,rf,spec["query"]]
    ub=uq.baseline_value(call(*user_args,"--baseline",*spec["hints"]),spec)
    ident=next(v["id"] for v in ub["request"]["existing"] if v["row"]["sense_id"]=="m")
    sd=user_selection(ub,spec,"existing",[ident])
    sel=uq.selection(sd,ub,"a"*64,"b"*64)
    ur=call(*user_args,save(folder/"user-existing.json",sel),*spec["hints"])
    uq.resolved_value(ur,spec,ub,sel,morph)
    rejected(lambda:uq.selection(dict(sd,baseline_evidence_sha256="0"*64),ub,"a"*64,"b"*64))
    rejected(lambda:uq.resolved_value(dict(ur,result=dict(ur["result"],approval_status="approved_local_only")),spec,ub,sel,morph))
    rejected(lambda:uq.selection(user_selection(ub,spec,"compose",["g0","g1"],"modifier_of_head","新語"),ub,"a"*64,"b"*64))
    spec=user_spec("zzsyntheticunmatched",["melbi","nanmu"])
    args_user=["analyze",db,g,rf,spec["query"]]
    ub=uq.baseline_value(call(*args_user,"--baseline",*spec["hints"]),spec)
    ids=[next(v["id"] for v in ub["request"]["roots"] if v["row"]["word"]==word) for word in ("melbi","nanmu")]
    sel=uq.selection(user_selection(ub,spec,"compose",ids,"modifier_of_head","美しい男性"),ub,"a"*64,"b"*64)
    ur=uq.resolved_value(call(*args_user,save(folder/"user-compose.json",sel),*spec["hints"]),spec,ub,sel,morph)
    require(ur["result"]["outcome"]=="proposed" and any(v["word"]=="melnau" for v in ur["result"]["new_candidates"]),"user_compose_result")
    for candidate in ur["result"]["new_candidates"]:
        require(call("decompose-multi",g,rf,candidate["word"])["candidates"],"user_inverse_decomposition")
    bad=copy.deepcopy(sel);bad["request_sha256"]="0"*64
    rejected(lambda:uq.resolved_value(call(*args_user,save(folder/"user-stale.json",bad),*spec["hints"]),spec,ub,sel,morph))
    # Connect the exact user-query compose response to a separately scoped
    # adoption packet, then actual CLI edit/revoke of exclusive copies.
    # The initial morphology still uses the test-only Rust bridge.
    from unittest.mock import patch
    bp=sha(db.read_bytes())
    p={k:sha(k.encode()) for k in uqad.PINS}
    braw=raw(ub);rraw=raw(ur);draw=uq.u.canonical(sel)
    accepted=dict(scope=uq.SCOPE,explicit_selection=True,fallback=False,approval=False,
        inputs=dict(request=spec,db_sha256=bp,gismu_sha256=morph[0],rafsi_sha256=morph[1],build=dict(elf_sha256="a"*64)),
        result=ur,baseline_sha256=sha(braw))
    pkt=uqad.make_packet(1,p,{"public_fixture":"a"*64},accepted,braw,rraw,draw)
    rejected(lambda:uqad.make_packet(1,p,{},dict(accepted,fallback=True),braw,rraw,draw))
    candidate=next(v for v in pkt["candidates"] if v["word"]=="melnau")
    pp=sha(uq.u.canonical(pkt))
    ap=dict(scope=uqad.SCOPE,packet_sha256=pp,base_db_sha256=bp,candidate=candidate,
        definition="zzuseroldfixture",sense_id="public-user-query",confirm_local_adoption=True)
    uqad.validate_approval(ap,pkt,pp)
    rejected(lambda:uqad.validate_approval(dict(ap,scope=uqad.x.SCOPE),pkt,pp))
    rejected(lambda:uqad.validate_approval(dict(ap,packet_sha256="0"*64),pkt,pp))
    db1=folder/"user-adopted.sqlite";cp.copy_checkpoint(db,db1,bp)
    args=["approve-multi",db1,g,rf,candidate["word"],ap["definition"],ap["sense_id"],*candidate["components"]]
    require(call(*args,"--approve",production=True,ok=False)["error"]=="dictionary hash mismatch","user_production_pin")
    call(*args,ok=False)
    require(sha(db1.read_bytes())==bp,"user_no_approval_mutation")
    with patch.dict(uq.raw.old.PINS,{uq.G:morph[0],uq.R:morph[1]}):
        fresh=call("analyze",db1,g,rf,spec["query"],"--baseline",*spec["hints"])
        resolved=call("analyze",db1,g,rf,spec["query"],folder/"user-compose.json",*spec["hints"])
        uqad.check_cli("baseline",raw(fresh),pkt,ap)
        uqad.check_cli("replay",raw(resolved),pkt,ap)
        uqad.check_cli("decompose",raw(call("decompose-multi",g,rf,candidate["word"])),pkt,ap)
        approved=call(*args,"--approve")
        uqad.check_cli("approve",raw(approved),pkt,ap)
        z=uqad.state(db,db1,ap)
        uri="file:"+db1.as_posix()+"?mode=ro&immutable=1"
        for stage,value in (("lookup",call("lookup",uri,candidate["word"])),("history",call("history",uri,ap["sense_id"])),("export",call("export-approved",uri,"--local-export"))):
            uqad.check_cli(stage,raw(value),pkt,ap,z)
        rejected(lambda:uqad.collision(db1,ap))
        current=z["revision"];prefix=[current];ident=z["row_id"]
        prior=db1
        for step,op in ((1,"edit"),(2,"revoke")):
            pin=sha(prior.read_bytes())
            lp={k:sha(k.encode()) for k in uql.pin_fields(step)}
            life=dict(scope=uql.SCOPE,attempt=1,step=step,pins=lp,base_db_sha256=pin,
                operation=op,new_definition="zzusernewfixture" if op=="edit" else None,current=current,history_prefix=prefix,row_id=ident)
            lpp=sha(uq.u.canonical(life));approval=uql.approval_fields(life,lpp)
            uql.validate_approval(approval,life,lpp)
            rejected(lambda:uql.validate_approval(dict(approval,scope=uql.legacy.SCOPE),life,lpp))
            if step==2:rejected(lambda:uql.validate_approval(prior_approval,life,lpp))
            target=folder/("user-lifecycle-"+str(step)+".sqlite");cp.copy_checkpoint(prior,target,pin)
            mutation=call("edit-approved",target,current["sense_id"],str(current["revision"]),life["new_definition"],"--approve") if op=="edit" else call("revoke-approved",target,current["sense_id"],str(current["revision"]),"--revoke")
            z=uql.state(prior,target,life)
            uri="file:"+target.as_posix()+"?mode=ro&immutable=1"
            for stage,value in zip(uql.STAGES,(mutation,call("lookup",uri,current["word"]),call("history",uri,current["sense_id"]),call("export-approved",uri,"--local-export"))):
                uql.check_cli(stage,raw(value),life,z)
            require(sha(prior.read_bytes())==pin,"user_prior_snapshot_changed")
            prior_approval=approval;current=uql.next_revision(life);prefix=z["history"];prior=target
        require([z["action"] for z in prefix]==["approved","edited","revoked"] and sha(db.read_bytes())==bp,"user_complete_lifecycle")

    spec=user_spec("beautiful",index=si,embedding=qe)
    ub=uq.baseline_value(baseline,spec)
    ids=[next(v["id"] for v in ub["request"]["existing"] if v["row"]["sense_id"]=="m")]
    sel=uq.selection(user_selection(ub,spec,"existing",ids),ub,"a"*64,"b"*64)
    uq.resolved_value(call(*ia,save(folder/"user-hybrid.json",sel)),spec,ub,sel,morph)
    fb=uq.baseline_value(fallback,spec)
    rejected(lambda:uq.selection(user_selection(fb,spec,"abstain",[]),fb,"a"*64,"b"*64))
    require(state(db)==base,"user_read_only")

    existing=call("compose-multi",db,g,rf,"美しい","melbi","nanmu")
    require(existing["outcome"]=="ambiguous" and existing["approval_status"]=="unapproved" and
            existing["candidates"][0]["word"]=="melbi" and "components" not in existing["candidates"][0],"existing_priority")
    composed=call("compose-multi",db,g,rf,"zzsyntheticunmatched","melbi","nanmu")
    require(composed["outcome"]=="proposed" and composed["approval_status"]=="unapproved" and
            any(x["word"]=="melnau" for x in composed["candidates"]),"compose")
    dec=call("decompose-multi",g,rf,"melnau")
    require(len(dec["candidates"])==1 and dec["candidates"][0]["components"]==["melbi","nanmu"],"decompose")
    require(call("decompose-multi",g,rf,"melyynau")["candidates"]==[],"invalid_morphology")
    for n in range(3,7):
        roots=["melbi"]*(n-1)+["nanmu"]
        multi=call("compose-multi",db,g,rf,"zzsyntheticunmatched",*roots)
        require(multi["outcome"]=="proposed" and multi["candidates"],"multi_compose")
        word=multi["candidates"][0]["word"]
        require(call("decompose-multi",g,rf,word)["candidates"][0]["components"]==roots,"multi_roundtrip")
    require(call("export-approved",db,"--local-export")["entries"]==[],"unapproved_export")
    rid="public-fixture";old="zzoldfixture";new="zznewfixture"
    a=["approve-multi",db,g,rf,"melnau",old,rid,"melbi","nanmu"]
    reject(*a)
    reject("approve-multi",db,g,rf,"melnau",old,rid,"melbi","namcu","--approve")
    approval=call(*a,"--approve")
    require(approval["approval_status"]=="approved_local_only" and approval["semantic_status"]=="unknown","approval")
    proof=approval["evidence"]
    require(proof["candidate"]["components"]==["melbi","nanmu"] and proof["candidate"]["rafsi"]==["mel","nau"]
            and proof["gismu_sha256"]==sha(g.read_bytes()) and proof["rafsi_sha256"]==sha(rf.read_bytes()),"morphology_proof")
    hit=lookup("melnau","melnau")
    require(hit["candidates"][0]["sense_id"]==rid and hit["candidates"][0]["gloss"]==old and
            hit["provenance"][0]["approval"]==proof,"exact_approval")
    approved_hit=hit
    lookup(old,"melnau")
    require(len(call("export-approved",db,"--local-export")["entries"])==1,"approved_export")
    require(len(state(db)["approval_history"])==1,"approved_history")
    checkpoint("approve")
    reject("edit-approved",db,rid,"0",new,"--approve")
    edit_receipt=call("edit-approved",db,rid,"1",new,"--approve")
    require(edit_receipt["revision"]==2,"edit")
    lookup(old);lookup(new,"melnau")
    hit=lookup("melnau","melnau")
    require(hit["candidates"][0]["gloss"]==new and hit["provenance"][0]["approval"]==proof,"edited_proof")
    edited_hit=hit
    edited_history=call("history",db,rid)
    edited_export=call("export-approved",db,"--local-export")
    checkpoint("edit")
    reject("revoke-approved",db,rid,"1","--revoke")
    revoke_receipt=call("revoke-approved",db,rid,"2","--revoke")
    require(revoke_receipt["revision"]==3,"revoke")
    revoked_hit=lookup("melnau");lookup(new)
    history=call("history",db,rid)["history"]
    require([(x["revision"],x["action"],x["definition"]) for x in history]==
        [(1,"approved",old),(2,"edited",new),(3,"revoked",new)] and
        all(x["evidence"]==proof for x in history),"history")
    reject(*a,"--approve")
    revoked_export=call("export-approved",db,"--local-export")
    require(revoked_export["entries"]==[],"final_export")
    final=state(db);unchanged_base(base,final)
    require(not final["approval_evidence"] and len(final["approval_history"])==3,"final_history")
    checkpoint("revoke")
    # Real CI binary edit/revoke outputs checked by the independent lifecycle
    # verifier. The initial approval is deliberately test-only morphology.
    pins_before=[sha(path.read_bytes()) for path in copies]
    with closing(sqlite3.connect(copies[1].as_uri()+"?mode=ro&immutable=1",uri=True)) as c:
        ident=c.execute("SELECT id FROM senses WHERE source_id='approved' AND sense_id=?",(rid,)).fetchone()[0]
    pkt1=dict(step=1,operation="edit",new_definition=new,current=history[0],history_prefix=history[:1],row_id=ident)
    pkt2=dict(step=2,operation="revoke",new_definition=None,current=history[1],history_prefix=history[:2],row_id=ident)
    for before,after,pkt,outputs in (
        (copies[1],copies[2],pkt1,(edit_receipt,edited_hit,edited_history,edited_export)),
        (copies[2],copies[3],pkt2,(revoke_receipt,revoked_hit,dict(history=history),revoked_export))):
        expected=lifecycle.state(before,after,pkt)
        for stage,value in zip(lifecycle.STAGES,outputs):
            lifecycle.check_cli(stage,raw(value),pkt,expected)
    require([sha(path.read_bytes()) for path in copies]==pins_before,"lifecycle_readonly")
    ctx=dict(rid=rid,word="melnau",definition=old,edited=new)
    for revision,path in enumerate(copies):
        pin=sha(path.read_bytes())
        cp.state(path,reference,ctx,history,revision)
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1",uri=True)) as conn:
            for term,expected in ((old,revision==1),(new,revision==2)):
                hits=conn.execute("SELECT rowid FROM search_fts WHERE search_fts MATCH ?",(term,)).fetchall()
                require(len(hits)==int(expected),"checkpoint_fts_match")
        require(sha(path.read_bytes())==pin,"checkpoint_changed")
    cp.proof_binding(dict(ctx,roots=["melbi","nanmu"]),history,composed,dec,approval,
                     [approved_hit,edited_hit],
                     (sha(g.read_bytes()),sha(rf.read_bytes())))
    require(state(reference)==base,"reference_changed")
    print(json.dumps(dict(scope="public synthetic input; actual CI CLI plus separately labelled test-only Rust fixture",cli_calls=calls,
        fixture_harness_calls=fixture_calls,production_morphology_success=False,
        formal_quality_gate=False,formal_performance_gate=False,model_inference=False)))


def main():
    p=argparse.ArgumentParser(allow_abbrev=False)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--binary",type=Path);g.add_argument("--self-test",action="store_true")
    p.add_argument("--fixture-harness",type=Path)
    a=p.parse_args()
    if a.self_test:
        v=artifact(["one","two"])
        require(v["sample_count"]==2 and len(v["vectors"][0])==384 and
                v["ordered_text_sha256"]==sha(raw(["one","two"])),"artifact_fixture")
        print("pure Python fixture self-test PASS; no CLI execution")
        return
    binary=a.binary.resolve(strict=True)
    require(binary.is_file(),"explicit_binary_required")
    require(a.fixture_harness is not None,"explicit_fixture_harness_required")
    harness=a.fixture_harness.resolve(strict=True)
    require(harness.is_file() and harness!=binary,"separate_fixture_harness_required")
    with tempfile.TemporaryDirectory(prefix="lexigen-public-e2e-") as tmp:
        run(binary,Path(tmp).resolve(),harness)


if __name__=="__main__":
    main()

"""Revalidate exposed dev intake, append audited state, execute retrieval.

This is not a fixed-test runner. No private test or gold is accepted. All
scores derived from provisional development resolutions remain exploratory.
"""
import argparse
import collections
import json
import math
import random
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import curation_workflow as cw
import dev_curation_intake as intake
import eval_exposure_audit as ex
import sqlite_vectors as sv


def read(path):
    return cw.read(ex.local_path(path))


def check_history(state, prior_raw, expected_sha, reason):
    if prior_raw is None:
        cw.require(expected_sha is None, "prior digest without prior state")
        return None, 1, 0
    cw.require(intake.digest(prior_raw) == expected_sha, "previous state anchor mismatch")
    prior = intake.load_json(prior_raw)
    if prior.get("schema") == "dev-evaluation-revision-v1":
        cw.require(prior["revision"] >= 1, "invalid previous revision")
        revision = prior["revision"] + 1
        old = prior["curation"]
    else:
        cw.require(prior.get("schema") == "dev-curation-workflow-v1", "invalid previous state")
        revision = 1
        old = prior
    for k in ("intake_sha256", "corpus_sha256", "provenance_sha256"):
        cw.require(old[k] == state[k], "changed development identity")
    old_actors,new_actors=old.get("reviewers",{}),state.get("reviewers",{})
    cw.require(all(new_actors.get(k)==v for k,v in old_actors.items()), "reviewer declaration removed or changed")
    cw.require(set(old["exposure_registry"]) <= set(state["exposure_registry"]), "exposure history lost")
    def entries(s):
        return {(cid,r["reviewer_id"]):r for cid,rs in s["records_by_case"].items() for r in rs}
    old_reviews,new_reviews=entries(old),entries(state)
    cw.require(old_reviews.keys() <= new_reviews.keys(), "review removal prohibited")
    changes=sum(new_reviews[k]!=v for k,v in old_reviews.items())
    old_decisions,new_decisions=old["provisional_adjudications"],state["provisional_adjudications"]
    cw.require(old_decisions.keys() <= new_decisions.keys(), "adjudication removal prohibited")
    changes+=sum(new_decisions[k]!=v for k,v in old_decisions.items())
    cw.require(not changes or cw.string(reason), "explicit supersession reason required")
    return expected_sha,revision,changes


def verify_ancestry(prior_raw, expected_sha, ancestors):
    """Verify all supplied parents, newest first, to the original curation state.

    The head digest must be independently retained; this is not authentication
    of the custodian or proof that a newer revision has not been withheld.
    """
    cw.require(intake.digest(prior_raw)==expected_sha,"previous state anchor mismatch")
    current=intake.load_json(prior_raw)
    chain=[expected_sha]
    for raw in ancestors:
        cw.require(current.get("schema")=="dev-evaluation-revision-v1","extra ancestor")
        parent_sha=current["previous_sha256"]
        cw.require(parent_sha not in chain,"cyclic history")
        _,revision,changes=check_history(current["curation"],raw,parent_sha,current.get("reason"))
        cw.require(revision==current["revision"] and changes==current["superseded_records"],"history revision or change count mismatch")
        chain.append(parent_sha)
        current=intake.load_json(raw)
    cw.require(current.get("schema")=="dev-curation-workflow-v1","incomplete history")
    return chain


def verify_curation_records(state, packet, db):
    """Recheck retained reviewer records against the actual development corpus.

    Historical hashes and counts alone do not establish valid evidence. This
    does not authenticate reviewers, adjudicators or source permissions.
    """
    digest,provenance,keys,sources,memberships=cw.corpus(db)
    cw.require((digest,provenance)==(state["corpus_sha256"],state["provenance_sha256"]),"curation corpus changed")
    cw.require(state["intake_sha256"]==intake.digest(ex.canonical(packet)),"curation intake changed")
    cases={c["case_id"]:c for c in packet["cases"]}
    cw.require(len(cases)==96 and all(c["split"]=="dev" and set(c)==set(intake.FIELDS) for c in cases.values()),"invalid development packet")
    reviews=state["records_by_case"]; actors=state["reviewers"]; digests=state["review_record_digests"]
    cw.require(set(reviews)==set(cases)==set(digests),"curation record universe mismatch")
    cw.require(len({cw.actor_key(x) for x in actors})==len(actors),"duplicate normalized actor")
    for rid,a in actors.items():
        cw.require(set(a)=={"id","competence_evidence_ref","independence_attestation","blind_attestation"} and a["id"]==rid and all(cw.string(v) for v in a.values()),"invalid reviewer declaration")
    used=set(); missing=collections.Counter(); n=0; both=0
    exposures=set(state["exposure_registry"])
    for cid,rs in reviews.items():
        cw.require(isinstance(rs,list),"invalid reviewer list")
        seen=set()
        for r in rs:
            cw.require(set(r)=={"reviewer_id","submission_sha256","record"},"invalid retained reviewer record")
            rid=r["reviewer_id"]; rec=r["record"]
            cw.require(rid in actors and rid not in seen and intake.valid_hash(r["submission_sha256"]),"invalid reviewer record identity")
            seen.add(rid);used.add(rid);n+=1
            cw.require(set(rec)=={"case_id","edits","labels","reason","status"} and rec["case_id"]==cid and rec["status"] in {"submitted","defer"} and cw.string(rec["reason"]),"invalid retained submission")
            cw.require(set(rec["labels"])==set(cw.AXES) and all(v in cw.LABELS for v in rec["labels"].values()),"invalid retained labels")
            row=cw.validate_edit(cases[cid],rec["edits"],keys,sources,memberships)
            if row["optional_context"]:
                cw.require({row["optional_context"],row["query"]+" "+row["optional_context"]}<=exposures,"retained context not exposed")
        cw.require(digests[cid]==[intake.digest(ex.canonical(r)) for r in rs],"review record digest mismatch")
        both+=int(len(rs)>=2)
        for axis in cw.AXES:
            missing[axis]+=int(sum(r["record"]["status"]=="submitted" and r["record"]["labels"][axis] in {"pass","fail"} for r in rs)<2)
    cw.require(used==set(actors),"unused reviewer declaration")
    resolved=0
    for cid,d in state["provisional_adjudications"].items():
        cw.require(cid in cases and set(d)=={"adjudicator","adjudication_sha256","record","case"} and intake.valid_hash(d["adjudication_sha256"]),"invalid retained adjudication")
        r=d["record"]; actor=cw.actor_key(d["adjudicator"])
        cw.require(set(r)=={"case_id","review_record_sha256","edits","status","reason"} and r["case_id"]==cid and r["status"] in {"provisional_resolution","defer"} and cw.string(r["reason"]),"invalid retained adjudication record")
        cw.require(set(cw.strings(r["review_record_sha256"]))==set(digests[cid]),"adjudication review binding mismatch")
        row=cw.validate_edit(cases[cid],r["edits"],keys,sources,memberships)
        cw.require(row==d["case"],"adjudication case mismatch")
        if row["optional_context"]:
            cw.require({row["optional_context"],row["query"]+" "+row["optional_context"]}<=exposures,"adjudicated context not exposed")
        if r["status"]=="provisional_resolution":
            cw.require(sum(x["record"]["status"]=="submitted" for x in reviews[cid])>=2 and actor not in {cw.actor_key(x["reviewer_id"]) for x in reviews[cid]},"insufficient independent declarations")
            cw.require(all(row[f] is not None for f in intake.UNLABELLED) and bool(row["evidence_source_ids"]) and (row["primary_stratum"]!=5 or bool(row["gold_component_sets"])),"incomplete retained adjudication")
            resolved+=1
    expected=dict(cases=96,corpus_rows=len(keys),reviewer_records=n,cases_with_two_records=both,missing_two_binary_labels=dict(missing),provisional_resolutions=resolved,unresolved_groups=96-resolved)
    cw.require(state["counts"]==expected and all(state[k] is False for k in ("human_gate","gates_pass","fixed_test_freeze_allowed","competence_verified","independence_verified","blind_verified")) and state["formal_gold_groups"]==0,"curation counts or gate mismatch")
    return expected


def retrieval_input(packet, state):
    cases=[]
    for c in packet["cases"]:
        cw.require(c["split"]=="dev","nondevelopment input")
        decision=state["provisional_adjudications"].get(c["case_id"])
        row=decision["case"] if decision and decision["record"]["status"]=="provisional_resolution" else c
        ctx=row["optional_context"]
        exposures=set(state["exposure_registry"])
        cw.require(row["query"] in exposures and (ctx is None or (ctx in exposures and row["query"]+" "+ctx in exposures)), "missing exposure")
        cases.append(dict(case_id=c["case_id"],group_id=c["group_id"],primary_stratum=c["primary_stratum"],split="dev",query=row["query"],context=ctx))
    return dict(scope="exposed_development_retrieval_v1",corpus_sha256=state["corpus_sha256"],provenance_sha256=state["provenance_sha256"],cases=cases)


def stats(values):
    values=sorted(values)
    return dict(n=len(values),p50_s=values[math.ceil(.5*len(values))-1] if values else None,
                p95_s=values[math.ceil(.95*len(values))-1] if values else None)


def group_interval(values, expected):
    # One case per group in this development intake. No formal inference
    # from an incomplete or unadjudicated sample.
    if len(values)!=expected or not expected:return None
    rng=random.Random(20261204)
    samples=sorted(sum(rng.choice(values) for _ in values)/expected for _ in range(10000))
    return [samples[249],samples[9749]]


def exploratory(packet,state,result):
    cases={c["case_id"]:c for c in packet["cases"]}
    labels=state.get("provisional_adjudications",{})
    values={arm:collections.defaultdict(list) for arm in ("lexical","contextual")}
    totals=collections.Counter()
    pairs=[]
    for o in result["observations"]:
        cid=o["case_id"];c=cases[cid]
        if c["primary_stratum"]>4:continue
        totals["lexical"]+=1
        if o["contextual"] is not None:totals["contextual"]+=1
        d=labels.get(cid)
        if not d or d["record"]["status"]!="provisional_resolution":continue
        gold=set(d["case"]["gold_sense_ids"]+d["case"]["acceptable_alternatives"])
        if not gold:continue
        row={}
        for arm in values:
            if o[arm] is None:continue
            ids=[sv.canonical(k).decode() for k in o[arm]]
            recall=len(set(ids[:5])&gold)/len(gold)
            values[arm]["recall_at_5"].append(recall)
            values[arm]["hit_at_5"].append(float(bool(set(ids[:5])&gold)))
            values[arm]["mrr"].append(next((1/(i+1) for i,k in enumerate(ids) if k in gold),0.))
            row[arm]=recall
        if set(row)==set(values):pairs.append(row["contextual"]-row["lexical"])
    out={}
    for arm in values:
        out[arm]={}
        for metric in ("recall_at_5","hit_at_5","mrr"):
            vals=values[arm][metric];n=totals[arm]
            out[arm][metric]={"denominator":n,"observed":len(vals),"missing":n-len(vals),
                "value":sum(vals)/n if len(vals)==n and n else None,"group_bootstrap_95":group_interval(vals,n)}
    out["paired_context_minus_lexical_recall_at_5"]={"denominator":totals["contextual"],"observed":len(pairs),"value":sum(pairs)/len(pairs) if pairs and len(pairs)==totals["contextual"] else None,"group_bootstrap_95":group_interval(pairs,totals["contextual"])}
    return out


def summarize(packet,state,result):
    cw.require(result["scope"]=="exposed_development_retrieval_v1" and result["human_gate"] is False and result["gates_pass"] is False,"invalid retrieval output")
    cw.require(all(result[k]==state[k] for k in ("corpus_sha256","provenance_sha256")),"stale result")
    cases={c["case_id"]:c for c in packet["cases"]}
    seen=set(); counts=collections.Counter(); strata=collections.defaultdict(collections.Counter); times=[]; contexts=[]
    for o in result["observations"]:
        cid=o["case_id"];cw.require(cid in cases and cid not in seen,"unexpected/duplicate case");seen.add(cid)
        s=cases[cid]["primary_stratum"]; st=strata[s]
        cw.require(o["outcome"] in ("ambiguous","abstain") and o["adopted_sense_id"] is None and o["semantic_status"]=="unknown","automatic adoption prohibited")
        for arm in ("lexical","contextual"):
            if o[arm] is None:
                cw.require(arm=="contextual","missing lexical result")
                continue
            ids=[sv.canonical(k).decode() for k in o[arm]]
            cw.require(len(ids)<=20 and len(ids)==len(set(ids)) and all(isinstance(k,list) and len(k)==2 and all(cw.string(x) for x in k) for k in o[arm]),"invalid ranked keys")
        cw.require((not o["lexical"])==(o["outcome"]=="abstain"),"inconsistent retrieval outcome")
        cw.require(o["lexical_s"] is not None,"missing lexical timing")
        cw.require((o["contextual"] is None)==(o["contextual_s"] is None),"context timing mismatch")
        if o["contextual"] is not None:
            cw.require({tuple(k) for k in o["contextual"]}=={tuple(k) for k in o["lexical"]},"context must rerank the same candidates")
        times.append(o["lexical_s"])
        if o["contextual_s"] is not None:contexts.append(o["contextual_s"])
        for t in (o["lexical_s"],o["contextual_s"]):
            cw.require(t is None or (type(t) in (int,float) and math.isfinite(t) and t>=0),"invalid timing")
        for c in (counts,st):
            c["observed"]+=1;c[o["outcome"]]+=1;c["retrieved_senses"]+=len(o["lexical"])
            c["context_available"]+=int(o["contextual"] is not None)
    cw.require(seen==set(cases),"missing retrieval observations")
    # The current intake has no certified gold. Even a provisional resolution
    # does not establish eligibility, appropriate answers or human validity.
    metrics={}
    for name,eligible in (("recall_at_5",64),("hit_at_5",64),("mrr",64),("appropriate",80),("meaning",16),("places",80)):
        metrics[name]=dict(value=None,expected_draft_groups=eligible,certified_denominator=0,missing_gold_or_human=eligible)
    metrics["false_adoption"]=dict(value=None,adopted=0,wrong=None,reason="zero adoptions; undefined")
    return dict(observations=len(seen),counts=dict(counts),by_stratum={str(k):dict(v) for k,v in sorted(strata.items())},
                lexical_latency=stats(times),context_extra_latency=stats(contexts),metrics=metrics,
                formal_gold_groups=0,confidence_intervals=None,provisional_retrieval=exploratory(packet,state,result),human_gate=False,gates_pass=False,
                reason="no certified labels; retrieval availability is not appropriate-answer coverage")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("intake","draft","pilot","exposures","db","exe","output"):p.add_argument("--"+n)
    p.add_argument("--submission",action="append",default=[]);p.add_argument("--adjudication")
    p.add_argument("--previous");p.add_argument("--previous-sha256");p.add_argument("--reason")
    p.add_argument("--ancestor",action="append",default=[],help="local ancestor states, newest first through initial curation")
    p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    cw.require(all(getattr(a,n) for n in ("intake","draft","pilot","exposures","db","exe","output","previous","previous_sha256")),"missing arguments or previous revision anchor")
    out=ex.output_path(a.output);cw.require(not out.exists(),"output exists")
    raw=read(a.intake);draft,pilot=read(a.draft),read(a.pilot)
    cw.require(intake.digest(draft)=="ac3fc31c45878bad8456585793fe21e63632c9531861eacc45801044ced784aa"
               and intake.digest(pilot)=="d3b4e98a862a7ccba670b84c5cc47f02bb46ad80a9053a542ac6e628db77fb41",
               "only pinned exposed development sources accepted")
    expected=ex.canonical(intake.create_packet(draft,pilot))
    previous_raw=read(a.previous)
    chain=verify_ancestry(previous_raw,a.previous_sha256,[read(x) for x in a.ancestor])
    prior_record=intake.load_json(previous_raw)
    prior_curation=prior_record["curation"] if prior_record["schema"]=="dev-evaluation-revision-v1" else prior_record
    dbpath=ex.local_path(a.db);db=sv.open_read(dbpath)
    try:
        packet=intake.load_json(raw)
        verify_curation_records(prior_curation,packet,db)
        for ancestor_path in a.ancestor:
            historical=intake.load_json(read(ancestor_path))
            verify_curation_records(historical["curation"] if historical["schema"]=="dev-evaluation-revision-v1" else historical,packet,db)
        state=cw.run(raw,expected,read(a.exposures),db,[read(x) for x in a.submission],read(a.adjudication) if a.adjudication else None,anchored_previous=prior_curation)
        verify_curation_records(state,packet,db)
    finally:db.close()
    prev,revision,changes=check_history(state,previous_raw,a.previous_sha256,a.reason)
    packet=intake.load_json(raw);inputs=retrieval_input(packet,state)
    out.parent.mkdir(parents=True,exist_ok=True)
    # Executable is caller-selected local build; do not access referenced evidence.
    exe=(ex.ROOT/a.exe).resolve();exe.relative_to(ex.ROOT.resolve());cw.require(exe.is_file(),"missing executable")
    with tempfile.TemporaryDirectory(dir=out.parent) as d:
        path=Path(d)/"input.json";path.write_bytes(ex.canonical(inputs))
        start=time.perf_counter()
        proc=subprocess.run([str(exe),"dev-retrieve",str(dbpath),str(path)],capture_output=True,check=True,timeout=300)
        elapsed=time.perf_counter()-start
    result=intake.load_json(proc.stdout)
    expected_context={c["case_id"]:c["context"] is not None for c in inputs["cases"]}
    cw.require(all(o["case_id"] in expected_context and (o["contextual"] is not None)==expected_context[o["case_id"]]
                   for o in result["observations"]),"context observation does not match input")
    summary=summarize(packet,state,result)
    # Bind returned keys against the same read-only snapshot, even for an
    # externally selected executable. No source or query strings in stdout.
    db=sv.open_read(dbpath)
    try:
        digest,prov,keys,_,_=cw.corpus(db)
        cw.require((digest,prov)==(state["corpus_sha256"],state["provenance_sha256"]),"corpus changed")
        for o in result["observations"]:
            for arm in ("lexical","contextual"):
                cw.require(all(tuple(k) in keys for k in (o[arm] or [])),"returned sense absent")
    finally:db.close()
    evidence=dict(schema="dev-evaluation-revision-v1",revision=revision,previous_sha256=prev,verified_ancestor_sha256=chain,
                  superseded_records=changes,reason=a.reason,curation=state,
                  input_sha256=intake.digest(ex.canonical(inputs)),executable_sha256=intake.digest(exe.read_bytes()),
                  elapsed_s=elapsed,retrieval=result,summary=summary,freeze_allowed=False)
    with out.open("xb") as f:f.write(ex.canonical(evidence))
    print(json.dumps(dict(summary=summary,revision=revision,sha256=intake.digest(out.read_bytes())),sort_keys=True))
    return 0


class Tests(unittest.TestCase):
    def test_retained_curation_records(self):
        import sqlite3
        db=sqlite3.connect(":memory:")
        try:
            db.executescript("CREATE TABLE senses(id INTEGER,source_id,sense_id,word,language,kind,gloss); CREATE TABLE snapshots(sha256,manifest); CREATE TABLE snapshot_senses(sha256,sense_row); CREATE TABLE approval_evidence(sense_row,evidence); CREATE TABLE approval_history(sense_id,revision);")
            sha="a"*64
            db.execute("INSERT INTO senses VALUES(1,'s','a','melbi','en','gismu','synthetic')")
            db.execute("INSERT INTO snapshots VALUES(?,?)",(sha,json.dumps({"sha256":sha,"source_id":"s"})))
            db.execute("INSERT INTO snapshot_senses VALUES(?,1)",(sha,))
            corpus,prov,_,_,_=cw.corpus(db)
            draft,pilot=intake.Tests().fixture();pilot["summary"].update(corpus_sha256=corpus,provenance_sha256=prov)
            packet=intake.create_packet(ex.canonical(draft),ex.canonical(pilot));raw=ex.canonical(packet)
            exp=ex.canonical([r["query"] for r in draft["groups"]]);cid=packet["cases"][0]["case_id"]
            submission=ex.canonical(dict(schema="dev-review-submission-v1",intake_sha256=intake.digest(raw),exposures_sha256=intake.digest(exp),reviewer=dict(id="r1",competence_evidence_ref="synthetic",independence_attestation="synthetic",blind_attestation="synthetic"),records=[dict(case_id=cid,edits={"gold_sense_ids":['["s","a"]'],"evidence_source_ids":[sha]},labels=dict.fromkeys(cw.AXES,"unknown"),reason="synthetic",status="submitted")]))
            state=cw.run(raw,raw,exp,db,[submission]);self.assertEqual(verify_curation_records(state,packet,db)["reviewer_records"],1)
            import copy
            for mutate in (lambda x:x["counts"].update(reviewer_records=2),lambda x:x["review_record_digests"][cid].clear(),lambda x:x["records_by_case"][cid][0]["record"]["edits"].update(gold_sense_ids=['["s","absent"]']),lambda x:x.update(formal_gold_groups=1)):
                bad=copy.deepcopy(state);mutate(bad)
                with self.assertRaises(ValueError):verify_curation_records(bad,packet,db)
        finally:db.close()

    def test_history(self):
        s=dict(schema="dev-curation-workflow-v1",intake_sha256="i",corpus_sha256="c",provenance_sha256="p",exposure_registry=["q"],records_by_case={},provisional_adjudications={})
        b=ex.canonical(s)
        self.assertEqual(check_history(s,b,intake.digest(b),None),(intake.digest(b),1,0))
        with self.assertRaises(ValueError):check_history(s,b,"bad",None)
        with self.assertRaises(ValueError):check_history({**s,"exposure_registry":[]},b,intake.digest(b),None)
        v=ex.canonical(dict(schema="dev-evaluation-revision-v1",revision=1,previous_sha256=intake.digest(b),superseded_records=0,reason=None,curation=s))
        self.assertEqual(verify_ancestry(v,intake.digest(v),[b]),[intake.digest(v),intake.digest(b)])
        with self.assertRaises(ValueError):verify_ancestry(v,intake.digest(v),[])
        with self.assertRaises(ValueError):verify_ancestry(v,intake.digest(v),[b+b" "])
        actors={**s,"reviewers":{"r":{"id":"r"}}}
        with self.assertRaises(ValueError):check_history(s,ex.canonical(actors),intake.digest(ex.canonical(actors)),"reason")
    def test_metrics_missing(self):
        p={"cases":[{"case_id":"c","primary_stratum":1}]}
        s={"corpus_sha256":"c","provenance_sha256":"p"}
        r={**s,"scope":"exposed_development_retrieval_v1","human_gate":False,"gates_pass":False,
           "observations":[dict(case_id="c",lexical=[["s","a"]],contextual=None,lexical_s=.1,contextual_s=None,outcome="ambiguous",adopted_sense_id=None,semantic_status="unknown")]}
        o=summarize(p,s,r);self.assertIsNone(o["metrics"]["recall_at_5"]["value"]);self.assertIsNone(o["metrics"]["false_adoption"]["value"])
        r["observations"][0]["adopted_sense_id"]="a"
        with self.assertRaises(ValueError):summarize(p,s,r)
    def test_context_exposure(self):
        p={"cases":[dict(case_id="c",group_id="g",primary_stratum=1,split="dev",query="q",optional_context=None)]}
        s=dict(provisional_adjudications={},exposure_registry=["q"],corpus_sha256="c",provenance_sha256="p")
        self.assertEqual(retrieval_input(p,s)["cases"][0]["query"],"q")
        p["cases"][0]["optional_context"]="context"
        with self.assertRaises(ValueError):retrieval_input(p,s)

    def test_provisional_not_certified(self):
        k='["s","a"]'
        p={"cases":[dict(case_id="c",primary_stratum=1)]}
        state={"provisional_adjudications":{"c":{"record":{"status":"provisional_resolution"},"case":{"gold_sense_ids":[k],"acceptable_alternatives":[]}}}}
        r={"observations":[dict(case_id="c",lexical=[["s","b"],["s","a"]],contextual=[["s","a"],["s","b"]])]}
        x=exploratory(p,state,r)
        self.assertEqual(x["lexical"]["mrr"]["value"],.5)
        self.assertEqual(x["contextual"]["mrr"]["value"],1.)
        self.assertEqual(x["lexical"]["recall_at_5"]["group_bootstrap_95"],[1.,1.])

if __name__=="__main__":raise SystemExit(main())

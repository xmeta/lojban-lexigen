"""Local development-only curation intake; never certifies human expertise or freezes test.

An immutable intake and exposure registry bind every submission. Reviewers
submit separate JSON files; a new aggregate is written exclusively. No writes
to the dictionary and no automatic gold/adjudication. No fixed test input.
"""
import argparse
import collections
import hashlib
import json
import sqlite3
import tempfile
import unicodedata
import unittest
from pathlib import Path

import dev_curation_intake as intake
import eval_exposure_audit as ex
import sqlite_vectors as sv

AXES = ("morphology", "source", "meaning", "places", "syntax")
LABELS = {"pass", "fail", "unknown", "not_applicable"}
OUTCOMES = {"existing", "compose", "ambiguous", "paraphrase", "abstain"}
EDITABLE = set(intake.UNLABELLED) | {"optional_context"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def string(v):
    return isinstance(v, str) and bool(v.strip()) and "\0" not in v and len(v) <= 65536


def actor_key(v):
    require(string(v),"invalid actor ID")
    return unicodedata.normalize("NFKC",v).strip().casefold()


def strings(v):
    require(isinstance(v,list) and all(string(x) for x in v) and len(set(v))==len(v), "invalid string list")
    return v


def read(path):
    require(path.is_file() and path.stat().st_size <= ex.MAX_BYTES,"missing or oversized input")
    raw=path.read_bytes()
    require(len(raw)<=ex.MAX_BYTES,"oversized input")
    return raw


def corpus(db):
    h=hashlib.sha256(b"["); n=0; keys={}
    for row in db.execute(sv.ROWS_SQL):
        require(n<sv.MAX_ROWS and all(string(x) or (isinstance(x,str) and 0<len(x)<=sv.MAX_FIELD_BYTES and "\0" not in x) for x in row),"invalid corpus row")
        require(row[0]!="approved","approved overlay prohibited")
        if n:h.update(b",")
        h.update(sv.canonical(dict(zip(sv.COLUMNS,row))))
        keys[(row[0],row[1])]=row[4]; n+=1
    h.update(b"]")
    require(n>0 and len(keys)==n,"invalid corpus coverage")
    sources={}
    for sha,raw in db.execute("SELECT sha256,manifest FROM snapshots"):
        m=intake.load_json(raw.encode())
        require(intake.valid_hash(sha) and m["sha256"]==sha and string(m["source_id"]),"invalid manifest")
        sources[sha]=m["source_id"]
    memberships=collections.defaultdict(set)
    for src,sense,sha in db.execute("SELECT s.source_id,s.sense_id,m.sha256 FROM snapshot_senses m JOIN senses s ON s.id=m.sense_row"):
        require((src,sense) in keys and sources.get(sha)==src,"invalid membership")
        memberships[(src,sense)].add(sha)
    require(set(memberships)==set(keys),"missing provenance")
    return h.hexdigest(),sv.provenance(db),keys,sources,memberships


def key(text,keys,root=False):
    require(string(text),"invalid sense key")
    k=intake.load_json(text.encode())
    require(isinstance(k,list) and len(k)==2 and all(string(x) for x in k) and sv.canonical(k).decode()==text,"noncanonical sense key")
    require(tuple(k) in keys and (not root or keys[tuple(k)]=="gismu"),"unknown sense or non-gismu component")
    return tuple(k)


def validate_edit(case, fields, keys, sources, memberships):
    require(isinstance(fields,dict) and set(fields)<=EDITABLE,"invalid editable fields")
    row={**case,**fields}
    refs=set()
    for f in ("gold_sense_ids","acceptable_alternatives","hard_negative_sense_ids"):
        if row[f] is not None:
            refs.update(key(x,keys) for x in strings(row[f]))
    positives=set(row["gold_sense_ids"] or [])|set(row["acceptable_alternatives"] or [])
    require(not positives.intersection(row["hard_negative_sense_ids"] or []),"gold/negative overlap")
    if row["gold_sense_ids"] is not None:
        require(bool(row["gold_sense_ids"])==(row["primary_stratum"]<=4),"gold conflicts with stratum")
    if row["hard_negative_sense_ids"] is not None and row["primary_stratum"]==4:
        require(bool(row["hard_negative_sense_ids"]),"stratum 4 requires negative")
    if row["primary_stratum"]>=5:
        require(not row["acceptable_alternatives"],"existing alternatives conflict with stratum")
    if row["gold_component_sets"] is not None:
        require(isinstance(row["gold_component_sets"],list),"invalid component alternatives")
        seen_alternatives=set()
        for alt in row["gold_component_sets"]:
            require(isinstance(alt,dict) and set(alt)=={"components","relation"} and string(alt["relation"]),"invalid relation")
            cs=alt["components"]
            require(isinstance(cs,list) and 2<=len(cs)<=6,"invalid component length")
            refs.update(key(c,keys,True) for c in cs)
            ident=ex.canonical(alt)
            require(ident not in seen_alternatives,"duplicate component alternative")
            seen_alternatives.add(ident)
    if row["expected_outcomes"] is not None:
        require(bool(strings(row["expected_outcomes"])) and set(row["expected_outcomes"])<=OUTCOMES,"invalid expected outcomes")
    if row["tags"] is not None:strings(row["tags"])
    if row["optional_context"] is not None:require(string(row["optional_context"]),"invalid context")
    if row["place_rubric"] is not None:
        require(isinstance(row["place_rubric"],list),"invalid place rubric")
        seen=set()
        for i,p in enumerate(row["place_rubric"],1):
            require(isinstance(p,dict) and set(p)=={"index","role","reason","component_sense_id","component_place"},"invalid place fields")
            require(type(p["index"]) is int and 1<=p["index"]<=5 and p["index"]==i and p["index"] not in seen and string(p["role"]) and string(p["reason"]),"invalid place")
            seen.add(p["index"])
            if p["component_sense_id"] is None:require(p["component_place"] is None,"unbound component place")
            else:
                require(type(p["component_place"]) is int and 1<=p["component_place"]<=5,"invalid component place")
                k=key(p["component_sense_id"],keys)
                require(k in refs,"unreferenced place sense")
    if row["evidence_source_ids"] is not None:
        evidence=set(strings(row["evidence_source_ids"]))
        require(evidence<=sources.keys(),"unknown snapshot evidence")
        require(all(memberships[k]&evidence for k in refs),"sense lacks cited snapshot")
    return row


def template(packet_raw, exposure_raw):
    packet=intake.load_json(packet_raw)
    return {"schema":"dev-review-submission-v1","intake_sha256":intake.digest(packet_raw),
            "exposures_sha256":intake.digest(exposure_raw),
            "reviewer":dict.fromkeys(("id","competence_evidence_ref","independence_attestation","blind_attestation"),None),
            "records":[{"case_id":c["case_id"],"edits":{},"labels":dict.fromkeys(AXES,"unknown"),
                        "reason":None,"status":"defer"} for c in packet["cases"]]}


def adjudicate(raw, packet_raw, exposure_raw, cases, reviews, keys, sources, memberships, prior_adjudication_digests=()):
    a=intake.load_json(raw)
    require(isinstance(a,dict) and set(a)=={"schema","intake_sha256","exposures_sha256","adjudicator","records"} and a["schema"]=="dev-adjudication-v1","invalid adjudication")
    require(a["intake_sha256"]==intake.digest(packet_raw) and (a["exposures_sha256"]==intake.digest(exposure_raw) or intake.digest(raw) in prior_adjudication_digests),"stale adjudication")
    require(string(a["adjudicator"]),"missing adjudicator")
    require(isinstance(a["records"],list),"invalid adjudication records")
    result={}
    for rec in a["records"]:
        require(isinstance(rec,dict) and set(rec)=={"case_id","review_record_sha256","edits","status","reason"},"invalid adjudication record")
        cid=rec["case_id"]
        require(cid in cases and cid not in result and string(rec["reason"]) and rec["status"] in {"provisional_resolution","defer"},"invalid adjudication identity")
        inputs=reviews.get(cid,[])
        hashes={intake.digest(ex.canonical(r)) for r in inputs}
        require(set(strings(rec["review_record_sha256"]))==hashes,"adjudication must bind all review records")
        row=validate_edit(cases[cid],rec["edits"],keys,sources,memberships)
        if rec["status"]=="provisional_resolution":
            require(len({actor_key(r["reviewer_id"]) for r in inputs if r["record"]["status"]=="submitted"})>=2 and all(actor_key(r["reviewer_id"])!=actor_key(a["adjudicator"]) for r in inputs),"two submitted records and separate adjudicator required")
            require(all(row[f] is not None for f in intake.UNLABELLED),"unresolved curation fields")
            require(bool(row["evidence_source_ids"]),"missing evidence")
            if row["primary_stratum"]==5:require(bool(row["gold_component_sets"]),"missing component alternatives")
        result[cid]={"adjudicator":a["adjudicator"],"adjudication_sha256":intake.digest(raw),"record":rec,"case":row}
    return result


def run(packet_raw, expected_raw, exposure_raw, db, submissions, adjudication=None, anchored_previous=None):
    require(packet_raw==expected_raw,"intake differs from original draft/pilot")
    packet=intake.load_json(packet_raw)
    digest,provenance,keys,sources,memberships=corpus(db)
    require((digest,provenance)==(packet["provisional_corpus_sha256"],packet["provisional_provenance_sha256"]),"stale corpus")
    exposures=strings(intake.load_json(exposure_raw)); norm={ex.normalized(x) for x in exposures}
    require("" not in norm,"empty normalized exposure")
    # Replay of byte-identical submissions from an externally anchored prior
    # revision is allowed across monotonic exposure expansion. New submissions
    # must bind the current registry. The caller verifies the ancestor chain.
    prior_submissions=set(); prior_adjudications=set()
    if anchored_previous is not None:
        require(anchored_previous["intake_sha256"]==intake.digest(packet_raw),"previous intake changed")
        require(set(anchored_previous["exposure_registry"])<=set(exposures),"previous exposure omitted")
        prior_submissions={r["submission_sha256"] for rs in anchored_previous["records_by_case"].values() for r in rs}
        prior_adjudications={r["adjudication_sha256"] for r in anchored_previous["provisional_adjudications"].values()}
    require(all(ex.normalized(c["query"]) in norm for c in packet["cases"]),"unregistered draft exposure")
    cases={c["case_id"]:c for c in packet["cases"]}
    reviews=collections.defaultdict(list); seen=set(); reviewers={}; actor_ids={}; extra=set()
    for raw in submissions:
        s=intake.load_json(raw)
        require(isinstance(s,dict) and set(s)=={"schema","intake_sha256","exposures_sha256","reviewer","records"} and s["schema"]=="dev-review-submission-v1","invalid submission")
        require(s["intake_sha256"]==intake.digest(packet_raw) and (s["exposures_sha256"]==intake.digest(exposure_raw) or intake.digest(raw) in prior_submissions),"stale submission")
        r=s["reviewer"]
        require(isinstance(r,dict) and set(r)=={"id","competence_evidence_ref","independence_attestation","blind_attestation"} and all(string(x) for x in r.values()),"missing reviewer declarations")
        rid=r["id"]
        normalized_id=actor_key(rid)
        require(normalized_id not in actor_ids or actor_ids[normalized_id]==rid,"ambiguous normalized reviewer identity")
        actor_ids[normalized_id]=rid
        require(rid not in reviewers or reviewers[rid]==r,"conflicting reviewer identity")
        reviewers[rid]=r
        require(isinstance(s["records"],list) and bool(s["records"]),"empty submission")
        for rec in s["records"]:
            require(isinstance(rec,dict) and set(rec)=={"case_id","edits","labels","reason","status"},"invalid record")
            cid=rec["case_id"]
            require(cid in cases and (rid,cid) not in seen and string(rec["reason"]) and rec["status"] in {"submitted","defer"},"duplicate/invalid record")
            seen.add((rid,cid))
            labels=rec["labels"]
            require(isinstance(labels,dict) and set(labels)==set(AXES) and all(x in LABELS for x in labels.values()),"invalid axis labels")
            row=validate_edit(cases[cid],rec["edits"],keys,sources,memberships)
            if row["optional_context"]:extra.add(row["optional_context"]);extra.add(row["query"]+" "+row["optional_context"])
            reviews[cid].append({"reviewer_id":rid,"submission_sha256":intake.digest(raw),"record":rec})
    decisions=adjudicate(adjudication,packet_raw,exposure_raw,cases,reviews,keys,sources,memberships,prior_adjudications) if adjudication is not None else {}
    for d in decisions.values():
        row=d["case"]
        if row["optional_context"]:extra.add(row["optional_context"]);extra.add(row["query"]+" "+row["optional_context"])
    missing=collections.Counter();both=0
    for cid in cases:
        records=reviews[cid]
        records.sort(key=lambda r:r["reviewer_id"])
        both+=int(len(records)>=2)
        for axis in AXES:
            missing[axis]+=int(len([r for r in records if r["record"]["status"]=="submitted" and r["record"]["labels"][axis] in ("pass","fail")])<2)
    return {"schema":"dev-curation-workflow-v1","intake_sha256":intake.digest(packet_raw),"exposures_sha256":intake.digest(exposure_raw),
            "corpus_sha256":digest,"provenance_sha256":provenance,"reviewers":reviewers,"records_by_case":dict(reviews),
            "review_record_digests":{cid:[intake.digest(ex.canonical(r)) for r in records] for cid,records in reviews.items()},
            "provisional_adjudications":decisions,
            "exposure_additions":sorted(extra),"exposure_registry":sorted(set(exposures)|extra),
            "counts":{"cases":len(cases),"corpus_rows":len(keys),"reviewer_records":len(seen),"cases_with_two_records":both,"missing_two_binary_labels":dict(missing),"provisional_resolutions":sum(d["record"]["status"]=="provisional_resolution" for d in decisions.values()),"unresolved_groups":len(cases)-sum(d["record"]["status"]=="provisional_resolution" for d in decisions.values())},
            "freeze_blockers":["corpus/source rights not certified","independent private test144 not created by this tool","semantic leakage and exposure completeness unverified","reviewer competence, independence and blinding unverified","formal preregistration and all acceptance gates unmet"],
            "adjudication_status":"pending_external_human_verification","competence_verified":False,"independence_verified":False,
            "blind_verified":False,"formal_gold_groups":0,"human_gate":False,"gates_pass":False,"fixed_test_freeze_allowed":False}


class Tests(unittest.TestCase):
    def test_edits(self):
        c={f:None for f in intake.FIELDS}; c["primary_stratum"]=4
        k='["s","a"]'; n='["s","b"]'; sha="a"*64
        keys={("s","a"):"gismu",("s","b"):"lujvo"}; sources={sha:"s"}; membership={x:{sha} for x in keys}
        edits={"gold_sense_ids":[k],"hard_negative_sense_ids":[n],"evidence_source_ids":[sha],"expected_outcomes":["existing"]}
        self.assertEqual(validate_edit(c,edits,keys,sources,membership)["gold_sense_ids"],[k])
        for bad in ({"hard_negative_sense_ids":[k]},{"evidence_source_ids":[]},{"gold_sense_ids":['["s","fake"]']},{"gold_component_sets":[{"components":[k,n],"relation":"unknown"}]},{"adjudication_status":"approved"}):
            with self.assertRaises(ValueError):validate_edit(c,{**edits,**bad},keys,sources,membership)

    def test_corpus(self):
        db=sqlite3.connect(":memory:")
        db.executescript("CREATE TABLE senses(id INTEGER,source_id,sense_id,word,language,kind,gloss); CREATE TABLE snapshots(sha256,manifest); CREATE TABLE snapshot_senses(sha256,sense_row); CREATE TABLE approval_evidence(sense_row,evidence); CREATE TABLE approval_history(sense_id,revision);")
        sha="a"*64
        db.execute("INSERT INTO senses VALUES(1,'s','a','melbi','en','gismu','synthetic')")
        db.execute("INSERT INTO snapshots VALUES(?,?)",(sha,json.dumps({"sha256":sha,"source_id":"s"})))
        db.execute("INSERT INTO snapshot_senses VALUES(?,1)",(sha,))
        digest,prov,keys,_,_=corpus(db)
        self.assertTrue(intake.valid_hash(digest) and intake.valid_hash(prov))
        db.execute("UPDATE senses SET source_id='approved'")
        with self.assertRaises(ValueError):corpus(db)
        db.close()

    def test_adjudication(self):
        c={f:None for f in intake.FIELDS};c.update(case_id="x",group_id="x",split="dev",query="q",primary_stratum=1)
        sha="a"*64;k='["s","a"]'
        keys={("s","a"):"gismu"};sources={sha:"s"}; memberships={("s","a"):{sha}}
        edits={"tags":[],"gold_sense_ids":[k],"acceptable_alternatives":[],"hard_negative_sense_ids":[],"gold_component_sets":[],"expected_outcomes":["existing"],"place_rubric":[],"evidence_source_ids":[sha]}
        reviews={"x":[{"reviewer_id":r,"record":{"status":"submitted"}} for r in ("a","b")]}
        decision={"schema":"dev-adjudication-v1","intake_sha256":intake.digest(b"p"),"exposures_sha256":intake.digest(b"e"),"adjudicator":"c","records":[{"case_id":"x","review_record_sha256":[intake.digest(ex.canonical(r)) for r in reviews["x"]],"edits":edits,"status":"provisional_resolution","reason":"synthetic only"}]}
        self.assertIn("x",adjudicate(ex.canonical(decision),b"p",b"e",{"x":c},reviews,keys,sources,memberships))
        decision["adjudicator"]="a"
        with self.assertRaises(ValueError):adjudicate(ex.canonical(decision),b"p",b"e",{"x":c},reviews,keys,sources,memberships)
        decision["adjudicator"]="Ａ"
        with self.assertRaises(ValueError):adjudicate(ex.canonical(decision),b"p",b"e",{"x":c},reviews,keys,sources,memberships)
        decision["adjudicator"]="c";decision["records"][0]["review_record_sha256"]=[]
        with self.assertRaises(ValueError):adjudicate(ex.canonical(decision),b"p",b"e",{"x":c},reviews,keys,sources,memberships)

    def test_import_workflow(self):
        db=sqlite3.connect(":memory:")
        db.executescript("CREATE TABLE senses(id INTEGER,source_id,sense_id,word,language,kind,gloss); CREATE TABLE snapshots(sha256,manifest); CREATE TABLE snapshot_senses(sha256,sense_row); CREATE TABLE approval_evidence(sense_row,evidence); CREATE TABLE approval_history(sense_id,revision);")
        sha="a"*64
        db.execute("INSERT INTO senses VALUES(1,'s','a','melbi','en','gismu','synthetic')")
        db.execute("INSERT INTO snapshots VALUES(?,?)",(sha,json.dumps({"sha256":sha,"source_id":"s"})))
        db.execute("INSERT INTO snapshot_senses VALUES(?,1)",(sha,))
        corpus_sha,prov,_,_,_=corpus(db)
        draft,pilot=intake.Tests().fixture()
        pilot["summary"].update(corpus_sha256=corpus_sha,provenance_sha256=prov)
        packet=ex.canonical(intake.create_packet(ex.canonical(draft),ex.canonical(pilot)))
        exposure_raw=ex.canonical([r["query"] for r in draft["groups"]])
        blank=template(packet,exposure_raw)
        self.assertEqual(len(blank["records"]),96)
        self.assertIsNone(blank["reviewer"]["id"])
        case=blank["records"][0]["case_id"]
        def submission(rid):
            return ex.canonical({"schema":"dev-review-submission-v1","intake_sha256":intake.digest(packet),
                "exposures_sha256":intake.digest(exposure_raw),
                "reviewer":dict(id=rid,competence_evidence_ref="synthetic",independence_attestation="synthetic",blind_attestation="synthetic"),
                "records":[dict(case_id=case,edits={"gold_sense_ids":['["s","a"]'],"evidence_source_ids":[sha]},
                                labels=dict.fromkeys(AXES,"unknown"),reason="synthetic",status="submitted")]})
        records=[submission("r1"),submission("r2")]
        state=run(packet,packet,exposure_raw,db,records)
        self.assertEqual(state["counts"]["reviewer_records"],2)
        self.assertEqual(state["counts"]["cases_with_two_records"],1)
        self.assertEqual(state["counts"]["missing_two_binary_labels"]["meaning"],96)
        self.assertFalse(state["human_gate"])
        self.assertFalse(state["fixed_test_freeze_allowed"])
        with self.assertRaises(ValueError):run(packet,packet,exposure_raw,db,[records[0],records[0]])
        with self.assertRaises(ValueError):run(packet,packet,exposure_raw,db,[records[0],submission("Ｒ1")])
        expanded=ex.canonical(intake.load_json(exposure_raw)+["synthetic extra exposure"])
        with self.assertRaises(ValueError):run(packet,packet,expanded,db,records)
        replay=run(packet,packet,expanded,db,records,anchored_previous=state)
        self.assertEqual(replay["records_by_case"],state["records_by_case"])
        with self.assertRaises(ValueError):run(packet,packet,expanded,db,[*records,submission("r3")],anchored_previous=state)
        with self.assertRaises(ValueError):run(packet,b"other",exposure_raw,db,records)
        db.close()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--intake");p.add_argument("--draft");p.add_argument("--pilot");p.add_argument("--exposures");p.add_argument("--db");p.add_argument("--submission",action="append",default=[]);p.add_argument("--adjudication");p.add_argument("--template",action="store_true");p.add_argument("--output");p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    require(all((a.intake,a.draft,a.pilot,a.exposures,a.db,a.output)),"missing arguments")
    raw=lambda x:read(ex.local_path(x))
    out=ex.output_path(a.output);require(not out.exists(),"output exists")
    expected=ex.canonical(intake.create_packet(raw(a.draft),raw(a.pilot)))
    db=sv.open_read(ex.local_path(a.db))
    packet_raw,exposure_raw=raw(a.intake),raw(a.exposures)
    try:result=run(packet_raw,expected,exposure_raw,db,[raw(x) for x in a.submission],raw(a.adjudication) if a.adjudication else None)
    finally:db.close()
    out.parent.mkdir(parents=True,exist_ok=True)
    if a.template:
        require(not a.submission and not a.adjudication,"template must not include reviews")
    payload=ex.canonical(template(packet_raw,exposure_raw) if a.template else result)
    with out.open("xb") as f:f.write(payload)
    print(json.dumps({**result["counts"],"sha256":intake.digest(payload),"human_gate":False,"fixed_test_freeze_allowed":False},sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())

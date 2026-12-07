"""Exercise the actual submission consumer using a synthetic in-memory corpus.
No real dictionary/model/evaluation/test payload or inference.
"""
import hashlib
import json
import sqlite3
import subprocess
import sys
import unittest
from collections import Counter
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import dev_review_form as form

PINS={
 "curation_workflow.py":"6ef4aced2bc842ef1d8537371dd7a420705e03c7",
 "dev_curation_intake.py":"c6953418191a18a4373f65dbcbb7c2a1f3e3909d",
 "eval_exposure_audit.py":"f19d70c19da59dec031dd214ea0fd5d64b1e9d57",
 "sqlite_vectors.py":"0bda9f86692695c64268f93eff9d04e7e10127e8",
 "bekko_reference.py":"f2384a27b275efda22cda94be0992b6c4882cdfa",
}
def blob(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def load_consumer():
    # The old product is unchanged; test against exact current public modules.
    source=HERE
    for name,pin in PINS.items():
        if blob((source/name).read_bytes())!=pin:
            raise ValueError("consumer source mismatch")
    import curation_workflow as cw
    return cw
class Test(unittest.TestCase):
    def test_render_and_unpinned_inputs(self):
        data=dict(intake_sha256="a"*64,exposures_sha256="b"*64,
                  corpus_sha256="c"*64,provenance_sha256="d"*64,
                  cases=[dict(case_id=f"synthetic-{s}-{i}",group_id=f"synthetic-g{s}-{i}",
                              primary_stratum=s,query=f"synthetic query {s}-{i}",note="")
                         for s in range(1,7) for i in range(16)])
        self.assertEqual(Counter(c["primary_stratum"] for c in data["cases"]),{s:16 for s in range(1,7)})
        script=(HERE/"dev_review_form.js").read_text(encoding="utf8")
        output=form.render(data,script).encode("utf8")
        self.assertEqual(output,form.render(data,script).encode("utf8"))
        self.assertIn(b"default-src 'none'",output)
        self.assertNotIn(b"gold_sense_ids\\\":null",output)
        with self.assertRaises(ValueError):
            form.prepare(b"{}",b"[]")
        self.assertNotIn("</script><img",form.render({"value":"</script><img src=x>"},script))
    def test_actual_consumer(self):
        cw=load_consumer()
        db=sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("CREATE TABLE senses(id INTEGER,source_id,sense_id,word,language,kind,gloss); CREATE TABLE snapshots(sha256,manifest); CREATE TABLE snapshot_senses(sha256,sense_row); CREATE TABLE approval_evidence(sense_row,evidence); CREATE TABLE approval_history(sense_id,revision);")
        sha="a"*64
        db.execute("INSERT INTO senses VALUES(1,'s','a','melbi','en','gismu','synthetic')")
        db.execute("INSERT INTO snapshots VALUES(?,?)",(sha,json.dumps({"sha256":sha,"source_id":"s"})))
        db.execute("INSERT INTO snapshot_senses VALUES(?,1)",(sha,))
        corpus,provenance,*_=cw.corpus(db)
        cases=[]
        for i in range(2):
            row=dict.fromkeys(cw.intake.FIELDS,None)
            row.update(case_id=f"synthetic-{i}",group_id=f"synthetic-g{i}",split="dev",primary_stratum=1,query=f"synthetic query {i}",language="ja",corpus_snapshot_id=corpus,adjudication_status="needs_human_curator")
            cases.append(row)
        raw=cw.ex.canonical(dict(provisional_corpus_sha256=corpus,provisional_provenance_sha256=provenance,cases=cases))
        exposure=cw.ex.canonical([c["query"] for c in cases])
        expected=cw.template(raw,exposure)
        data=dict(intake_sha256=expected["intake_sha256"],exposures_sha256=expected["exposures_sha256"],cases=cases)
        # Node executes the same JS used in the offline browser. Test-only actor and
        # test-only sense; do not emit an actual reviewer submission on disk.
        node=r"""
const assert=require("node:assert/strict");
const {emptyRecord,buildSubmission}=require("./dev_review_form.js");
const input=JSON.parse(require("node:fs").readFileSync(0,"utf8"));
const records=Object.fromEntries(input.cases.map(c=>[c.case_id,emptyRecord()]));
const reviewer={id:"synthetic-reviewer",competence_evidence_ref:"synthetic",independence_attestation:"synthetic",blind_attestation:"synthetic"};
assert.throws(()=>buildSubmission(input,reviewer,records),/1件以上/);
const r=records[input.cases[0].case_id];
r.status="submitted";r.reason="synthetic test only";
assert.throws(()=>buildSubmission(input,{...reviewer,id:""},records));
r.edits.gold_sense_ids="broken";assert.throws(()=>buildSubmission(input,reviewer,records));
r.edits.gold_sense_ids=JSON.stringify([JSON.stringify(["s","a"])]);
r.edits.evidence_source_ids=JSON.stringify(["a".repeat(64)]);
r.edits.expected_outcomes='["existing"]';r.edits.acceptable_alternatives="[]";
r.labels.meaning="pass";
const output=buildSubmission(input,reviewer,records);
assert.equal(output.records.length,1);
assert.deepEqual(output.records[0].edits.acceptable_alternatives,[]);
assert.ok(!("hard_negative_sense_ids" in output.records[0].edits));
assert.equal(output.records[0].labels.places,"unknown");
console.log(JSON.stringify(output));
"""
        p=subprocess.run(["node","-e",node],input=json.dumps(data).encode("utf8"),cwd=HERE,capture_output=True,check=True,timeout=30)
        actual=json.loads(p.stdout)
        self.assertEqual(set(actual),set(expected))
        self.assertEqual(actual["intake_sha256"],expected["intake_sha256"])
        self.assertEqual(actual["exposures_sha256"],expected["exposures_sha256"])
        self.assertEqual(set(actual["records"][0]),set(expected["records"][0]))
        state=cw.run(raw,raw,exposure,db,[p.stdout])
        self.assertEqual(state["counts"]["reviewer_records"],1)
        self.assertEqual(state["counts"]["provisional_resolutions"],0)
        self.assertEqual(state["formal_gold_groups"],0)
        self.assertFalse(state["human_gate"])
        self.assertFalse(state["gates_pass"])
        self.assertFalse(state["fixed_test_freeze_allowed"])
if __name__=="__main__":
    unittest.main(verbosity=2)

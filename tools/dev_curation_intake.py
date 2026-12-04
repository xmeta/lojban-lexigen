"""Convert the exposed dev96 draft to a full-field human curation packet.

No labels are inferred. This packet is intentionally NOT accepted by the
formal live-evaluation loader; a curator must resolve the missing fields,
source rights, group independence and corpus version before freeze.
"""
import argparse
import collections
import hashlib
import json
import unittest

import eval_exposure_audit as exposure

FIELDS = ("case_id", "group_id", "split", "primary_stratum", "tags", "query", "language",
          "optional_context", "corpus_snapshot_id", "gold_sense_ids", "acceptable_alternatives",
          "gold_component_sets", "hard_negative_sense_ids", "expected_outcomes", "place_rubric",
          "evidence_source_ids", "adjudication_status")
UNLABELLED = ("tags", "gold_sense_ids", "acceptable_alternatives", "gold_component_sets",
              "hard_negative_sense_ids", "expected_outcomes", "place_rubric", "evidence_source_ids")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_hash(value):
    return isinstance(value, str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)


def load_json(raw):
    return json.loads(raw.decode("utf8"),object_pairs_hook=exposure.unique_object,parse_constant=exposure.reject_constant)


def create_packet(draft_raw, pilot_raw):
    draft,pilot=load_json(draft_raw),load_json(pilot_raw)
    extracted=exposure.extract("draft",draft)
    exposure.extract("pilot",pilot)
    identity=pilot["summary"]
    corpus,provenance=identity.get("corpus_sha256"),identity.get("provenance_sha256")
    if not valid_hash(corpus) or not valid_hash(provenance):
        raise ValueError("missing provisional corpus identity")
    cases=[];notes={};groups=set();queries=set();counts=collections.Counter()
    for row,(query,group) in zip(draft["groups"],extracted):
        stratum=row.get("draft_primary_stratum")
        if type(stratum) is not int or not 1<=stratum<=6 or row.get("language")!="ja":
            raise ValueError("invalid draft stratum or language")
        if not isinstance(query,str) or "\0" in query or not exposure.normalized(query) or group in groups or exposure.normalized(query) in queries:
            raise ValueError("duplicate or invalid draft query/group")
        if row.get("independence_status")!="unreviewed" or row.get("adjudication_status")!="needs_human_curator":
            raise ValueError("unexpected draft adjudication status")
        note=row.get("review_context")
        if not isinstance(note,str) or not note.strip():
            raise ValueError("missing original curator note")
        groups.add(group);queries.add(exposure.normalized(query));counts[stratum]+=1
        case={field:None for field in FIELDS}
        case.update(case_id=group+"-01",group_id=group,split="dev",primary_stratum=stratum,
                    query=query,language="ja",corpus_snapshot_id=corpus,adjudication_status="needs_human_curator")
        cases.append(case)
        notes[group]=note
    if counts!=collections.Counter({s:16 for s in range(1,7)}):
        raise ValueError("expected 16 draft groups in each stratum")
    return {"schema":"dev_curation_intake_v1_not_formal", "scope":"exposed development only",
            "draft_sha256":digest(draft_raw), "pilot_sha256":digest(pilot_raw),
            "provisional_corpus_sha256":corpus,"provisional_provenance_sha256":provenance,
            "cases":cases,"curator_notes_by_group":notes,
            "null_field_policy":"Unknown/unadjudicated; never interpret null as an empty gold set or a negative result.",
            "curator_actions":{"primary_stratum":"confirm or reassign with reason; maintain group counts after adjudication",
                 "optional_context":"supply actual input context separately; notes are not input context",
                 "gold_sense_ids":"canonical JSON [source_id,sense_id] strings; verify against provisional corpus",
                 "acceptable_alternatives":"separately adjudicate permitted senses; do not treat surface equality as semantic equivalence",
                 "gold_component_sets":"ordered component alternatives and relation evidence; human adjudication required",
                 "hard_negative_sense_ids":"adjudicate contrast and item direction; verify real sense IDs",
                 "expected_outcomes":"adjudicate existing/compose/ambiguous/abstain or other protocol-approved outcomes",
                 "place_rubric":"assess role/order/correspondence/omission; supply explicit evidence",
                 "evidence_source_ids":"source identifiers and provenance must be checked",
                 "group_independence":"audit paraphrases/translations/antonyms and prior exposure; not implied by distinct strings"},
            "counts":{"development_groups":len(cases),"formal_gold_groups":0,"fixed_test_groups_created":0,
                      "unadjudicated_groups":len(cases),"draft_groups_by_stratum":dict(sorted(counts.items()))},
            "formal_loader_compatible":False,"human_gate":False,"gates_pass":False,"fixed_test_freeze_allowed":False}


class Tests(unittest.TestCase):
    def fixture(self):
        rows=[dict(group_id=f"g-{s}-{i}",split="dev",draft_primary_stratum=s,query=f"q{s}-{i}",
                   language="ja",gold_sense_ids=None,hard_negative_sense_ids=None,development_visible=True,
                   exclude_from_fixed_test=True,independence_status="unreviewed",adjudication_status="needs_human_curator",
                   review_context="synthetic curator note") for s in range(1,7) for i in range(16)]
        draft=dict(status="draft_not_frozen",fixed_test_groups_created=0,groups=rows)
        pilot=dict(summary=dict(scope="authored_dev_pilot_not_formal_gold",human_gate=False,gates_pass=False,
                                corpus_sha256="a"*64,provenance_sha256="b"*64),records=[dict(group_id="g",query="q")])
        return draft,pilot
    def test_unadjudicated(self):
        d,p=self.fixture();x=create_packet(exposure.canonical(d),exposure.canonical(p))
        self.assertEqual(x["counts"]["development_groups"],96)
        self.assertTrue(all(set(c)==set(FIELDS) and all(c[k] is None for k in UNLABELLED) for c in x["cases"]))
        self.assertFalse(x["fixed_test_freeze_allowed"])
        self.assertFalse(x["formal_loader_compatible"])
    def test_refuse_mutated_input(self):
        d,p=self.fixture();d["groups"][0]["gold_sense_ids"]=["fake"]
        with self.assertRaises(ValueError):create_packet(exposure.canonical(d),exposure.canonical(p))
        d,p=self.fixture();d["groups"][0]["query"]=d["groups"][1]["query"]
        with self.assertRaises(ValueError):create_packet(exposure.canonical(d),exposure.canonical(p))
        d,p=self.fixture();p["summary"]["corpus_sha256"]="missing"
        with self.assertRaises(ValueError):create_packet(exposure.canonical(d),exposure.canonical(p))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--draft");p.add_argument("--pilot");p.add_argument("--output");p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not all((a.draft,a.pilot,a.output)):p.error("draft, pilot and output required")
    out=exposure.output_path(a.output)
    inputs=[exposure.local_path(x) for x in (a.draft,a.pilot)]
    if out.exists() or out in inputs:raise ValueError("output already exists")
    if any(x.stat().st_size>exposure.MAX_BYTES for x in inputs):raise ValueError("oversized input")
    packet=create_packet(*(x.read_bytes() for x in inputs))
    payload=exposure.canonical(packet)
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("xb") as f:f.write(payload)
    print(json.dumps(dict(packet["counts"],sha256=digest(payload),fixed_test_freeze_allowed=False),sort_keys=True))
    return 0


if __name__=="__main__":raise SystemExit(main())

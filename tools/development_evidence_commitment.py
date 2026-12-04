"""Fixed exposed-development commitment; no arbitrary input or private test CLI."""
import argparse
import json
import sys
import unittest
from pathlib import Path
import dev_evaluation as de
import eval_exposure_audit as ex
import morphology_review_import as mr
import preregistration_preflight as pre

ROOT=ex.ROOT
I=".local-slice-i/e2e-i-v1/"
H=".local-slice-h/"
G=".local-slice-g/"
PINS={
    "r3":(I+"dev-evaluation-r3.json","706e978b32f9698395c5b6b6b2cc73ec24b4c0f09ca37441d9ea3ac16364f2c5"),
    "r2":(H+"dev-evaluation-r2.json","08bb8f40b224a5b76f6e6b4dce5734ebf1d09b59a194fa6205a3e87cbace6522"),
    "r1":(H+"dev-evaluation-r1.json","f842e8f0efc0f4a5360d0b2e81c3ae178e8e6fcdc151bdcb395c8555be3d2b80"),
    "g":(G+"curation-state-v2.json","c7ec296683797abb399cc074af72879008fb53964043158cefa5e2a466ecba9d"),
    "intake":(G+"dev-curation-intake.json","283e266d35276507d25024f3a67ce53195dbb0324ac6a547cd71a2cbae697e3d"),
    "exposure_v5":(I+"exposures-v5.json","3160b5118c4680c9797365a3f7682756400bda428c6fafe1e6530117c1ab7b68"),
    "audit_v5":(I+"exposure-audit-v5.json","f8dc33c38f3b880fafd1602e16a3e929a83795958c640a43e22c603f661170d1"),
    "exposure_v6":(I+"exposures-v6.json","2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791"),
    "audit_v6":(I+"exposure-audit-v6.json","9dd558a46d010fc52f0f6b7d93ecbfea5db5ddb62952c3111ef0d47f8a2abb81"),
    "morphology_review":(H+"morphology-review-initial.json","619e52d064d288e01cdcaa8975c8915a85491b4bcd48c8def93b6fd4765af220"),
    "morphology_packet":(G+"morphology-curation159.json","d94497462d9f40c321061ac3eacbe206c769d2fa07ff4e51bfa88964b7636d94"),
    "db":(".local-slice-c-dictionary/store.sqlite","a44da37f42865ba7a112bbcbe52e98603f4a7dee1912b32d6cc6da84aa6ca17a"),
}
PREVIOUS_OUTPUT=".local-slice-j/commitment-v1/development-commitment.json"
PREVIOUS_SHA="4af97986a7fb25c91434f147aae1d15e42687ebe97cbb6d628b116a5c5e5f56f"
OUTPUT=".local-slice-j/commitment-v2/development-commitment.json"

def require(ok):
    if not ok:raise ValueError("fixed development evidence mismatch")

def parse(raw):
    return json.loads(raw.decode("utf8"),object_pairs_hook=ex.unique_object,parse_constant=ex.reject_constant)

def read_pin(key):
    path,digest=PINS[key]
    p=ex.local_path(path)
    require(p==ROOT/path)
    with p.open("rb") as f:raw=f.read(ex.MAX_BYTES+1)
    require(len(raw)<=ex.MAX_BYTES and ex.sha(raw)==digest)
    return raw

def exposure_check(old,new,old_audit,new_audit,old_sha,new_sha,retained):
    require(all(isinstance(xs,list) and all(isinstance(x,str) for x in xs) and len(xs)==len(set(xs)) for xs in (old,new,retained)))
    require(set(old)==set(retained) and set(old)<=set(new))
    for xs,a,d in ((old,old_audit,old_sha),(new,new_audit,new_sha)):
        require(a["registry_sha256"]==d and a["fixed_test_created"] is False and a["fixed_test_freeze_allowed"] is False)
        groups=a["groups"]
        occurrences=[o for g in groups for o in g["occurrences"]]
        require(set(o["text"] for o in occurrences)==set(xs))
        require(all(ex.normalized(o["text"])==g["normalized"] for g in groups for o in g["occurrences"]))
        require(len({g["normalized"] for g in groups})==len(groups))
        c=a["counts"]
        require(c["unique_exact"]==len(xs) and c["unique_normalized"]==len(groups)
                and c["occurrences"]==len(occurrences))
        # eval_exposure_audit.inventory defines duplicates by normalized
        # groups, not exact text. Exact duplicates are a separate statistic.
        require(c["duplicate_occurrences"]==len(occurrences)-len(groups))
    return len(new)-len(old)

def morphology_check(packets,review,packet_sha):
    expected=mr.ingest(packets,packet_sha,[],[])
    require(review==expected)
    return dict(packets=len(packets),reviewers=review["reviewer_count"],
                adjudications=review["packet_count"]-review["missing_adjudications"],
                missing_reviews=review["missing_minimum_reviews"],missing_adjudications=review["missing_adjudications"])

def build():
    raw={k:read_pin(k) for k in PINS if k!="db"}
    d={k:parse(v) for k,v in raw.items()}
    chain=de.verify_ancestry(raw["r3"],PINS["r3"][1],[raw[k] for k in ("r2","r1","g")])
    require(chain==[PINS[k][1] for k in ("r3","r2","r1","g")])
    require(d["r3"]["verified_ancestor_sha256"]==chain[1:])
    packet=d["intake"]
    require(packet["counts"]["development_groups"]==96 and packet["counts"]["fixed_test_groups_created"]==0)
    states=[d[k]["curation"] for k in ("r3","r2","r1")]+[d["g"]]
    read_pin("db")
    db=de.sv.open_read(ex.local_path(PINS["db"][0]))
    try:
        for state in states:
            require(state["intake_sha256"]==PINS["intake"][1])
            counts=de.verify_curation_records(state,packet,db)
            require(counts["cases"]==96 and counts["corpus_rows"]==15685 and counts["unresolved_groups"]==96
                    and counts["reviewer_records"]==counts["provisional_resolutions"]==counts["cases_with_two_records"]==0)
    finally:db.close()
    read_pin("db")
    head=states[0]
    require(head["exposures_sha256"]==PINS["exposure_v5"][1])
    delta=exposure_check(d["exposure_v5"],d["exposure_v6"],d["audit_v5"],d["audit_v6"],
                         PINS["exposure_v5"][1],PINS["exposure_v6"][1],head["exposure_registry"])
    require(len(d["exposure_v5"])==460 and len(d["exposure_v6"])==467 and delta==7)
    morph=morphology_check(d["morphology_packet"]["packets"],d["morphology_review"],PINS["morphology_packet"][1])
    require(morph==dict(packets=159,reviewers=0,adjudications=0,missing_reviews=318,missing_adjudications=159))
    return dict(schema_version=1,commitment_revision=2,previous_commitment_sha256=PREVIOUS_SHA,
                hashes={k:v[1] for k,v in sorted(PINS.items())}|{
                "corpus":head["corpus_sha256"],"provenance":head["provenance_sha256"]},
                development=dict(groups=96,corpus_rows=15685,reviewer_records=0,provisional_resolutions=0,
                                 unresolved_groups=96,formal_gold_groups=0,missing_two_binary_labels=counts["missing_two_binary_labels"]),
                exposure=dict(previous_unique=460,current_unique=467,added=delta,occurrences=d["audit_v6"]["counts"]["occurrences"],
                              normalized_unique=466,reported_duplicate_occurrences=133,
                              recomputed_exact_duplicate_occurrences=132,
                              recomputed_normalized_duplicate_occurrences=133,
                              audit_normalized_duplicate_count_consistent=True),
                morphology=morph,history_revisions=3,formal_gate_pass=False,freeze_allowed=False,
                expert_verified=False,independent_custody_verified=False,rights_verified=False,
                semantic_leakage_verified=False,exposure_completeness_verified=False,
                private_test_accessed=False,private_test_created=False)

class Tests(unittest.TestCase):
    def test_morph(self):
        packets=[dict(source_id="a",sense_id="b",kind="gismu")]
        pin="a"*64; r=mr.ingest(packets,pin,[],[])
        self.assertEqual(morphology_check(packets,r,pin)["missing_reviews"],2)
        r["missing_minimum_reviews"]=0
        with self.assertRaises(ValueError):morphology_check(packets,r,pin)
    def test_exposure(self):
        def audit(xs,h):
            return dict(registry_sha256=h,fixed_test_created=False,fixed_test_freeze_allowed=False,
                        groups=[dict(normalized=x,occurrences=[dict(text=x)]) for x in xs],
                        counts=dict(unique_exact=len(xs),unique_normalized=len(xs),occurrences=len(xs),duplicate_occurrences=0))
        self.assertEqual(exposure_check(["a"],["a","b"],audit(["a"],"a"),audit(["a","b"],"b"),"a","b",["a"]),1)
        with self.assertRaises(ValueError):exposure_check(["a"],["b"],audit(["a"],"a"),audit(["b"],"b"),"a","b",["a"])
    def test_normalized_duplicates(self):
        old=dict(registry_sha256="a",fixed_test_created=False,fixed_test_freeze_allowed=False,
                 groups=[dict(normalized="a",occurrences=[dict(text="a")])],
                 counts=dict(unique_exact=1,unique_normalized=1,occurrences=1,duplicate_occurrences=0))
        new=dict(registry_sha256="b",fixed_test_created=False,fixed_test_freeze_allowed=False,
                 groups=[dict(normalized="a",occurrences=[dict(text="a"),dict(text="A")])],
                 counts=dict(unique_exact=2,unique_normalized=1,occurrences=2,duplicate_occurrences=1))
        self.assertEqual(exposure_check(["a"],["a","A"],old,new,"a","b",["a"]),1)
        new["counts"]["duplicate_occurrences"]=0
        with self.assertRaises(ValueError):exposure_check(["a"],["a","A"],old,new,"a","b",["a"])

def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    try:
        out=ex.output_path(OUTPUT)
        require(out==ROOT/OUTPUT and not out.exists() and not out.is_symlink())
        previous=ex.local_path(PREVIOUS_OUTPUT)
        require(previous==ROOT/PREVIOUS_OUTPUT and ex.sha(previous.read_bytes())==PREVIOUS_SHA)
        data=build();raw=ex.canonical(data)
        require(ex.sha(previous.read_bytes())==PREVIOUS_SHA)
        out.parent.mkdir(parents=True,exist_ok=True)
        with out.open("xb") as f:f.write(raw)
        print(json.dumps(dict(development_commitment_sha256=ex.sha(raw),formal_gate_pass=False),sort_keys=True))
        return 0
    except (ValueError,OSError,KeyError,TypeError):
        print("Development commitment refused",file=sys.stderr);return 1

if __name__=="__main__":sys.exit(main())

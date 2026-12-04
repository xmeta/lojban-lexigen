"""Local-only morphology review intake; no certification or dictionary writes."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys
import unittest
import tempfile
import normalize_community as norm
import morphology_curation as cur

PACKET_SHA="d94497462d9f40c321061ac3eacbe206c769d2fa07ff4e51bfa88964b7636d94"
DECISIONS={"accept","reject","hold"}
MAX_BYTES=8*1024**2
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")

def exact(obj,keys):
    if not isinstance(obj,dict) or set(obj)!=set(keys):
        raise ValueError("invalid submission schema")

def actor(value):
    if not isinstance(value,str) or not ID.fullmatch(value):
        raise ValueError("invalid actor ID")
    return value.casefold()

def reason(value):
    if not isinstance(value,str) or not value.strip() or len(value)>4096 or "\0" in value:
        raise ValueError("missing or invalid rationale")

def key(row):
    if not isinstance(row["source_id"],str) or not isinstance(row["sense_id"],str):
        raise ValueError("invalid source/sense identity")
    return row["source_id"],row["sense_id"]

def pinned_packets():
    root=norm.ROOT
    doc=cur.checked(root/".local-slice-g/morphology-curation159.json",PACKET_SHA)
    directory=root/".local-slice-f/dictionary-audit-node26"
    summary=cur.checked(directory/"summary.json",cur.SUMMARY_SHA)
    packets=[]
    for lang,source in sorted(norm.SOURCES.items()):
        original=cur.checked(root/".local-source-audit"/source["filename"],source["sha256"])
        if len(original)!=source["count"]:raise ValueError("source count mismatch")
        rows=cur.checked(directory/f"{lang}-audit.json",cur.AUDIT_SHA[lang])
        packets.extend(cur.reconcile(lang,original,rows,summary["results"][lang]))
    packets.sort(key=lambda r:(r["source_id"],r["sense_id"]))
    if len(packets)!=159 or doc["packets"]!=packets:
        raise ValueError("packet reconstruction mismatch")
    return packets

def ingest(packets, packet_sha, reviews, adjudications):
    keys={key(p):p for p in packets}
    if len(keys)!=len(packets):raise ValueError("duplicate packet")
    by_key=defaultdict(list); actors=set(); review_hashes=set()
    for raw in reviews:
        if len(raw)>MAX_BYTES:raise ValueError("oversized review")
        digest=norm.sha(raw); d=norm.read_json(raw)
        exact(d,{"schema_version","packet_sha256","reviewer_id","reviews"})
        if type(d["schema_version"]) is not int or d["schema_version"]!=1 or d["packet_sha256"]!=packet_sha:
            raise ValueError("review packet binding mismatch")
        who=actor(d["reviewer_id"])
        if who in actors or digest in review_hashes:
            raise ValueError("duplicate reviewer submission")
        actors.add(who); review_hashes.add(digest)
        if not isinstance(d["reviews"],list) or not d["reviews"]:
            raise ValueError("empty review submission")
        seen=set()
        for r in d["reviews"]:
            exact(r,{"source_id","sense_id","decision","reason"})
            k=key(r)
            if k not in keys or k in seen or r["decision"] not in DECISIONS:
                raise ValueError("unknown/duplicate review or decision")
            seen.add(k);reason(r["reason"])
            by_key[k].append(dict(reviewer_id=who,review_sha256=digest,decision=r["decision"],reason=r["reason"]))
    finals={}; adjudicator_ids=set()
    for raw in adjudications:
        if len(raw)>MAX_BYTES:raise ValueError("oversized adjudication")
        d=norm.read_json(raw);digest=norm.sha(raw)
        exact(d,{"schema_version","packet_sha256","adjudicator_id","adjudications"})
        if type(d["schema_version"]) is not int or d["schema_version"]!=1 or d["packet_sha256"]!=packet_sha:
            raise ValueError("adjudication packet binding mismatch")
        who=actor(d["adjudicator_id"])
        if who in actors or who in adjudicator_ids:
            raise ValueError("adjudicator must have distinct identity")
        adjudicator_ids.add(who)
        if not isinstance(d["adjudications"],list) or not d["adjudications"]:
            raise ValueError("empty adjudication submission")
        for r in d["adjudications"]:
            exact(r,{"source_id","sense_id","decision","reason","review_sha256s"})
            k=key(r)
            if k not in keys or k in finals or r["decision"] not in DECISIONS:
                raise ValueError("invalid adjudication identity or decision")
            expected=sorted(v["review_sha256"] for v in by_key[k])
            if len(expected)<2 or not isinstance(r["review_sha256s"],list) or sorted(r["review_sha256s"])!=expected:
                raise ValueError("adjudication requires all bound reviews and two reviewers")
            reason(r["reason"])
            finals[k]=dict(adjudicator_id=who,adjudication_sha256=digest,decision=r["decision"],
                           reason=r["reason"],review_sha256s=expected)
    entries=[];counts=Counter()
    for k,p in sorted(keys.items()):
        rs=sorted(by_key[k],key=lambda r:r["reviewer_id"])
        decisions={r["decision"] for r in rs}
        state=("missing_reviews" if len(rs)<2 else "disagreement" if len(decisions)>1 else
               "hold" if decisions=={"hold"} else "agreement_pending_adjudication")
        counts[state]+=1
        f=finals.get(k)
        if f:counts["adjudication_submitted"]+=1
        entries.append(dict(source_id=k[0],sense_id=k[1],kind=p["kind"],reviews=rs,
                            review_state=state,missing_minimum_reviews=max(0,2-len(rs)),
                            adjudication=f,final_morphology_status="unknown",
                            expert_verified=False,redistribution_verified=False,adopted=False))
    return dict(schema_version=1,packet_sha256=packet_sha,local_only=True,
                expert_verified=False,independence_verified=False,redistribution_verified=False,
                dictionary_modified=False,adoption_allowed=False,counts=dict(counts),
                packet_count=len(entries),reviewer_count=len(actors),adjudicator_count=len(adjudicator_ids),
                missing_minimum_reviews=sum(e["missing_minimum_reviews"] for e in entries),
                missing_adjudications=len(entries)-len(finals),entries=entries)

def local(path):
    p=(norm.ROOT/path).resolve()
    parts=p.relative_to(norm.ROOT.resolve()).parts
    if len(parts)<2 or parts[0]!=".local-slice-h":raise ValueError("slice H local path required")
    return p

def read_submission(path):
    p=local(path)
    if not p.is_file() or p.stat().st_size>MAX_BYTES:raise ValueError("missing or oversized submission")
    return p.read_bytes()

def run(output,reviews,adjudications):
    out=local(output)
    if out.exists() or out.is_symlink():raise ValueError("output already exists")
    data=ingest(pinned_packets(),PACKET_SHA,[read_submission(p) for p in reviews],
                [read_submission(p) for p in adjudications])
    payload=norm.json_bytes(data)
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("xb") as f:f.write(payload)
    print(json.dumps({**{k:v for k,v in data.items() if k!="entries"},"sha256":norm.sha(payload)},sort_keys=True))

class Tests(unittest.TestCase):
    p=[dict(source_id="fixture",sense_id="en:1",kind="gismu")]
    def review(self,who,decision="accept",**updates):
        row=dict(source_id="fixture",sense_id="en:1",decision=decision,reason="synthetic")|updates
        return norm.json_bytes(dict(schema_version=1,packet_sha256=PACKET_SHA,reviewer_id=who,reviews=[row]))
    def final(self,rs,who="c",**updates):
        row=dict(source_id="fixture",sense_id="en:1",decision="hold",reason="synthetic",
                 review_sha256s=[norm.sha(r) for r in rs])|updates
        return norm.json_bytes(dict(schema_version=1,packet_sha256=PACKET_SHA,adjudicator_id=who,adjudications=[row]))
    def test_missing(self):
        d=ingest(self.p,PACKET_SHA,[],[])
        self.assertEqual(d["missing_minimum_reviews"],2)
        self.assertEqual(d["missing_adjudications"],1)
        self.assertFalse(d["adoption_allowed"])
    def test_disagreement_and_binding(self):
        rs=[self.review("a"),self.review("b","reject")]
        d=ingest(self.p,PACKET_SHA,rs,[self.final(rs)])
        self.assertEqual(d["counts"]["disagreement"],1)
        self.assertEqual(d["entries"][0]["adjudication"]["decision"],"hold")
        self.assertEqual(d["entries"][0]["final_morphology_status"],"unknown")
        self.assertFalse(d["entries"][0]["adopted"])
    def test_invalid_reviews(self):
        for rs in ([self.review("a"),self.review("A")],[self.review("a",sense_id="fake")],
                   [self.review("a",reason="")],[self.review("a","invented")]):
            with self.assertRaises(ValueError):ingest(self.p,PACKET_SHA,rs,[])
    def test_invalid_adjudication(self):
        rs=[self.review("a"),self.review("b")]
        for f in (self.final(rs,who="A"),self.final(rs,review_sha256s=["0"*64]),
                  self.final(rs,reason=""),self.final(rs,sense_id="fake")):
            with self.assertRaises(ValueError):ingest(self.p,PACKET_SHA,rs,[f])
        with self.assertRaises(ValueError):ingest(self.p,PACKET_SHA,rs[:1],[self.final(rs[:1])])
    def test_hold(self):
        rs=[self.review("a","hold"),self.review("b","hold")]
        self.assertEqual(ingest(self.p,PACKET_SHA,rs,[])["counts"]["hold"],1)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output");p.add_argument("--review",action="append",default=[])
    p.add_argument("--adjudication",action="append",default=[])
    p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.output:p.error("--output required")
    try:run(a.output,a.review,a.adjudication)
    except (ValueError,OSError,TypeError,KeyError):
        print("Morphology review import refused",file=sys.stderr);return 1
    return 0

if __name__=="__main__":sys.exit(main())

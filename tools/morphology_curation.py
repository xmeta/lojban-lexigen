"""Offline human-curation intake for the pinned Node26 comparison.

This is not morphology certification. No individual words are printed.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import unittest
import tempfile
import normalize_community as norm
import audit_dictionary as audit

SUMMARY_SHA = "1e06deb46e0e7add4e60076098286486c609eb3b220584c3420711142ef80a51"
AUDIT_SHA = {
    "ja": "7cf0257ca3f24b06974545c2981f700fe86f0d5289501c6ca92ccd543df5c116",
    "en": "723c352655907b683bec533a8e26920e841ec24acc3053e7f24002e342343c6b",
}
STATUS = {"exact_match","unknown","parser_rejected","type_or_token_disagreement","surface_disagreement"}
TARGET = {"noncanonical_excluded","disputed_excluded","disputed_retained","unknown_excluded","unknown_retained"}
KEYS = {"definition_id","kind","word","parser_status","classification","valid_definition"}

def checked(path, expected):
    if not path.is_file() or path.stat().st_size > 32*1024**2:
        raise ValueError("missing or oversized input")
    raw=path.read_bytes()
    if norm.sha(raw)!=expected:
        raise ValueError("pinned input digest mismatch")
    return norm.read_json(raw)

def reconcile(language, original, rows, summary):
    source=norm.SOURCES[language]
    if not isinstance(original,list) or not isinstance(rows,list):
        raise ValueError("invalid input structure")
    ids=set(); eligible={}
    for x in original:
        ident=x["definition_id"]
        if type(ident) is not int or ident<=0 or ident in ids:
            raise ValueError("invalid raw identity")
        ids.add(ident)
        if x["word_type"] in norm.KINDS:
            eligible[ident]=x
    if len(rows)!=len(eligible) or summary["total"]!=len(eligible):
        raise ValueError("incomplete audit coverage")
    seen=set();counts=Counter();packet=[]
    for row in rows:
        if not isinstance(row,dict) or set(row)!=KEYS:
            raise ValueError("unexpected audit schema")
        ident=row["definition_id"]
        if type(ident) is not int or ident in seen or ident not in eligible:
            raise ValueError("invalid audit identity")
        seen.add(ident)
        x=eligible[ident]
        kind,word,status=row["kind"],row["word"],row["parser_status"]
        if kind!=x["word_type"] or word!=x["word"] or status not in STATUS:
            raise ValueError("audit/raw mismatch")
        label=audit.classify(word,status)
        valid=norm.valid_definition(x.get("definition"))
        if row["classification"]!=label or row["valid_definition"] is not valid:
            raise ValueError("classification or definition flag mismatch")
        counts[kind,label]+=1
        if label=="recoverable_excluded" and valid:
            counts[kind,"recoverable_valid_definition"]+=1
        if label in TARGET:
            packet.append(dict(source_id=source["source_id"],sense_id=f"{language}:{ident}",
                language=language,kind=kind,word=word,parser_evidence=dict(status=status,
                    classification=label,valid_definition=valid,comparison_only=True),
                morphology_status="unknown",syntax_status="unknown",
                human_adjudication=None,human_reviewer=None,human_rationale=None,
                redistribution_verified=False))
    if seen!=set(eligible):
        raise ValueError("missing audit rows")
    expected=[dict(kind=k,status=s,count=v) for (k,s),v in sorted(counts.items())]
    if summary["counts"]!=expected:
        raise ValueError("summary counts mismatch")
    return packet

def build(output):
    root=norm.ROOT
    directory=root/".local-slice-f"/"dictionary-audit-node26"
    out=(root/output).resolve()
    parts=out.relative_to(root.resolve()).parts
    if len(parts)<2 or parts[0]!=".local-slice-g" or out.exists() or out.is_symlink():
        raise ValueError("new slice G local output required")
    summary=checked(directory/"summary.json",SUMMARY_SHA)
    if (summary["node_version"]!="v26.14.0" or summary["declared_node_requirement_met"] is not True
            or summary["parser_lock_sha256"]!=audit.LOCK_SHA or summary["scope"]!="exploratory_not_certified"
            or set(summary["results"])!=set(norm.SOURCES)):
        raise ValueError("unexpected audit provenance")
    packets=[];inputs={}
    for language,source in sorted(norm.SOURCES.items()):
        s=summary["results"][language]
        if s["raw_sha256"]!=source["sha256"] or s["audit_sha256"]!=AUDIT_SHA[language]:
            raise ValueError("summary digest mismatch")
        original=checked(root/".local-source-audit"/source["filename"],source["sha256"])
        if len(original)!=source["count"]:raise ValueError("raw count mismatch")
        rows=checked(directory/f"{language}-audit.json",AUDIT_SHA[language])
        packets.extend(reconcile(language,original,rows,s))
        inputs[language]=dict(raw_sha256=source["sha256"],audit_sha256=AUDIT_SHA[language],
            raw_count=len(original),audit_count=len(rows),source_id=source["source_id"],
            canonical_url=source["canonical_url"],revision=source["revision"])
    packets.sort(key=lambda r:(r["source_id"],r["sense_id"]))
    counts=Counter(r["parser_evidence"]["classification"] for r in packets)
    if counts!=Counter({"noncanonical_excluded":156,"disputed_excluded":3}):
        raise ValueError("unexpected fixed packet count")
    payload=norm.json_bytes(dict(schema_version=1,scope="human_curation_intake_not_certified",
        summary_sha256=SUMMARY_SHA,inputs=inputs,node_version="v26.14.0",parser="lojban@2.0.48",
        parser_lock_sha256=audit.LOCK_SHA,parser_rerun=False,
        syntax_parser_status="not_verified",redistribution_verified=False,local_only=True,
        human_adjudication_required=True,counts=dict(counts),packets=packets))
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("xb") as f:f.write(payload)
    print(json.dumps(dict(packet_count=len(packets),counts=dict(counts),sha256=norm.sha(payload),
        summary_sha256=SUMMARY_SHA,inputs=inputs,human_adjudicated=0),sort_keys=True))

class Tests(unittest.TestCase):
    def fixture(self):
        original=[dict(definition_id=1,word_type="fu'ivla",word=".asparagi",definition="fixture",user="private")]
        rows=[dict(definition_id=1,kind="fu'ivla",word=".asparagi",parser_status="exact_match",
                   classification="noncanonical_excluded",valid_definition=True)]
        summary=dict(total=1,counts=[dict(kind="fu'ivla",status="noncanonical_excluded",count=1)])
        return original,rows,summary
    def test_packet(self):
        a,b,c=self.fixture()
        p=reconcile("en",a,b,c)[0]
        self.assertIsNone(p["human_adjudication"])
        self.assertEqual(p["morphology_status"],"unknown")
        self.assertNotIn("private",json.dumps(p))
    def test_tamper(self):
        for field,value in (("word","fake"),("kind","lujvo"),("definition_id",2),("classification","agreement_retained"),("valid_definition",False)):
            a,b,c=self.fixture();b[0][field]=value
            with self.assertRaises(ValueError):reconcile("en",a,b,c)
    def test_missing_duplicate(self):
        a,b,c=self.fixture()
        for rows in ([],b+b):
            with self.assertRaises(ValueError):reconcile("en",a,rows,c)
    def test_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"input";p.write_bytes(b"[]")
            self.assertEqual(checked(p,norm.sha(b"[]")),[])
            with self.assertRaises(ValueError):checked(p,"0"*64)
            with self.assertRaises(ValueError):checked(p.with_name("absent"),"0"*64)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output");p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.output:p.error("--output required")
    try:build(a.output)
    except (ValueError,OSError,KeyError,TypeError):
        print("Morphology curation refused: input or output validation failed",file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":sys.exit(main())

"""Derive a separate local-only comparison snapshot from bound parser evidence.
Parser agreement is not formal CLL certification. Do not distribute these rows.
"""
import argparse, collections, json, sys, unittest
import audit_dictionary as audit
import normalize_community as norm
import bekko_reference as ref

STATUSES={"exact_match","unknown","parser_rejected","type_or_token_disagreement","surface_disagreement"}
def derive(data, evidence, language):
    expected={}; ids=set()
    for x in data:
        ident=x.get("definition_id")
        if type(ident) is not int or ident<=0 or ident in ids:raise ValueError("invalid source identity")
        ids.add(ident)
        if x["word_type"] in norm.KINDS:expected[ident]=x
    observed={};counts=collections.Counter()
    for e in evidence:
        if set(e)!={"definition_id","kind","word","parser_status","classification","valid_definition"}:
            raise ValueError("invalid evidence schema")
        i=e["definition_id"]
        if type(i) is not int or i not in expected or i in observed:raise ValueError("invalid evidence ID")
        x=expected[i]
        if e["word"]!=x.get("word") or e["kind"]!=x["word_type"] or e["parser_status"] not in STATUSES:
            raise ValueError("evidence/source mismatch")
        label=audit.classify(x["word"],e["parser_status"])
        if e["classification"]!=label or type(e["valid_definition"]) is not bool or e["valid_definition"]!=norm.valid_definition(x.get("definition")):
            raise ValueError("contradictory evidence")
        observed[i]=label
    if set(observed)!=set(expected):
        raise ValueError("incomplete evidence; unknown inputs require separate adjudication")
    rows=[]
    for i,x in expected.items():
        label=observed[i]
        if label not in ("agreement_retained","recoverable_excluded"):
            counts[label]+=1;continue
        if not norm.valid_definition(x.get("definition")):
            counts["invalid_definition"]+=1;continue
        rows.append(dict(source_id=norm.SOURCES[language]["source_id"],sense_id=f"{language}:{i}",
                         word=x["word"],language=language,kind=x["word_type"],gloss=x["definition"].strip()))
        counts[label]+=1
    if not rows:raise ValueError("no agreed rows")
    return rows,dict(counts)

def convert(a):
    if not a.confirm_local_use:raise ValueError("explicit local-use confirmation required")
    source=norm.SOURCES[a.source]; evidence_dir=ref.local_path(a.audit);out=ref.local_path(a.output)
    summary=norm.read_json((evidence_dir/"summary.json").read_bytes())
    if summary["scope"]!="exploratory_not_certified" or summary["parser_lock_sha256"]!=audit.LOCK_SHA:
        raise ValueError("unknown evidence profile")
    s=summary["results"][a.source];raw=(norm.ROOT/".local-source-audit"/source["filename"]).read_bytes()
    data=norm.read_json(raw);eb=(evidence_dir/(a.source+"-audit.json")).read_bytes()
    if norm.sha(raw)!=source["sha256"] or s["raw_sha256"]!=source["sha256"] or len(data)!=source["count"] or norm.sha(eb)!=s["audit_sha256"]:
        raise ValueError("source or audit digest mismatch")
    rows,counts=derive(data,norm.read_json(eb),a.source)
    payload=norm.json_bytes(rows)
    manifest=dict(schema_version=1,sha256=norm.sha(payload),row_count=len(rows),source_id=source["source_id"],
        language=a.source,canonical_url=source["canonical_url"],revision=source["revision"],license_status="local_use_permitted")
    record=dict(scope="comparison_snapshot_only",redistribution_verified=False,raw_sha256=source["sha256"],
        parser_audit_sha256=norm.sha(eb),normalized_sha256=norm.sha(payload),parser_lock_sha256=audit.LOCK_SHA,
        counts=counts,row_count=len(rows),rule="exact parser type and reconstructed surface agreement; preserve original spelling",license_status="operator_confirmed_local_use_only")
    out.mkdir()
    for name,value in [("rows.json",payload),("manifest.json",norm.json_bytes(manifest)),("audit.json",norm.json_bytes(record))]:
        with (out/name).open("xb") as f:f.write(value)
    print(json.dumps(record),flush=True)

def self_test():
    class T(unittest.TestCase):
        def test_derive(self):
            data=[dict(definition_id=i,word=w,word_type="fu'ivla",definition="synthetic") for i,w in enumerate(["spageti","asparagi",".asparagi","bad word"],1)]
            evidence=[dict(definition_id=x["definition_id"],kind=x["word_type"],word=x["word"],parser_status="exact_match",
                           classification=audit.classify(x["word"],"exact_match"),valid_definition=True) for x in data]
            rows,counts=derive(data,evidence,"en")
            self.assertEqual([r["word"] for r in rows],["spageti","asparagi"])
            self.assertEqual(counts["recoverable_excluded"],1)
            with self.assertRaises(ValueError):derive(data,evidence[:-1],"en")
            with self.assertRaises(ValueError):derive(data,evidence+[evidence[0]],"en")
            evidence[0]["word"]="fake"
            with self.assertRaises(ValueError):derive(data,evidence,"en")
    return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(T)).wasSuccessful() else 1
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--source",choices=norm.SOURCES)
    p.add_argument("--audit");p.add_argument("--output");p.add_argument("--confirm-local-use",action="store_true");p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:return self_test()
    try:convert(a)
    except (ValueError,OSError,KeyError,TypeError) as e:
        print("local comparison snapshot refused: "+type(e).__name__,file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())

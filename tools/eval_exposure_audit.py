"""Development exposure inventory only; never use fixed-test inputs.

Registry output is a JSON array of original strings for validate-eval-db.
The separate audit preserves all occurrence provenance and lexical collisions.
Semantic leakage and human adjudication are explicitly unresolved.
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unicodedata
import unittest

ROOT = Path(__file__).resolve().parent.parent
MAX_BYTES = 32 * 1024 * 1024
MAX_RECORDS = 100000
MAX_TEXT = 65536

def normalized(text):
    return "".join(c for c in unicodedata.normalize("NFKC", text).casefold()
                   if not c.isspace() and not unicodedata.category(c).startswith("P"))

def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def local_path(value, root=ROOT):
    path = (root / value).resolve()
    parts = path.relative_to(root.resolve()).parts
    if len(parts) < 2 or not parts[0].startswith(".local-"):
        raise ValueError("local directory required")
    # Explicit source paths only; no discovery or recursive reads.
    if any("test" in p.casefold() for p in parts):
        raise ValueError("test-labelled paths prohibited")
    return path

def output_path(value, root=ROOT):
    path=local_path(value,root)
    if path.relative_to(root.resolve()).parts[0].casefold() in {".local-source-audit", ".local-models"}:
        raise ValueError("reserved output directory")
    return path

def unique_object(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON key")
        result[k] = v
    return result

def reject_constant(_):
    raise ValueError("non-finite JSON constant")

def extract(kind, data):
    if kind == "draft":
        if (not isinstance(data, dict) or data.get("status") != "draft_not_frozen"
                or data.get("fixed_test_groups_created") != 0):
            raise ValueError("not a development draft")
        groups = data.get("groups")
        if not isinstance(groups,list) or len(groups)!=96:
            raise ValueError("expected 96 development draft groups")
        ids=set()
        result=[]
        for row in groups:
            if (not isinstance(row,dict) or row.get("split")!="dev"
                    or row.get("development_visible") is not True
                    or row.get("exclude_from_fixed_test") is not True
                    or row.get("gold_sense_ids") is not None
                    or row.get("hard_negative_sense_ids") is not None):
                raise ValueError("non-development or gold-bearing draft prohibited")
            ident=row.get("group_id")
            if not isinstance(ident,str) or not ident or ident in ids:
                raise ValueError("invalid draft group identity")
            ids.add(ident)
            result.append((row.get("query"),ident))
        return result
    if kind == "list":
        if not isinstance(data,list) or not data:
            raise ValueError("expected development text list")
        return [(s,str(i)) for i,s in enumerate(data)]
    if kind == "pilot":
        if (not isinstance(data,dict) or not isinstance(data.get("records"),list)
                or not isinstance(data.get("summary"),dict)
                or data["summary"].get("scope")!="authored_dev_pilot_not_formal_gold"
                or data["summary"].get("human_gate") is not False
                or data["summary"].get("gates_pass") is not False):
            raise ValueError("expected development pilot")
        records=data["records"]
        if not records or not all(isinstance(r,dict) and "query" in r and isinstance(r.get("group_id"),str) and r["group_id"] for r in records):
            raise ValueError("invalid pilot records")
        if len({r["group_id"] for r in records})!=len(records):
            raise ValueError("duplicate pilot group")
        return [(r["query"],r["group_id"]) for r in records]
    if kind == "request":
        if not isinstance(data,dict) or not isinstance(data.get("request"),dict):
            raise ValueError("expected development request record")
        return [(data["request"].get("query"),"request.query")]
    raise ValueError("unsupported input kind")

def inventory(draft, inputs, root=ROOT):
    if not inputs:
        raise ValueError("additional development exposure inputs required")
    sources=[]
    occurrences=defaultdict(list)
    exact=set()
    paths=set()
    for kind,value in [("draft",draft),*inputs]:
        path=local_path(value,root)
        if path in paths:
            raise ValueError("duplicate source path")
        paths.add(path)
        if not path.is_file() or path.stat().st_size>MAX_BYTES:
            raise ValueError("missing or oversized input")
        raw=path.read_bytes()
        if len(raw)>MAX_BYTES:
            raise ValueError("oversized input")
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=unique_object,parse_constant=reject_constant)
        extracted=extract(kind,data)
        if not extracted:
            raise ValueError("empty input")
        name=path.relative_to(root.resolve()).as_posix()
        digest=sha(raw)
        sources.append(dict(path=name,kind=kind,raw_sha256=digest,bytes=len(raw),records=len(extracted)))
        for query,locator in extracted:
            if not isinstance(query,str) or len(query)>MAX_TEXT or "\0" in query or not normalized(query):
                raise ValueError("invalid development query")
            if any(0xD800<=ord(c)<=0xDFFF for c in query):
                raise ValueError("invalid Unicode")
            exact.add(query)
            occurrences[normalized(query)].append(dict(text=query,source=name,source_sha256=digest,locator=locator))
        if sum(len(v) for v in occurrences.values())>MAX_RECORDS:
            raise ValueError("record budget exceeded")
    registry=sorted(exact)
    groups=[dict(normalized=key,occurrences=sorted(values,key=lambda r:(r["source"],r["locator"],r["text"])))
            for key,values in sorted(occurrences.items())]
    count=sum(len(g["occurrences"]) for g in groups)
    payload=canonical(registry)
    audit=dict(schema_version=1,scope="development exposure inventory only",
               registry_sha256=sha(payload),normalization="Unicode NFKC then casefold; remove Unicode whitespace and P* punctuation",
               unicode_version=unicodedata.unidata_version,
               sources=sorted(sources,key=lambda r:r["path"]),groups=groups,
               counts=dict(sources=len(sources),occurrences=count,unique_exact=len(registry),
                           unique_normalized=len(groups),duplicate_occurrences=count-len(groups),
                           normalized_collision_groups=sum(len(g["occurrences"])>1 for g in groups),
                           distinct_text_collision_groups=sum(len({r["text"] for r in g["occurrences"]})>1 for g in groups)),
               completeness="unknown; only explicitly supplied development records inventoried",
               semantic_leakage="unverified; lexical normalization cannot detect paraphrase, translation or concept overlap",
               human_adjudication="required; not performed",
               fixed_test_freeze_allowed=False,fixed_test_created=False,
               fixed_test_accessed=None,
               input_scope="Caller-designated development inputs only; unlabeled list/request provenance cannot independently prove absence of test data.")
    return payload,canonical(audit),audit["counts"]

def write_inventory(draft, inputs, output, audit_output, root=ROOT):
    out, audit=output_path(output,root),output_path(audit_output,root)
    if out==audit or out.exists() or audit.exists() or out.is_symlink() or audit.is_symlink():
        raise ValueError("output overwrite prohibited")
    payload,details,counts=inventory(draft,inputs,root)
    # Exclusive creation; do not replace previous evidence.
    out.parent.mkdir(parents=True,exist_ok=True)
    audit.parent.mkdir(parents=True,exist_ok=True)
    with out.open("xb") as f:
        f.write(payload)
    try:
        with audit.open("xb") as f:
            f.write(details)
    except Exception:
        out.unlink()
        raise
    return dict(**counts,registry_sha256=sha(payload),audit_sha256=sha(details),
                fixed_test_freeze_allowed=False,human_adjudication="required",semantic_leakage="unverified")

class Tests(unittest.TestCase):
    def fixture(self, root):
        folder=root/".local-dev";folder.mkdir()
        groups=[dict(group_id=f"dev-{i}",split="dev",query=f"query{i}",development_visible=True,
                     exclude_from_fixed_test=True,gold_sense_ids=None,hard_negative_sense_ids=None) for i in range(96)]
        (folder/"draft.json").write_bytes(canonical(dict(status="draft_not_frozen",groups=groups,fixed_test_groups_created=0)))
        (folder/"extra.json").write_bytes(canonical([" QUERY0! ","query0","new query"]))
        return ".local-dev/draft.json",[("list",".local-dev/extra.json")]
    def test_normalization(self):
        self.assertEqual(normalized("\uff21\u3000\uff22\u3002\u00df"),"abss")
        self.assertEqual(normalized("a—b"),"ab")
    def test_deterministic_and_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);d,i=self.fixture(root)
            a,b,c=inventory(d,i,root)
            self.assertEqual((a,b,c),inventory(d,i,root))
            self.assertEqual(c["occurrences"],99)
            self.assertEqual(c["unique_normalized"],97)
            self.assertEqual(c["distinct_text_collision_groups"],1)
            obj=json.loads(b);self.assertFalse(obj["fixed_test_freeze_allowed"])
            self.assertEqual(obj["registry_sha256"],sha(a))
            self.assertEqual(len(obj["sources"]),2)
    def test_missing_overwrite_and_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);d,i=self.fixture(root)
            with self.assertRaises(ValueError):inventory(d,[],root)
            with self.assertRaises(ValueError):inventory(d,[("list",".local-dev/missing.json")],root)
            with self.assertRaises(ValueError):local_path(".local-dev/fixed-test.json",root)
            with self.assertRaises(ValueError):output_path(".local-models/out.json",root)
            with self.assertRaises(ValueError):output_path(".local-source-audit/out.json",root)
            write_inventory(d,i,".local-dev/out.json",".local-dev/audit.json",root)
            with self.assertRaises(ValueError):write_inventory(d,i,".local-dev/out.json",".local-dev/another.json",root)
    def test_reject_nondev(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);d,i=self.fixture(root)
            p=root/d;data=json.loads(p.read_bytes());data["groups"][0]["split"]="holdout"
            p.write_bytes(canonical(data))
            with self.assertRaises(ValueError):inventory(d,i,root)
        with self.assertRaises(ValueError):extract("pilot",{"records":[{"query":"x","group_id":"x"}]})

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--draft")
    p.add_argument("--input",nargs=2,action="append",metavar=("KIND","PATH"))
    p.add_argument("--output")
    p.add_argument("--audit-output")
    p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not all((a.draft,a.input,a.output,a.audit_output)):
        p.error("draft, additional input, output and audit-output required")
    try:
        print(json.dumps(write_inventory(a.draft,a.input,a.output,a.audit_output),sort_keys=True))
    except (ValueError,OSError,UnicodeError):
        print("Exposure inventory refused: input, scope or output validation failed",file=sys.stderr)
        return 1
    return 0
if __name__=="__main__":
    sys.exit(main())

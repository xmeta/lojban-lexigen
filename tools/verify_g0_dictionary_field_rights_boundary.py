#!/usr/bin/env python3
"""Offline dictionary field boundary evidence; never reads dictionary rows."""
import ast
import base64
import hashlib
import json
import re
import tomllib
import unittest
from pathlib import Path

EVIDENCE = Path(__file__).resolve().parents[1] / "docs/evidence/g0-dictionary-field-rights-boundary-20261206.json"
RAW_SHA = "cf46e39f00484a6aa84b93f8d8e7944e6c7d1e7ae88f2f0ca45a4446881caf2b"
CANON_SHA = "6e4cf426ad8fc32d4da6a6052e7254bce2a777b95342dfda6356d1f03bac8d8c"
MAIN = "44044a7a51112a63ad2bb136a0cee2782e7d35ed"
UPSTREAM = "a331d2de77b4346393243434b4f9cfe40fb16864"
PINS = {
    "docs/SOURCES.md": (MAIN, "31f0736658a02ee37e4a35f0f3892f9555ad038c", "2b61650fb901159f299dab41a7397cea3ed2c3225f029625bc78e87225151386"),
    "tools/g0_snapshot_audit.py": (MAIN, "02da22a9c52fda539747a93747793d68da742bf5", "b79f593dd30355785852a8646c78b6a7473c1db7951df5dd218adb914e0dd618"),
    "tools/normalize_community.py": (MAIN, "aa739904298e1674a34881b75bc1b76236a2e19e", "17578d1717f0c3aca739a1a2ac987549dacfa4988c0a7e952fc0f5521222ce0f"),
    "docs/evidence/g0-residual-gates-20261206.json": (MAIN, "b0cca42a16599f5ab90d6a4ac8e7e421698475dc", "a8e0d8db9acd8e4abde5b4d3301bc4e0882bcc66f453981c460896c95deae89e"),
    "crates/jbotci-dictionary/src/import.rs": (UPSTREAM, "fbf321a011c5c44ab8a6fdb27d31ea356b59e19d", "8aa72b9170e26ba1c52d2ff631cae49b03954df86e1ec918d20214400de6a4f1"),
    "crates/jbotci-dictionary-data/data/dictionary-en.metadata.toml": (UPSTREAM, "5aeae07a05ac629808fe9e1a31a4b2904510db50", "72f6becc9be633b9953a05da1ead0b280a3e5497cebed9728148f2ad5fffd82b"),
}

def require(ok, why):
    if not ok:
        raise ValueError(why)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    d = {}
    for k,v in pairs:
        require(k not in d, "duplicate JSON key")
        d[k] = v
    return d

def reject(value):
    raise ValueError("nonfinite JSON")

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject)

def verify_semantics(doc):
    require(set(doc)=={"schema","scope","sources","fields","excluded_paths","nested_keyword_paths",
        "rights_receipt_authenticated","actual_comparison","formal_g0_accepted","source_distinction"}, "schema")
    require(type(doc["schema"]) is int and doc["schema"]==1,"schema version")
    require(doc["scope"]=="Public code and historical metadata only; no dictionary data or rights receipt contents.","scope")
    require(doc["rights_receipt_authenticated"] is False and doc["actual_comparison"] is None
        and doc["formal_g0_accepted"] is False,"acceptance promotion")
    require(doc["source_distinction"]=="Historical local-use normalizer is not comparison or redistribution authorization; fixed upstream metadata describes a different export, not an authorized common snapshot.","source distinction")
    sources={}
    require(len(doc["sources"])==len(PINS),"source count")
    for row in doc["sources"]:
        require(set(row)=={"repo","commit","path","blob","b64"},"source schema")
        p=row["path"]
        require(p in PINS and p not in sources,"source path")
        commit,blob,digest=PINS[p]
        raw=base64.b64decode(row["b64"],validate=True)
        require(row["commit"]==commit and row["repo"]==("xmeta/lojban-lexigen" if commit==MAIN else "int19h/jbotci"),"source identity")
        require(row["blob"]==blob==hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
                and sha(raw)==digest,"source pin")
        sources[p]=raw.decode("utf-8")
    audit=ast.parse(sources["tools/g0_snapshot_audit.py"])
    fs=[ast.literal_eval(n.value) for n in audit.body if isinstance(n,ast.Assign)
        and any(isinstance(t,ast.Name) and t.id=="FIELDS" for t in n.targets)]
    require(len(fs)==1 and len(fs[0])==13,"comparison fields")
    normal=ast.parse(sources["tools/normalize_community.py"])
    ns=[ast.literal_eval(n.value) for n in ast.walk(normal) if isinstance(n,ast.keyword) and n.arg=="retained_fields"]
    require(len(ns)==1 and set(ns[0])==set(fs[0][:4]),"normalizer retained fields")
    rust=sources["crates/jbotci-dictionary/src/import.rs"]
    body=re.search(r"struct LensiskuRow \{(.*?)\n\}",rust,re.S)
    require(body is not None,"upstream struct")
    upstream=set(re.findall(r"^    (\w+):",body.group(1),re.M))
    require(upstream==set(fs[0])|{"user"},"upstream fields")
    user=re.search(r"pub struct ImportedDictionaryUser \{(.*?)\n\}",rust,re.S)
    require(user is not None and set(re.findall(r"^    pub (\w+):",user.group(1),re.M))=={"username","realname"},"contributor schema")
    require(doc["excluded_paths"]==["user","user.username","user.realname","unknown_fields"],"contributor exclusion")
    require(doc["nested_keyword_paths"]==["gloss_keywords[].word","gloss_keywords[].meaning","place_keywords[].word","place_keywords[].meaning"],"nested scope")
    require([r["field"] for r in doc["fields"]]==list(fs[0]),"field census")
    for r in doc["fields"]:
        require(set(r)=={"field","normalizer_retains","comparison_schema_accepts","field_rights_confirmed","comparison_authorized","redistribution_authorized","privacy_review_completed","required_evidence","privacy_risk"},"field schema")
        require(r["normalizer_retains"] is (r["field"] in ns[0]) and r["comparison_schema_accepts"] is True,"field classification")
        require(all(r[k] is False for k in ("field_rights_confirmed","comparison_authorized","redistribution_authorized","privacy_review_completed")),"field rights promotion")
        require(r["required_evidence"]==["exact snapshot and field provenance","purpose-specific rights and privacy assessment"],"required evidence")
        risk = ("linkable_identifier" if r["field"] == "definition_id" else
            "free_text_or_nested_text_not_automatically_deidentified" if r["field"] in
            {"definition", "notes", "gloss_keywords", "place_keywords", "etymology", "jargon"} else
            "field_scope_not_established")
        require(r["privacy_risk"] == risk, "privacy risk classification")
    residual=parse(sources["docs/evidence/g0-residual-gates-20261206.json"])
    require(residual["gates"]["dictionary_rights"]["status"]=="blocked" and residual["gates"]["common_snapshot_diff"]["evidence"]["actual_comparison"] is None,"baseline gate")
    meta=tomllib.loads(sources["crates/jbotci-dictionary-data/data/dictionary-en.metadata.toml"])
    require(meta["definition_count"]==34316 and meta["positive_scores_only"] is False,"upstream metadata")
    return {"comparison_fields":13,"normalizer_fields":4,"additional_comparison_fields":9,
            "upstream_fields":14,"contributor_fields_excluded":2,"field_rights_confirmed":0,
            "actual_comparison":None,"formal_g0_accepted":False,"dictionary_rights":"BLOCKED"}

def verify(raw):
    require(len(raw)<300000,"evidence size")
    doc=parse(raw)
    require(sha(raw)==RAW_SHA,"raw pin")
    require(sha(json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode())==CANON_SHA,"canonical pin")
    return verify_semantics(doc)

class Tests(unittest.TestCase):
    def test_exact(self):
        self.assertEqual(verify(EVIDENCE.read_bytes())["additional_comparison_fields"],9)
    def test_raw(self):
        with self.assertRaisesRegex(ValueError,"raw pin"):
            verify(EVIDENCE.read_bytes()+b" ")
    def test_fields(self):
        d=parse(EVIDENCE.read_bytes())
        d["fields"].pop()
        with self.assertRaisesRegex(ValueError,"field census"):
            verify_semantics(d)
    def test_rights(self):
        for k in ("field_rights_confirmed","comparison_authorized","redistribution_authorized","privacy_review_completed"):
            d=parse(EVIDENCE.read_bytes())
            d["fields"][4][k]=True
            with self.assertRaisesRegex(ValueError,"rights promotion"):
                verify_semantics(d)
    def test_contributor(self):
        d=parse(EVIDENCE.read_bytes())
        d["excluded_paths"].remove("user.realname")
        with self.assertRaisesRegex(ValueError,"contributor exclusion"):
            verify_semantics(d)
    def test_source(self):
        d=parse(EVIDENCE.read_bytes())
        d["sources"][0]["b64"]="YQ=="
        with self.assertRaisesRegex(ValueError,"source pin"):
            verify_semantics(d)
    def test_acceptance(self):
        d=parse(EVIDENCE.read_bytes())
        d["actual_comparison"]={}
        with self.assertRaisesRegex(ValueError,"acceptance promotion"):
            verify_semantics(d)
    def test_privacy_risk(self):
        d=parse(EVIDENCE.read_bytes())
        d["fields"][0]["privacy_risk"]="anonymous"
        with self.assertRaisesRegex(ValueError,"privacy risk"):
            verify_semantics(d)
    def test_distinction(self):
        d=parse(EVIDENCE.read_bytes())
        d["source_distinction"]="Same authorized snapshot"
        with self.assertRaisesRegex(ValueError,"source distinction"):
            verify_semantics(d)

if __name__=="__main__":
    import sys
    if sys.argv[1:]==["--self-test"]:
        unittest.main(argv=[sys.argv[0]])
    elif not sys.argv[1:]:
        print(json.dumps(verify(EVIDENCE.read_bytes()),sort_keys=True))
    else:
        raise SystemExit("usage: verifier [--self-test]")


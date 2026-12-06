#!/usr/bin/env python3
"""Metadata-only preflight. External pins bind claims, not their authenticity.
No dictionary or projection payload access. A pass is NOT permission to compare.
The existing schema-2 comparison tool remains separate and unchanged.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

BASE = "b91e74dce831cd7330809b9b2572f6a13575d12e"
SOURCE_PINS = {
    "tools/g0_snapshot_audit.py": ("02da22a9c52fda539747a93747793d68da742bf5", "b79f593dd30355785852a8646c78b6a7473c1db7951df5dd218adb914e0dd618"),
    "tools/verify_g0_dictionary_field_rights_boundary.py": ("100bde4091b1d33c97544ae4f34235cd33d042a2", "91c91b7e8ba42eb5a4c2030cc56f79db7dfa7729db05ee72de3a81429495fc25"),
    "tools/derive_audited_snapshot.py": ("f72e967a655a34ba834421e14fb845e6649eb568", "55f87481b84d3e5a51da8262eedfc674c9b52337edb0f7343793a34f7eb74478"),
}
FIELDS = ("definition_id","word","word_type","definition","notes","score",
          "gloss_keywords","place_keywords","etymology","jargon","selmaho","rafsi","experimental_rafsi")
PURPOSE = "local-common-snapshot-comparison-counts-only"
ARMS = ("lexigen", "jbotci")
LIMIT = 65536
ROOT = Path(__file__).resolve().parents[1]

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def pin(v, n=64):
    return type(v) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",v) is not None and v != "0"*n

def ident(v):
    return type(v) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v) is not None

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate JSON key")
        d[k]=v
    return d

def reject(_):
    raise ValueError("nonfinite JSON")

def obj(d, keys):
    require(type(d) is dict and set(d)==set(keys.split()),"schema keys")

def load(raw, expected):
    require(type(raw) is bytes and 0<len(raw)<=LIMIT and pin(expected) and sha(raw)==expected,"external byte pin")
    return json.loads(raw.decode("utf-8"),object_pairs_hook=unique,parse_constant=reject)

def bounded(path, limit=LIMIT):
    path=Path(path)
    require(path.is_file() and not path.is_symlink(),"regular metadata file required")
    with path.open("rb") as handle:
        raw=handle.read(limit+1)
    require(0<len(raw)<=limit,"metadata size")
    return raw

def check_source_pins(root=ROOT):
    """Check public source bytes only; never import or run the comparison tools."""
    root=Path(root).resolve()
    for relative,(blob,digest) in SOURCE_PINS.items():
        path=root/relative
        require(path.resolve()==path,"source path binding")
        raw=bounded(path,2**20).replace(b"\r\n",b"\n")
        require(sha(raw)==digest and hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()==blob,"fixed public source pin: "+relative)
        if relative=="tools/g0_snapshot_audit.py":
            tree=ast.parse(raw)
            fields=[ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
                    and any(isinstance(t,ast.Name) and t.id=="FIELDS" for t in n.targets)]
            require(fields==[FIELDS],"comparison field binding")
    return len(SOURCE_PINS)

def source(s):
    obj(s,"source_id language revision snapshot_sha256 source_row_count")
    require(ident(s["source_id"]) and type(s["language"]) is str and re.fullmatch("[a-z]{2,8}",s["language"]) is not None,"source identity")
    require(ident(s["revision"]) and pin(s["snapshot_sha256"]),"source revision/digest")
    require(type(s["source_row_count"]) is int and 0<s["source_row_count"]<=100000,"source census")

def validate(*, rights_bytes, rights_sha256, envelope_bytes, envelope_sha256,
             expected_source, expected_producers, expected_artifacts,
             expected_issuer, expected_evidence_kind, expected_stage):
    """All expected values must be supplied via an independent trusted channel.
    This function only validates metadata, never grants or authenticates rights.
    No artifact bytes are consumed or verified; downstream must rehash them.
    """
    source(expected_source)
    require(ident(expected_issuer) and expected_evidence_kind in ("synthetic","external-claim")
            and expected_stage in ("raw-import","selected-definition"),"external claim scope")
    require(type(expected_producers) is dict and set(expected_producers)==set(ARMS),"external producer census")
    require(type(expected_artifacts) is dict and set(expected_artifacts)==set(ARMS),"external artifact census")
    for arm in ARMS:
        p=expected_producers[arm]
        obj(p,"identity revision")
        require(ident(p["identity"]) and pin(p["revision"],40),"producer pin")
        require(pin(expected_artifacts[arm]),"artifact pin")
    require(len({p["identity"].casefold() for p in expected_producers.values()})==2
            and len({p["revision"] for p in expected_producers.values()})==2,"distinct producers")
    require(len(set(expected_artifacts.values()))==2,"distinct artifacts")
    r=load(rights_bytes,rights_sha256)
    obj(r,"schema purpose source issuer evidence_kind fields")
    require(type(r["schema"]) is int and r["schema"]==1,"rights schema")
    require(r["purpose"]==PURPOSE,"rights purpose")
    source(r["source"])
    require(r["source"]==expected_source,"rights source mismatch")
    require(r["issuer"]==expected_issuer and r["evidence_kind"]==expected_evidence_kind,"issuer/evidence kind binding")
    require(type(r["fields"]) is list and len(r["fields"])==13,"field census")
    seen=set()
    for f in r["fields"]:
        obj(f,"field purpose decision privacy_review evidence_sha256")
        name=f["field"]
        require(type(name) is str and name in FIELDS and name not in seen,"duplicate/unknown field")
        seen.add(name)
        require(f["purpose"]==PURPOSE and f["decision"]=="allow"
                and f["privacy_review"]=="cleared" and pin(f["evidence_sha256"]),"missing/conflicting field rights")
    require(seen==set(FIELDS),"field census")
    e=load(envelope_bytes,envelope_sha256)
    obj(e,"schema purpose source rights_receipt_sha256 evidence_kind projection_stage projections")
    require(type(e["schema"]) is int and e["schema"]==1,"envelope schema")
    require(e["purpose"]==PURPOSE and e["evidence_kind"]==r["evidence_kind"],"envelope purpose/kind")
    source(e["source"])
    require(e["source"]==expected_source and e["rights_receipt_sha256"]==rights_sha256,"envelope source/rights binding")
    require(e["projection_stage"]==expected_stage,"stage binding")
    require(type(e["projections"]) is list and len(e["projections"])==2,"projection census")
    seen=set()
    for p in e["projections"]:
        obj(p,"arm producer_identity producer_revision artifact_sha256 source rights_receipt_sha256 projection_stage fields")
        arm=p["arm"]
        require(type(arm) is str and arm in ARMS and arm not in seen,"duplicate/unknown arm")
        seen.add(arm)
        source(p["source"])
        require(p["source"]==expected_source and p["rights_receipt_sha256"]==rights_sha256,"projection source/rights binding")
        require(p["projection_stage"]==e["projection_stage"],"projection stage")
        require(p["fields"]==list(FIELDS),"projection field scope")
        require(p["producer_identity"]==expected_producers[arm]["identity"] and p["producer_revision"]==expected_producers[arm]["revision"],"projection producer binding")
        require(p["artifact_sha256"]==expected_artifacts[arm],"projection artifact binding")
    return {"metadata_consistent":True,"evidence_kind":r["evidence_kind"],
            "rights_receipt_sha256":rights_sha256,"envelope_sha256":envelope_sha256,
            "rights_authenticated":False,"producer_independence_authenticated":False,
            "artifact_bytes_verified":False,"source_bytes_verified":False,
            "comparison_authorized":False,"actual_comparison":None,"formal_g0_accepted":False}

def validate_bundle(*, pins_bytes, pins_sha256, rights_bytes, envelope_bytes):
    """Externally pin the entire expectation bundle, not just its claim files."""
    p=load(pins_bytes,pins_sha256)
    obj(p,"schema purpose rights_sha256 envelope_sha256 expected_source expected_producers expected_artifacts expected_issuer expected_evidence_kind expected_stage")
    require(type(p["schema"]) is int and p["schema"]==1 and p["purpose"]==PURPOSE,"pin bundle scope")
    result=validate(rights_bytes=rights_bytes,envelope_bytes=envelope_bytes,
                    **{k:v for k,v in p.items() if k not in ("schema","purpose")})
    return dict(result,external_pins_sha256=pins_sha256)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--check-source-pins",action="store_true")
    p.add_argument("--pins",type=Path)
    p.add_argument("--pins-sha256")
    p.add_argument("--rights",type=Path)
    p.add_argument("--envelope",type=Path)
    a=p.parse_args(argv)
    try:
        count=check_source_pins()
        if a.check_source_pins:
            require(all(v is None for v in (a.pins,a.pins_sha256,a.rights,a.envelope)),"source-check mode only")
            result={"public_source_pins_verified":count,"comparison_authorized":False,"formal_g0_accepted":False}
        else:
            require(all(v is not None for v in (a.pins,a.pins_sha256,a.rights,a.envelope)),"all external metadata pins required")
            require(len({x.resolve() for x in (a.pins,a.rights,a.envelope)})==3,"distinct metadata files required")
            result=validate_bundle(pins_bytes=bounded(a.pins),pins_sha256=a.pins_sha256,
                                   rights_bytes=bounded(a.rights),envelope_bytes=bounded(a.envelope))
            result["public_source_pins_verified"]=count
        print(json.dumps(result,sort_keys=True,allow_nan=False))
        return 0
    except (ValueError,TypeError,KeyError,OSError,UnicodeError,RecursionError) as exc:
        print(json.dumps({"error":str(exc),"comparison_authorized":False,"formal_g0_accepted":False}),file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())


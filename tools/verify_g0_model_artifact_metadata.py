"""Strict offline verifier of public model artifact tree metadata, not payload rights."""
import argparse
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = "docs/evidence/g0-model-artifact-metadata-20261206.json"
RAW = "eb5a5ff5c605eab2f6366578b582ca3ae7ff6233b7b7fe0531772d849d0bfaee"
CANON = "1e93bfed3a12a9f9078d96b020573e30d53467a82093ad386c0695bb1371c6df"
PRIOR = "docs/evidence/g0-runtime-configuration-20261206.json"
PRIOR_PIN = "7adb3dc9c5882d1d4283b10d824313b2cb484e79bc561a548643672d7f0c75c8"
COUNTS = (("qwen","0.6b",10,8), ("qwen","1.7b",12,10), ("qwen","4b",13,11),
          ("bekko","a8m",33,2), ("bekko","a25m",29,2))
FORMAL = {k:False for k in ("actual_payload_verified","selected_release_profile_frozen",
    "conversion_lineage_verified","training_data_rights_verified","execution_authorized",
    "redistribution_authorized","formal_g0_accepted")}
PROFILE_FIELDS = {"url","http_status","response_bytes","response_sha256","pagination_link_present",
    "entries","kind","profile","repository","revision","runtime_expected_paths",
    "actual_local_payload_verified","execution_authorized","redistribution_authorized"}

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    out = {}
    for k,v in pairs:
        require(k not in out, "duplicate JSON key")
        out[k]=v
    return out

def reject(value):
    raise ValueError("non-finite JSON")

def parse(raw):
    require(type(raw) is bytes and len(raw)<=512*1024, "bounded metadata")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)

def canonical(d):
    return json.dumps(d, sort_keys=True, separators=(",",":"), allow_nan=False).encode()

def hash_ok(v, n):
    return type(v) is str and re.fullmatch("[0-9a-f]{"+str(n)+"}",v) is not None

def integer(v, lo, hi):
    return type(v) is int and lo <= v <= hi

def check_entry(row):
    require(type(row) is dict and set(row) in ({"path","type","oid","size"},
                                              {"path","type","oid","size","lfs"}), "tree entry schema")
    path=row["path"]
    require(type(path) is str and path and not path.startswith("/") and "\\" not in path
            and all(p not in ("",".","..") for p in path.split("/"))
            and PurePosixPath(path).as_posix()==path, "safe tree path")
    require(row["type"] in ("file","directory") and hash_ok(row["oid"],40)
            and integer(row["size"],0,2**50), "tree entry identity")
    if row["type"]=="directory":
        require(row["size"]==0 and "lfs" not in row, "directory metadata")
    if "lfs" in row:
        lfs=row["lfs"]
        require(row["type"]=="file" and set(lfs)=={"oid","size","pointerSize"}
                and hash_ok(lfs["oid"],64) and integer(lfs["size"],1,2**50)
                and lfs["size"]==row["size"] and integer(lfs["pointerSize"],1,4096),
                "LFS pointer metadata")

def semantics(d, prior):
    require(set(d)=={"schema","observed_at_utc","scope","prior","profiles","formal","limitations"}
            and type(d["schema"]) is int and d["schema"]==1, "metadata evidence schema")
    require(d["prior"]=={"path":PRIOR,"sha256":PRIOR_PIN}, "prior runtime evidence identity")
    require(set(d["formal"])==set(FORMAL) and all(d["formal"][k] is False for k in FORMAL),
            "formal gate promotion")
    runtime=prior["runtime_selection"]
    groups=[("qwen",runtime["qwen_generation"]),("bekko",runtime["bekko_embedding"])]
    require(runtime["formal_v0_1_profile_selected"] is False and
            runtime["default_profile"]["default_generation_model"]=="none" and
            runtime["default_profile"]["default_embedding_model"] is None, "unfrozen default profile")
    expected=[]
    for kind,group in groups:
        for c in group["candidates"]:
            if kind=="qwen":
                pins=dict(group["common_tokenizer_and_license_files"],**c["files"])
            else:
                pins={"onnx/model.onnx":{"sha256":c["model_sha256"],"bytes":c["model_bytes"]},
                      "tokenizer.json":group["tokenizer"]}
            expected.append((kind,c,pins))
    profiles=d["profiles"]
    require(type(profiles) is list and len(profiles)==len(expected)==len(COUNTS), "profile census")
    refs=0
    for row,(kind,c,pins),count in zip(profiles,expected,COUNTS):
        require(set(row)==PROFILE_FIELDS and (row["kind"],row["profile"],len(row["entries"]),
                 len(row["runtime_expected_paths"]))==count and row["kind"]==kind
                 and row["profile"]==c["key"] and row["repository"]==c["repository"]
                 and row["revision"]==c["revision"], "profile identity/census")
        require(row["url"]==f"https://huggingface.co/api/models/{c['repository']}/tree/{c['revision']}?recursive=true"
                and type(row["http_status"]) is int and row["http_status"]==200
                and integer(row["response_bytes"],1,512*1024)
                and hash_ok(row["response_sha256"],64) and row["pagination_link_present"] is False,
                "bounded metadata request identity")
        require(all(row[k] is False for k in ("actual_local_payload_verified","execution_authorized",
                                               "redistribution_authorized")), "profile rights promotion")
        require(type(row["entries"]) is list, "tree entries")
        for item in row["entries"]:
            check_entry(item)
        index={x["path"]:x for x in row["entries"]}
        require(list(index)==sorted(index) and len(index)==len(row["entries"]), "tree path census")
        require(row["runtime_expected_paths"]==sorted(pins), "configured metadata reference census")
        for path,pin in pins.items():
            require(path in index, "missing configured file reference")
            item=index[path]
            require(item["type"]=="file" and item["size"]==pin["bytes"], "configured file size")
            if "git_blob_sha1" in pin:
                require(item["oid"]==pin["git_blob_sha1"], "configured git blob identity")
            if "sha256" in pin and path!="LICENSE":
                require(item.get("lfs",{}).get("oid")==pin["sha256"], "configured LFS metadata identity")
            # License raw SHA belongs to the prior public source evidence, not to tree metadata.
        refs+=len(pins)
    require(refs==33 and sum(len(r["entries"]) for r in profiles)==97, "total metadata census")
    require(sha(canonical(d))==CANON, "complete semantic evidence pin")
    return {"profiles":5,"metadata_entries":97,"configured_file_and_license_references":33,
            "payload_verified":False,"formal_g0_accepted":False}

def load(root=ROOT):
    raw=(root/PATH).read_bytes()
    require(sha(raw)==RAW,"raw evidence pin")
    prior=(root/PRIOR).read_bytes().replace(b"\r\n",b"\n")
    require(sha(prior)==PRIOR_PIN,"prior raw pin")
    return parse(raw),parse(prior)

def verify(root=ROOT):
    return semantics(*load(root))

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc,cls.prior=load()
    def bad(self, f):
        d=copy.deepcopy(self.doc); f(d)
        with self.assertRaises(ValueError):
            semantics(d,self.prior)
    def test_positive(self):
        self.assertEqual(verify()["configured_file_and_license_references"],33)
    def test_duplicate(self):
        with self.assertRaises(ValueError):parse(b'{"a":1,"a":2}')
    def test_nonfinite(self):
        with self.assertRaises(ValueError):parse(b'{"a":NaN}')
    def test_wrong_revision(self):
        self.bad(lambda d:d["profiles"][0].update(revision="0"*40))
    def test_payload_endpoint(self):
        self.bad(lambda d:d["profiles"][0].update(url=d["profiles"][0]["url"].replace("/tree/","/resolve/")))
    def test_pagination(self):
        self.bad(lambda d:d["profiles"][0].update(pagination_link_present=True))
    def test_size(self):
        self.bad(lambda d:d["profiles"][0]["entries"][0].update(size=True))
    def test_lfs_digest(self):
        def change(d):
            next(x for x in d["profiles"][0]["entries"] if x["path"]=="model.safetensors")["lfs"]["oid"]="a"*64
        self.bad(change)
    def test_tokenizer_identity(self):
        def change(d):
            next(x for x in d["profiles"][3]["entries"] if x["path"]=="tokenizer.json")["lfs"]["oid"]="a"*64
        self.bad(change)
    def test_omitted_path(self):
        self.bad(lambda d:d["profiles"][3]["runtime_expected_paths"].pop())
    def test_extra_payload_claim(self):
        self.bad(lambda d:d["profiles"][3]["entries"][0].update(payload_verified=True))
    def test_path_traversal(self):
        self.bad(lambda d:d["profiles"][0]["entries"][0].update(path="../outside"))
    def test_duplicate_tree_path(self):
        self.bad(lambda d:d["profiles"][0]["entries"][0].update(path=d["profiles"][0]["entries"][1]["path"]))
    def test_profile_rights(self):
        self.bad(lambda d:d["profiles"][3].update(execution_authorized=True))
    def test_conversion_promotion(self):
        self.bad(lambda d:d["formal"].update(conversion_lineage_verified=True))
    def test_formal_promotion(self):
        self.bad(lambda d:d["formal"].update(formal_g0_accepted=True))
    def test_removal_of_limitations(self):
        self.bad(lambda d:d.update(limitations=[]))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:unittest.main(argv=[__file__],verbosity=2)
    else:print(json.dumps(verify(),sort_keys=True))

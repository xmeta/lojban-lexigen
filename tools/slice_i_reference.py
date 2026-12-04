"""Fixed exposed development morphology and syntax reference probe."""
import argparse
import json
import re
import subprocess
import sys
import unittest
import shutil
from pathlib import Path
import syntax_reference as syn
import audit_dictionary as audit
import normalize_community as norm
from openvino_reference import resource_gate

ROOT=norm.ROOT
DIR=ROOT/".local-slice-i/e2e-i-v1"
INPUT_SHA="ac7b1d3a77645ad49d260466736278cc4f0201b42b7e3c3db6a2bc1516a2bfee"
PRESERVED={
    "slice-i-reference.json":"836d97288e6882b90db66bdade0c572bc38c7752cfacb133307d77be97a33684",
    "slice-i-reference-exposures.json":"ea7dc9e4bbeb63a924bb3848fd98536a816a1c62ef69310ac7f1505ee30198f5",
    "exposures-v6.json":"2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791",
    "exposure-audit-v6.json":"9dd558a46d010fc52f0f6b7d93ecbfea5db5ddb62952c3111ef0d47f8a2abb81",
}
JS=r"""
const fs=require('fs'),l=require(process.argv[1]);
const words=JSON.parse(fs.readFileSync(0,'utf8'));
console.log(JSON.stringify(words.map(w=>{
 const r=l.romoi_lahi_cmaxes(w), a=r['te spuda'];
 if(r.tcini==='fliba')return 'parser_rejected';
 if(r.tcini!=='snada'||!Array.isArray(a))return 'unknown';
 if(a.length!==1||!Array.isArray(a[0])||a[0][0]!=='lujvo')return 'type_or_token_disagreement';
 if(typeof a[0][1]!=='string')return 'unknown';
 return a[0][1].replace(/-/g,'')===w?'exact_match':'surface_disagreement';
})));
"""

def inputs(raw):
    if norm.sha(raw)!=INPUT_SHA:raise ValueError("fixed input digest mismatch")
    d=norm.read_json(raw)
    if set(d)!={"positive","negative"} or len(d["positive"])!=5 or len(d["negative"])!=1:
        raise ValueError("invalid fixture counts")
    words=d["positive"]+d["negative"]
    if len(set(words))!=6 or not all(isinstance(w,str) and re.fullmatch("[a-z]{5,64}",w) for w in words):
        raise ValueError("invalid fixture words")
    return words

def publish(path,obj):
    raw=norm.json_bytes(obj)
    with path.open("xb") as f:f.write(raw)
    return norm.sha(raw)

def admission(gate,free_disk):
    # CPU-only parsers require no VRAM allocation. Still require a valid
    # GPU observation and record it; disk floor is a conservative local policy.
    gpu=gate.get("gpu_observation")
    return (gate.get("admitted") is True and gate["available_ram_bytes"]>=3*1024**3
            and gate["cpu_percent"]<=50 and free_disk>=1024**3
            and isinstance(gpu,list) and bool(gpu)
            and all(type(g.get("total_mib")) is int and type(g.get("used_mib")) is int
                    and 0<=g["used_mib"]<g["total_mib"] for g in gpu))

def run(attempt):
    if attempt!="v2":raise ValueError("only new v2 attempt permitted")
    words=inputs((DIR/"shape-reference-inputs.json").read_bytes())
    sentences=["da "+w+" de" for w in words[:5]]+["da "+words[0]+" de @","lo"]
    out=DIR/"slice-i-reference-v2.json"
    exposure=DIR/"slice-i-reference-exposures.json"
    if out.exists() or out.is_symlink():raise ValueError("new evidence path required")
    if any(syn.sha(DIR/name)!=digest for name,digest in PRESERVED.items()):
        raise ValueError("prior evidence identity mismatch")
    if norm.read_json(exposure.read_bytes())!=sentences:
        raise ValueError("syntax exposure changed")
    before=syn.sha(DIR/"exposures-v5.json")
    exposure_sha=syn.sha(exposure)
    gate=resource_gate()
    disk=shutil.disk_usage(DIR).free
    report=dict(schema_version=1,attempt="v2",local_only=True,input_sha256=INPUT_SHA,
        exposure_sha256=exposure_sha,previous_exposure_sha256=before,
        preserved_sha256=PRESERVED,disk_free_bytes=disk,disk_minimum_bytes=1024**3,
        gpu_allocation_required=False,new_exposures_added=False,
        resources=gate,meaning_status="unknown",place_status="unknown",
        syntax_certified=False,morphology_certified=False,expert_verified=False,
        redistribution_verified=False,private_test_accessed=False,
        status="blocked",morphology=[],syntax=[])
    if admission(gate,disk):
        try:
            node=ROOT/".local-slice-f/node-26.14.0/node.exe"
            pkg=audit.parser_path(str(ROOT/".local-slice-d/parser"))
            rust=ROOT.parent/"lojban_peg_rs/target/release/lojban-parse.exe"
            if syn.sha(node)!=syn.NODE_SHA or syn.sha(pkg/"dist/index.js")!=syn.ENTRY_SHA or syn.sha(rust)!=syn.RUST_SHA:
                raise ValueError("reference identity mismatch")
            gate=resource_gate()
            disk=shutil.disk_usage(DIR).free
            report.update(prelaunch_resources=gate,prelaunch_disk_free_bytes=disk)
            if not admission(gate,disk):
                raise RuntimeError("prelaunch_resource_gate_refused")
            if subprocess.check_output([str(node),"--version"],timeout=5).strip()!=b"v26.14.0":
                raise ValueError("Node version mismatch")
            report.update(node_sha256=syn.NODE_SHA,entry_sha256=syn.ENTRY_SHA,rust_sha256=syn.RUST_SHA,lock_sha256=audit.LOCK_SHA)
            p=subprocess.run([str(node),"-e",JS,str(pkg)],input=norm.json_bytes(words),capture_output=True,timeout=20,check=True)
            rows=json.loads(p.stdout)
            allowed={"exact_match","parser_rejected","unknown","type_or_token_disagreement","surface_disagreement"}
            if not isinstance(rows,list) or len(rows)!=6 or not all(x in allowed for x in rows):raise ValueError("invalid parser response")
            report["morphology"]=[dict(index=i,expected="lujvo" if i<5 else "negative",status=x) for i,x in enumerate(rows)]
            for i,s in enumerate(sentences):
                p=subprocess.run([str(rust),s,"lojban_text"],capture_output=True,text=True,timeout=5)
                report["syntax"].append(dict(index=i,expected="accept" if i<5 else "reject",**syn.rust_response(p.returncode,p.stdout,s)))
            report["status"]="observed"
        except (OSError,ValueError,TypeError,subprocess.SubprocessError,RuntimeError) as exc:
            report["failure"]=type(exc).__name__
    else:report["failure"]="resource_gate_refused"
    report["previous_exposure_unchanged"]=syn.sha(DIR/"exposures-v5.json")==before
    report["preserved_unchanged"]=all(syn.sha(DIR/name)==digest for name,digest in PRESERVED.items())
    digest=publish(out,report)
    print(json.dumps(dict(status=report["status"],sha256=digest,exposure_sha256=exposure_sha,
        previous_exposure_unchanged=report["previous_exposure_unchanged"],resources=gate,
        morphology=report["morphology"],syntax=report["syntax"]),sort_keys=True))
    return 0 if report["status"]=="observed" else 2

class Tests(unittest.TestCase):
    def test_bad_pin(self):
        with self.assertRaises(ValueError):inputs(b'{}')
    def test_full_consumption(self):
        self.assertEqual(syn.rust_response(0,"VALID (1/2)","lo")["reference_status"],"unknown")
        self.assertEqual(syn.rust_response(1,"INVALID (max_pos=2/2)","lo")["reference_status"],"rejected")
    def test_admission(self):
        g=dict(admitted=True,available_ram_bytes=3*1024**3,cpu_percent=50,
               gpu_observation=[dict(total_mib=8192,used_mib=4000)])
        self.assertTrue(admission(g,1024**3))
        self.assertFalse(admission(g,1024**3-1))
        self.assertFalse(admission(dict(g,cpu_percent=50.1),1024**3))
        self.assertFalse(admission(dict(g,available_ram_bytes=3*1024**3-1),1024**3))
        self.assertFalse(admission(dict(g,gpu_observation=None),1024**3))

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    p.add_argument("--attempt",choices=["v2"])
    a=p.parse_args()
    if a.self_test:sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if not a.attempt:p.error("--attempt v2 required")
    try:sys.exit(run(a.attempt))
    except (ValueError,OSError,TypeError,KeyError):
        print("Reference probe refused",file=sys.stderr);sys.exit(1)

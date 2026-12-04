"""Read-only syntax reference probe; lexical tokens never certify syntax."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
import bekko_reference as ref
import audit_dictionary as audit

NODE_SHA="14c768f33959dd5678c37be4d8c31784f6821dedd3b7fe49831858d6d1345623"
ENTRY_SHA="09230272f03fdcc624e029c520f183397bd71d91f9d4a326ffae32e60e02450a"
RUST_SHA="81a00c72fddbac9ec1828bb7165ee6770266cc6adedf0986fea76e140d17b109"
FIXTURES=("da melbi de","da melbi de @","lo","da melbi de .i","melbi","da melbi de .i da melbi de")
JS=r"""
const fs=require('fs'), l=require(process.argv[1]);
(async()=>{
 const xs=JSON.parse(fs.readFileSync(0,'utf8')), out=[];
 for(const s of xs){
  const a=await l.ilmentufa_off(s,'MTC',false);
  const b=l.romoi_lahi_cmaxes(s), t=b['te spuda'];
  out.push({syntax_status:a.tcini,syntax_error_code:a['te spuda']?.code??null,
    syntax_ast_array:Array.isArray(a['te spuda']),
    lexical_status:b.tcini,lexical_shape:Array.isArray(t)&&t.every(x=>Array.isArray(x)&&x.length===2&&typeof x[0]==='string'&&typeof x[1]==='string'),
    lexical_token_count:Array.isArray(t)?t.length:null});
 }
 console.log(JSON.stringify(out));
})().catch(()=>process.exitCode=1);
"""

def sha(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
    return h.hexdigest()

def rust_response(code,stdout,text):
    n=len(text.encode("ascii"))
    match=re.fullmatch(r"VALID \((\d+)/(\d+)\)",stdout.strip())
    if code==0 and match and tuple(map(int,match.groups()))==(n,n):
        return dict(reference_status="accepted_full_input",full_input_consumed=True,
                    consumed_bytes=n,input_bytes=n)
    match=re.fullmatch(r"INVALID \(max_pos=(\d+)/(\d+)\)",stdout.strip())
    if code==1 and match:
        pos,total=map(int,match.groups())
        if total==n and 0<=pos<=total:
            return dict(reference_status="rejected",full_input_consumed=None,
                        max_error_position=pos,input_bytes=n)
    return dict(reference_status="unknown",full_input_consumed=None,input_bytes=n)

def restricted_shape(text):
    # Scope only: an explicit DA + single ASCII gismu-shaped word + DE.
    # Not a general single-bridi AST classifier or morphology validator.
    return bool(re.fullmatch(r"da [a-z]{5} de",text))

def classify(text,rust):
    if not restricted_shape(text):
        return "unknown"
    if rust.get("reference_status")=="accepted_full_input" and rust.get("full_input_consumed") is True:
        return "reference_accepted_restricted_template"
    return "unknown"

def probe():
    root=ref.ROOT
    node=root/".local-slice-f/node-26.14.0/node.exe"
    parser=root/".local-slice-d/parser"
    rust=root.parent/"lojban_peg_rs/target/release/lojban-parse.exe"
    report=dict(schema_version=1,scope="synthetic reference probe only",local_only=True,
                syntax_certified=False,expert_verified=False,redistribution_verified=False,
                rust_binary_identity_verified=False,node_identity_verified=False,
                independent_source_build_verified=False,cases=[])
    js_rows=[None]*len(FIXTURES)
    try:
        pkg=audit.parser_path(str(parser))
        if sha(node)!=NODE_SHA or sha(pkg/"dist/index.js")!=ENTRY_SHA:
            raise ValueError("pinned Node or entry digest mismatch")
        version=subprocess.check_output([str(node),"--version"],timeout=10).decode().strip()
        if version!="v26.14.0":raise ValueError("Node version mismatch")
        report.update(node_identity_verified=True,node_version=version,node_sha256=NODE_SHA,
                      parser_entry_sha256=ENTRY_SHA,parser_lock_sha256=audit.LOCK_SHA,
                      parser_version="2.0.48")
        p=subprocess.run([str(node),"-e",JS,str(pkg)],input=json.dumps(FIXTURES).encode(),
                         capture_output=True,timeout=30,check=True)
        data=json.loads(p.stdout)
        if not isinstance(data,list) or len(data)!=len(FIXTURES) or not all(isinstance(v,dict) for v in data):
            raise ValueError("unexpected JS response")
        js_rows=data
    except (OSError,ValueError,subprocess.SubprocessError,KeyError) as e:
        report["node_probe_failure"]=type(e).__name__
    try:
        if sha(rust)!=RUST_SHA:raise ValueError("Rust executable mismatch")
        report.update(rust_binary_identity_verified=True,rust_binary_sha256=RUST_SHA,
                      rust_rule="lojban_text",rust_asset="existing sibling project executable")
    except (OSError,ValueError) as e:
        report["rust_probe_failure"]=type(e).__name__
    for i,text in enumerate(FIXTURES):
        result=dict(reference_status="unknown",full_input_consumed=None)
        if report["rust_binary_identity_verified"]:
            try:
                p=subprocess.run([str(rust),text,"lojban_text"],capture_output=True,text=True,timeout=5)
                result=rust_response(p.returncode,p.stdout,text)
            except (OSError,ValueError,subprocess.SubprocessError):
                pass
        report["cases"].append(dict(fixture_index=i,synthetic_input=text,restricted_template=restricted_shape(text),
            rust=result,node=js_rows[i],syntax_reference_status=classify(text,result),
            syntax_certified=False,meaning_status="unknown",place_status="unknown"))
    report["summary"]={k:sum(r["rust"]["reference_status"]==k for r in report["cases"])
                       for k in ("accepted_full_input","rejected","unknown")}
    report["summary"]["restricted_template_reference_accepted"]=sum(r["syntax_reference_status"]!="unknown" for r in report["cases"])
    report["summary"]["node_syntax_missing_module"]=sum((r["node"] or {}).get("syntax_error_code")=="MODULE_NOT_FOUND" for r in report["cases"])
    report["summary"]["lexical_success"]=sum((r["node"] or {}).get("lexical_status")=="snada" for r in report["cases"])
    return report

class Tests(unittest.TestCase):
    def test_full_consumption(self):
        self.assertEqual(rust_response(0,"VALID (11/11)","da melbi de")["reference_status"],"accepted_full_input")
        for code,output in ((0,"VALID (10/11)"),(1,"VALID (11/11)"),(0,"VALID (11/12)"),(0,"VALID"),(0,"VALID (11/11) extra")):
            self.assertEqual(rust_response(code,output,"da melbi de")["reference_status"],"unknown")
    def test_rejection(self):
        self.assertEqual(rust_response(1,"INVALID (max_pos=12/13)","da melbi de @")["reference_status"],"rejected")
        self.assertEqual(rust_response(1,"INVALID (max_pos=14/13)","da melbi de @")["reference_status"],"unknown")
    def test_scope(self):
        accepted=dict(reference_status="accepted_full_input",full_input_consumed=True)
        for s in ("melbi","da","lo","da melbi de .i","da melbi de @","da melbi de .i da melbi de"):
            self.assertEqual(classify(s,accepted),"unknown")
        self.assertEqual(classify("da melbi de",accepted),"reference_accepted_restricted_template")
        self.assertEqual(classify("da melbi de",{"reference_status":"unknown","lexical_status":"snada"}),"unknown")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output");p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.output:p.error("--output required")
    try:
        out=ref.local_path(a.output)
        if out.relative_to(ref.ROOT).parts[0]!=".local-slice-h" or out.exists():
            raise ValueError("new local H output required")
        data=probe()
        raw=(json.dumps(data,sort_keys=True,ensure_ascii=False,allow_nan=False,indent=2)+"\n").encode()
        out.parent.mkdir(parents=True,exist_ok=True)
        with out.open("xb") as f:f.write(raw)
        print(json.dumps(dict(summary=data["summary"],sha256=hashlib.sha256(raw).hexdigest(),
                              syntax_certified=False),sort_keys=True))
    except (OSError,ValueError,TypeError,KeyError):
        print("Syntax reference refused",file=sys.stderr);return 1
    return 0

if __name__=="__main__":sys.exit(main())

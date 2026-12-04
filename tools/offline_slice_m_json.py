"""Isolated lightweight regression, not an LLM inference benchmark."""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import local_semantic as ls
from offline_slice_k_semantic import digest, ELF, ELF_SHA
from offline_qwen_native import namespace,route_probe,validated

ROOT=ls.ROOT
SOURCE=".local-slice-e/semantic-0.6b-detail-replay.json"
SOURCE_SHA="f20a994d138b04712e501216caf2973dfd9d050e3f618cf4d4487397c411582c"
MODEL_RESULT=".local-slice-e/semantic-0.6b.json"
MODEL_RESULT_SHA="1f29f7dec08de0becfe533e61b168a4c602ef90d7dd62fef8ee728d07795ee9a"
RUNNER_SHA="3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1"
OUTPUT=".local-slice-m/json-v3"

def require(ok,reason):
    if not ok:raise ValueError(reason)

def run(parent):
    require(sys.platform=="linux","native Linux required")
    network=namespace(parent)
    blocked=route_probe()
    pins={SOURCE:SOURCE_SHA,MODEL_RESULT:MODEL_RESULT_SHA,ELF:ELF_SHA,"tools/local_semantic.py":RUNNER_SHA}
    require(all(digest(ROOT/p)==h for p,h in pins.items()),"pin mismatch")
    raw=(ROOT/SOURCE).read_bytes()
    value=ls.strict_json(raw);ls.validate_worker_request(value)
    require(ls.strict_json(b'{"n":1.25e2}')=={"n":125.0},"finite number refused")
    prior=ls.read_local_json(MODEL_RESULT)
    manifest=prior["runner"]["artifact_manifest"]
    require(validated(prior,manifest),"stored model result contract rejected")
    bad_metrics={}
    for field,wrong in (("total_s",0),("input_tokens",4097),("output_tokens",10),
                        ("vram_used_by_this_backend_bytes",False),("runtime",{}),("seed",0)):
        candidate=copy.deepcopy(prior);candidate["runner"][field]=wrong
        require(not validated(candidate,manifest),"invalid stored metric accepted")
        bad_metrics[field]=True
    out=ROOT/OUTPUT
    out.mkdir(parents=True,exist_ok=False)
    # Preserve all request/row content, mutate an irrelevant envelope field.
    body=json.dumps(value,ensure_ascii=False,separators=(",",":")).encode()
    require(body.endswith(b"}"),"invalid original envelope")
    checks={}
    for label,addition in (("overflow",b',"numeric_probe":1e10000}'),
                           ("negative_overflow",b',"numeric_probe":-1e10000}'),
                           ("deep_nesting",b',"numeric_probe":'+b'['*2000+b'0'+b']'*2000+b'}'),
                           ("surrogate",b',"numeric_probe":"\\ud800"}'),
                           ("integer_bound",b',"numeric_probe":'+b'9'*129+b'}'),
                           ("duplicate_key",b',"request_sha256":"duplicate"}')):
        request=out/(label+".json");target=out/(label+"-output.json")
        with request.open("xb") as f:f.write(body[:-1]+addition)
        proc=subprocess.run([sys.executable,"-B","-S",str(ROOT/"tools/local_semantic.py"),"infer-worker","--model","0.6b","--request",str(request),"--output",str(target)],capture_output=True,timeout=15)
        expected=b"UnicodeEncodeError" if label=="surrogate" else b"ValueError"
        require(proc.returncode==1 and proc.stderr.strip()==b"local semantic operation failed: "+expected and not target.exists(),"invalid JSON not refused before dependencies")
        checks[label]=dict(exit_code=proc.returncode,exception=expected.decode(),output_created=False)
    for label in ("wrong_digest","wrong_candidate_id","existing_output"):
        modified=copy.deepcopy(value)
        if label=="wrong_digest":modified["request_sha256"]="0"*64
        if label=="wrong_candidate_id":modified["request"]["existing"][0]["id"]="s999"
        request=out/(label+".json");target=out/(label+"-output.json")
        with request.open("xb") as f:f.write(json.dumps(modified,ensure_ascii=False).encode())
        if label=="existing_output":
            with target.open("xb") as f:f.write(b"preserve")
        proc=subprocess.run([sys.executable,"-B","-S",str(ROOT/"tools/local_semantic.py"),"infer-worker","--model","0.6b","--request",str(request),"--output",str(target)],capture_output=True,timeout=15)
        require(proc.returncode==1 and proc.stderr.strip()==b"local semantic operation failed: ValueError","invalid envelope not refused")
        require(target.read_bytes()==b"preserve" if label=="existing_output" else not target.exists(),"unexpected output modification")
        checks[label]=dict(exit_code=proc.returncode,output_unchanged=True)
    require(all(digest(ROOT/p)==h for p,h in pins.items()),"post-run pin mismatch")
    evidence=dict(scope="lightweight stored request validation; synthetic malformed envelope fields",checks=checks,
                  original_request_valid=True,runner_sha256=RUNNER_SHA,source_sha256=SOURCE_SHA,elf_sha256=ELF_SHA,
                  namespace=network,route_probe=blocked,stored_model_result_sha256=MODEL_RESULT_SHA,
                  stored_model_metrics_contract_valid=True,invalid_metric_checks=bad_metrics,
                  runtime_dependency_presence={k:importlib.util.find_spec(k) is not None for k in ("torch","transformers","psutil","safetensors")},
                  pins_unchanged=True,new_model_inference=False,new_exposures=0,external_llm_calls=0,
                  formal_offline_gate=False,formal_quality_gate=False,freeze_allowed=False)
    data=(json.dumps(evidence,sort_keys=True,allow_nan=False)+"\n").encode()
    with (out/"evidence.json").open("xb") as f:f.write(data)
    print(json.dumps(dict(checks=len(checks),evidence_sha256=hashlib.sha256(data).hexdigest())))

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--parent-net",required=True)
    run(p.parse_args().parent_net)

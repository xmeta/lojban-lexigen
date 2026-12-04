"""Fixed local development performance evidence, never a formal Pareto gate.

Recalculate available warm observations and preserve incomparable/missing
scopes. No private test, embedding inference, downloads, or public raw rows.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import unittest

import bekko_reference as bk
import local_semantic as ls
import openvino_reference as ov
from offline_slice_k_semantic import digest

ROOT=ls.ROOT
OUT=ROOT/".local-slice-n/performance-inventory-v1/evidence.json"
PINS={
    ".local-slice-g/a8m-comparison-g2.json":"c920a3294429ccc61d9ae9b98dbf07a241885b46a2dad66987f04515da4410d6",
    ".local-slice-g/a25m-comparison-g2.json":"a07fb21c75c2e83c0b0708e7b34e41fa331a93311e17d000fbf61928d805f34d",
    ".local-slice-d/full-a8m.vectors.sqlite":"2fbdb8577604bbe85a482b50bbce780fe1e57deb3caaaf09112eb59067911e53",
    ".local-slice-d/full-a25m.vectors.sqlite":"ac34438caab4de88e76450a0d4f4a4e4eb52b1babf51ce43cb038ada8777754e",
    ".local-slice-h/lexical-latency.json":"470fe67d8bd7409e78f68b1603ac6c70e6ee7c55419e0f0ffda38add2dd4ad43",
    ".local-slice-e/semantic-0.6b.json":"1f29f7dec08de0becfe533e61b168a4c602ef90d7dd62fef8ee728d07795ee9a",
    ".local-slice-e/semantic-1.7b.json":"e6d5bcc1532783a3f10d5bee3274159a01a6efd090e80fcb6cd0fa47b9d7bcb9",
    ".local-slice-n/native-lexical-cold-v1/evidence.json":"829b7aa356831d2e42ea360ddf1b5fc7a56e3a657076c449587e26d4acff7eeb",
    ".local-slice-n/native-lexical-cold-v3/evidence.json":"8dc7546871ff2619da5cdefd84d335b566832a56b2116c1d498625de243a1979",
    ".local-slice-m/replay-v2/native-evidence.json":"edbf094437495e99b8eacac311da6aebddfd788a8e5b93b4a521f828a4f5eba3",
}
STAGES=("tokenize_s","inference_s","pooling_s","total_s")
INPUT_SHA="3144249238cd37a99dfb5ad261ca853aa9bf2ee7eb0c22e12a8732d8c8046baf"
ORDERED_SHA="d358e9592e025551779d5b33d8d6019c7b6bddb8efc82bab6653e091962bb6da"
CORPUS="37cbafde9f04d09d2e37700887d3de5da88baadd630f19c21b616f3baf6fb13b"
PROVENANCE="47fb26aff341652b111ff827927a6a5519e50b9b774e3c6fcaa9c321e2b67994"

def require(ok,reason):
    if not ok:raise ValueError(reason)

def number(v):
    return type(v) in (float,int) and 0<=v<=86400 and math.isfinite(v)

def warm(records):
    require(isinstance(records,list) and len(records)==12,"expected four passes of three")
    for i,row in enumerate(records):
        require(type(row["index"]) is int and row["index"]==i and type(row["token_count"]) is int and 0<row["token_count"]<=512
                and all(number(row[k]) for k in STAGES),"invalid sample")
        require(row["total_s"]+1e-6>=sum(row[k] for k in STAGES[:-1]),"invalid stage sum")
    require([r["token_count"] for r in records]==[r["token_count"] for r in records[:3]]*4,"input length drift")
    return ov.stage_stats(records[3:])

def summary(v):
    require(isinstance(v,dict) and set(v)==set(STAGES),"invalid summary")
    for row in v.values():
        require(set(row)=={"n","p50_s","p95_s"} and type(row["n"]) is int and row["n"]==9
                and number(row["p50_s"]) and number(row["p95_s"]) and row["p50_s"]<=row["p95_s"],"invalid warm percentiles")
    return v

def read(name):
    path=ROOT/name
    require(path.is_file() and not path.is_symlink() and digest(path)==PINS[name],"input pin mismatch")
    return ls.strict_json(path.read_bytes())

def comparison(model):
    path=f".local-slice-g/{model}-comparison-g2.json"
    d=read(path)
    rev,h,model_bytes=bk.MODELS[model];idx=f".local-slice-d/full-{model}.vectors.sqlite"
    require(d["status"]=="measured" and d["model"]==model and d["revision"]==rev
            and d["input_raw_sha256"]==INPUT_SHA and d["ordered_text_sha256"]==ORDERED_SHA
            and d["tokenizer_sha256"]==bk.TOKENIZER[0] and d["dimensions"]==384
            and d["batch_size"]==1 and d["max_length"]==512 and d["threads"]==2 and d["device"]=="CPU"
            and d["precision_hint"]=="<Type: 'float32'>" and d["warm_repetitions"]==3,"comparison identity")
    i=d["identity"];p=i["model_profile"]
    require(i["corpus_sha256"]==CORPUS and i["provenance_sha256"]==PROVENANCE and i["row_count"]==15685
            and i["index_file_sha256"]==PINS[idx] and i["index_bytes"]==(ROOT/idx).stat().st_size
            and p["model_revision"]==rev and p["model_sha256"]==h and p["tokenizer_sha256"]==bk.TOKENIZER[0]
            and p["intra_op_threads"]==2 and p["inter_op_threads"]==1,"index identity")
    ov_stats=warm(d["sample_timings"])
    require(ov_stats==summary(d["warm_latency_summary"]),"warm recomputation mismatch")
    ort_stats=summary(d["ort_warm_latency_summary"])
    require(d["vram_backend_bytes"]==0 and type(d["vram_backend_bytes"]) is int and d["agreement"]["sample_count"]==12,"measurement scope")
    require(all(number(d[k]) for k in ("cold_load_s","ort_cold_load_s")),"load timing")
    require(all(type(d[k]) is int and d[k]>0 for k in ("rss_sampled_peak_bytes","ort_rss_sampled_peak_bytes")),"RSS scope")
    require(d["ort_file_bytes"]["model"]==model_bytes and d["ort_file_bytes"]["tokenizer"]==bk.TOKENIZER[1],"artifact size")
    ir_bytes=sum(x["bytes"] for x in d["ir"]["artifacts"].values())
    for file,_,_,size in bk.paths(model):require(file.is_file() and file.stat().st_size==size,"local ONNX asset missing")
    for n,v in d["ir"]["artifacts"].items():
        require((ov.ir_dir(model)/n).is_file() and (ov.ir_dir(model)/n).stat().st_size==v["bytes"],"local IR asset missing")
    return dict(model=model,revision=rev,index_bytes=i["index_bytes"],tokenizer_bytes=bk.TOKENIZER[1],
                same_ordered_input_sha256=ORDERED_SHA,rows=15685,cold_independent_processes=0,
                warm_passes=3,warm_queries_per_pass=3,scope="historical Windows embedding only; ORT then OV same process",
                ort=dict(warm=ort_stats,raw_warm_recomputed=False,load_s=d["ort_cold_load_s"],rss_sampled_peak_bytes=d["ort_rss_sampled_peak_bytes"],model_bytes=model_bytes),
                openvino=dict(warm=ov_stats,raw_warm_recomputed=True,load_s=d["cold_load_s"],rss_sampled_peak_bytes=d["rss_sampled_peak_bytes"],model_bytes=ir_bytes),
                vram_backend_bytes=0,system_peak_vram=None,search_fusion_latency=None,formal_comparison=False)

def run():
    require(not OUT.parent.exists(),"new output required")
    source=digest(Path(__file__))
    require(all(digest(ROOT/p)==h for p,h in PINS.items()),"input pins")
    models=[comparison(m) for m in ("a8m","a25m")]
    win=read(".local-slice-h/lexical-latency.json")
    v1=read(".local-slice-n/native-lexical-cold-v1/evidence.json");v3=read(".local-slice-n/native-lexical-cold-v3/evidence.json")
    require(win["completed_processes"]==8 and win["latency_s"] is None and v1["completed"]==4 and v1["latency_s"] is None
            and v3["completed"]==0 and v3["latency_s"] is None and v3["prior_evidence_sha256"]==PINS[".local-slice-n/native-lexical-cold-v1/evidence.json"],"missing cold scope changed")
    q06=read(".local-slice-e/semantic-0.6b.json");q17=read(".local-slice-e/semantic-1.7b.json")
    ls.validate_worker_request(q06);m=ls.validate_worker_metrics(q06["runner"],"0.6b","choice-detail")
    require(q17["runner"]["status"]=="model_timeout" and q17["result"]["model_status"]=="model_timeout","timeout evidence changed")
    replay=read(".local-slice-m/replay-v2/native-evidence.json")
    require(replay["pins_after"] is True and replay["fixture_crud_verified"] is True and len(replay["checks"])==21,"replay scope")
    report=dict(scope="aggregate fixed historical development observations, not a new benchmark",
                input_pins=PINS,runner_sha256=source,embedding=models,
                lexical_cold=[dict(platform="Windows",n=8,p50=None,p95=None),dict(platform="native Linux v1",n=4,p50=None,p95=None),dict(platform="native Linux v3",n=0,p50=None,p95=None)],
                qwen={"0.6b":{"saved_validated_output":True,"worker_total_s":m["total_s"],"sampled_peak_rss_bytes":m["rss_sampled_peak_bytes"],"new_inference":False},
                      "1.7b":{"timeout_s":240,"success":False},"4b":{"catalogued":True,"native_measurement":None,"local_model_directory_present":ls.model_path("4b").is_dir()}},
                unmeasured_candidates=["E5","Granite","Harrier"],candidate_exclusion_final=False,
                historical_replay_checks=21,build_update_new_measurements=False,formal_gold=0,
                freeze_allowed=False,formal_quality_gate=False,formal_performance_gate=False,pareto_selection=None,
                external_llm_calls=0,new_model_inference=False,new_exposures=0,private_test_accessed=False)
    require(all(digest(ROOT/p)==h for p,h in PINS.items()) and digest(Path(__file__))==source,"post pins")
    OUT.parent.mkdir(parents=True,exist_ok=False)
    raw=(json.dumps(report,sort_keys=True,allow_nan=False)+"\n").encode()
    with OUT.open("xb") as f:f.write(raw)
    print(json.dumps(dict(embedding_models=len(models),ov_warm_recomputed=True,ort_raw_unavailable=True,pins=len(PINS),
                          evidence_sha256=hashlib.sha256(raw).hexdigest(),formal_performance_gate=False)))

class Tests(unittest.TestCase):
    def test_warm(self):
        r=[dict(index=i,token_count=4,tokenize_s=.1,inference_s=.2,pooling_s=.1,total_s=.5) for i in range(12)]
        self.assertEqual(warm(r)["total_s"],dict(n=9,p50_s=.5,p95_s=.5))
        for key,value in (("index",True),("token_count",0),("total_s",.1),("inference_s",False)):
            bad=[dict(x) for x in r];bad[4][key]=value
            with self.assertRaises(ValueError):warm(bad)
        with self.assertRaises(ValueError):warm(r[:11])

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False);g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test",action="store_true");g.add_argument("--run",action="store_true")
    a=p.parse_args()
    if a.self_test:raise SystemExit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    run()

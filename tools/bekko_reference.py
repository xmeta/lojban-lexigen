"""Pinned Bekko CPU reference. Explicit prepare is the only network operation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import math
import importlib.metadata
import time
import urllib.request
import unittest

ROOT = Path(__file__).resolve().parent.parent
MODELS = {
    "a8m": ("c721113d59a1d91b447450324f51c4b3332c924a",
            "96d8cc6199e96357b21b2fb12f6d7ffd2d4abc7b182fe94b5468fbd6dc819af7", 130099079),
    "a25m": ("44f0b8af0f487acd0ccf1a7cb7ae7a29a6dfc09c",
             "d676a3d4f769e63de4bf6778068761eced1721f29b1b6909e94b3f9544e2edd3", 199300251),
}
TOKENIZER = ("8bd47075711f75a143d1b78e01a41cc65c1c591b00d3cfeffc23db07adce1392", 34363442)
MAX_LENGTH = 512
MAX_SAMPLES = 4096
DIM = 384
CHUNK = 1024 * 1024

def local_path(value):
    p = Path(value)
    if not p.is_absolute():
        p = ROOT / p
    p = p.resolve()
    parts = p.relative_to(ROOT).parts
    if len(parts) < 2 or not parts[0].startswith(".local-"):
        raise ValueError("path must be inside a project .local- directory")
    return p

def verify(path, expected, size):
    if path.stat().st_size != size:
        raise ValueError("artifact size mismatch")
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    if h.hexdigest() != expected:
        raise ValueError("artifact hash mismatch")

def paths(model):
    revision, sha, size = MODELS[model]
    base = f".local-models/bekko-{model}/{revision}"
    return [(local_path(f"{base}/model.onnx"), "onnx/model.onnx", sha, size),
            (local_path(f"{base}/tokenizer.json"), "tokenizer.json", *TOKENIZER)]

def download(model, path, remote, sha, size):
    if path.exists():
        verify(path, sha, size)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    revision = MODELS[model][0]
    url = f"https://huggingface.co/hotchpotch/bekko-embedding-v1-{model}/resolve/{revision}/{remote}"
    started = time.monotonic()
    h = hashlib.sha256()
    count = 0
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            temp = Path(f.name)
            req = urllib.request.Request(url, headers={"User-Agent": "lexigen-bekko-reference/1"})
            with urllib.request.urlopen(req, timeout=20) as response:
                if not response.geturl().startswith("https://"):
                    raise ValueError("non-HTTPS redirect")
                while True:
                    if time.monotonic() - started > 180:
                        raise TimeoutError("download time budget exceeded")
                    chunk = response.read(CHUNK)
                    if not chunk:
                        break
                    count += len(chunk)
                    if count > size:
                        raise ValueError("download exceeds pinned size")
                    h.update(chunk)
                    f.write(chunk)
            if count != size or h.hexdigest() != sha:
                raise ValueError("download size or SHA-256 mismatch")
        os.replace(temp, path)
        temp = None
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)

def prepare(model):
    for path, remote, sha, size in paths(model):
        download(model, path, remote, sha, size)
        print(json.dumps({"model":model,"artifact":remote,"bytes":size,"sha256":sha,"verified":True}), flush=True)

def pool(hidden, mask):
    import numpy as np
    if hidden.ndim != 3 or hidden.shape[:2] != mask.shape or hidden.shape[2] != DIM:
        raise ValueError("unexpected token embedding shape")
    counts = mask.sum(axis=1)
    if (counts <= 0).any():
        raise ValueError("empty attention mask")
    result = (hidden.astype(np.float32) * mask[...,None]).sum(axis=1) / counts[:,None]
    norms = np.linalg.norm(result, axis=1, keepdims=True)
    if not np.isfinite(result).all() or not np.isfinite(norms).all() or (norms <= 0).any():
        raise ValueError("invalid pooled vector")
    return (result / norms).astype(np.float32)

def ordered_hash(samples):
    # Canonical UTF-8 JSON array, no insignificant whitespace, no Unicode normalization.
    return hashlib.sha256(json.dumps(samples, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()

def summarize_samples(records):
    result = {}
    for key in ("tokenize_s", "inference_s", "pooling_s", "total_s"):
        remaining = sorted(r[key] for r in records[1:])
        def percentile(p):
            return remaining[math.ceil(p * len(remaining)) - 1] if remaining else None
        result[key] = {"first_s": records[0][key], "remaining_n":len(remaining),
                       "remaining_p50_s":percentile(.5), "remaining_p95_s":percentile(.95)}
    return result

class RssSampler:
    def __init__(self, process):
        self.process = process
        self.stop = threading.Event()
        self.samples = []
        self.thread = threading.Thread(target=self.run, daemon=True)
    def sample(self):
        self.samples.append(self.process.memory_info().rss)
    def run(self):
        while not self.stop.wait(.02):
            self.sample()
    def __enter__(self):
        self.sample()
        self.thread.start()
        return self
    def __exit__(self, *args):
        self.stop.set()
        self.thread.join()
        self.sample()

def embed(model, input_path, output_path):
    import psutil
    with RssSampler(psutil.Process()) as rss:
        result, out = embed_measured(model, input_path, output_path)
    result["rss_sampled_peak_bytes"] = max(rss.samples)
    result["rss_sample_count"] = len(rss.samples)
    result["rss_sampling_interval_s"] = .02
    result["rss_scope"] = "process RSS, sampled during embed before output serialization; not true peak"
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf-8") as f:
        json.dump(result,f,allow_nan=False,ensure_ascii=False)
    print(json.dumps({**{k:v for k,v in result.items() if k not in ("vectors","sample_timings")},"output_bytes":out.stat().st_size},ensure_ascii=False),flush=True)

def embed_measured(model, input_path, output_path, *, require_fp32=False):
    import numpy as np
    import onnxruntime as ort
    import tokenizers
    import psutil
    start = time.perf_counter()
    timings = {}
    inp, out = local_path(input_path), local_path(output_path)
    if out.exists() or inp == out:
        raise ValueError("output exists or equals input")
    if inp.stat().st_size > 16 * CHUNK:
        raise ValueError("input too large")
    raw = inp.read_bytes()
    samples = json.loads(raw.decode("utf-8"))
    if not isinstance(samples,list) or not 1 <= len(samples) <= MAX_SAMPLES or not all(
            isinstance(s,str) and s.strip() and len(s) <= 65536 for s in samples):
        raise ValueError("expected nonempty bounded JSON list of nonempty strings")
    for path, _, sha, size in paths(model):
        verify(path,sha,size)
    timings["verify_and_read_s"] = time.perf_counter()-start
    t = time.perf_counter()
    model_path, tokenizer_path = [item[0] for item in paths(model)]
    tok = tokenizers.Tokenizer.from_file(str(tokenizer_path))
    pad = tok.token_to_id("[PAD]")
    if pad is None:
        pad = tok.token_to_id("<pad>")
    if pad is None:
        raise ValueError("unknown padding token")
    tok.enable_truncation(max_length=MAX_LENGTH)
    tok.enable_padding(pad_id=pad,pad_token=tok.id_to_token(pad))
    options = ort.SessionOptions()
    options.intra_op_num_threads = 2
    options.inter_op_num_threads = 1
    session = ort.InferenceSession(str(model_path), sess_options=options, providers=["CPUExecutionProvider"])
    inputs = session.get_inputs()
    outputs = session.get_outputs()
    allowed = {"input_ids","attention_mask","token_type_ids"}
    names = {i.name for i in inputs}
    if not {"input_ids","attention_mask"} <= names or not names <= allowed:
        raise ValueError("unsupported model inputs")
    candidates = [o for o in outputs if len(o.shape)==3 and o.shape[-1]==DIM]
    if len(candidates)!=1:
        raise ValueError("expected unique 384-dimensional token output")
    if require_fp32 and (candidates[0].type!="tensor(float)" or session.get_providers()!=["CPUExecutionProvider"]):
        raise ValueError("strict FP32 CPU output required")
    timings["load_s"]=time.perf_counter()-t
    vectors=[]
    records=[]
    timings.update(tokenize_s=0.0, inference_s=0.0, pooling_s=0.0)
    for sample in samples:
        t=time.perf_counter()
        sample_start=t
        enc=tok.encode_batch([sample])
        fields={"input_ids":[e.ids for e in enc],"attention_mask":[e.attention_mask for e in enc],
                "token_type_ids":[e.type_ids for e in enc]}
        feed={}
        for i in inputs:
            if i.type not in ("tensor(int64)","tensor(int32)"):
                raise ValueError("unsupported input dtype")
            feed[i.name]=np.asarray(fields[i.name],dtype=np.int64 if i.type=="tensor(int64)" else np.int32)
        mask=np.asarray(fields["attention_mask"],dtype=np.float32)
        token_time=time.perf_counter()-t
        timings["tokenize_s"]+=token_time
        t=time.perf_counter()
        hidden=session.run([candidates[0].name],feed)[0]
        inference_time=time.perf_counter()-t
        if require_fp32 and (hidden.dtype!=np.float32 or not np.isfinite(hidden).all()):
            raise ValueError("nonfinite or non-FP32 ORT output")
        timings["inference_s"]+=inference_time
        t=time.perf_counter()
        vectors.extend(pool(hidden,mask).tolist())
        pooling_time=time.perf_counter()-t
        timings["pooling_s"]+=pooling_time
        records.append({"index":len(records),"token_count":int(mask.sum()),"tokenize_s":token_time,
                        "inference_s":inference_time,"pooling_s":pooling_time,"total_s":time.perf_counter()-sample_start})
    revision, sha, _=MODELS[model]
    result={"model":model,"model_revision":revision,"model_sha256":sha,
            "tokenizer_sha256":TOKENIZER[0],"input_template":"identity (no prefix)",
            "pooling":"attention-mask mean then L2 normalization","dimensions":DIM,
            "vectors":vectors,"sample_count":len(samples),"max_length":MAX_LENGTH,
            "input_raw_sha256":hashlib.sha256(raw).hexdigest(),
            "ordered_text_sha256":ordered_hash(samples),
            "ordered_text_hash_encoding":"UTF-8 JSON array, ensure_ascii=false, compact separators, no normalization",
            "file_bytes":{"input":len(raw),"model":model_path.stat().st_size,"tokenizer":tokenizer_path.stat().st_size},
            "dependencies":{name:{"version":importlib.metadata.version(name),"license":license}
                for name,license in {"numpy":"BSD-3-Clause","onnxruntime":"MIT","tokenizers":"Apache-2.0","psutil":"BSD-3-Clause"}.items()},
            "model_license":{"declared":"MIT","basis":"upstream model card declaration; bundled notices not independently audited"},
            "license_scope":"top-level dependency licenses; bundled/transitive notices not audited",
            "sample_timings":records,"latency_summary":summarize_samples(records),
            "percentile_method":"nearest rank; excludes first sample",
            "batch_size":1,"intra_op_threads":2,"inter_op_threads":1,
            "runtime":{"onnxruntime":ort.__version__,"numpy":np.__version__,"tokenizers":tokenizers.__version__,
                       "providers":session.get_providers(),"python":sys.version.split()[0]},
            "inputs":[{"name":i.name,"shape":i.shape,"type":i.type} for i in inputs],
            "outputs":[{"name":o.name,"shape":o.shape,"type":o.type} for o in outputs],
            "token_output":candidates[0].name,"timings":timings,
            "rss_bytes_at_end":psutil.Process().memory_info().rss,
            "total_before_write_s":time.perf_counter()-start,
            "evaluation_status":"reference inference only; not fixed evaluation"}
    return result, out

class Tests(unittest.TestCase):
    def test_order_and_percentiles(self):
        self.assertNotEqual(ordered_hash(["a","b"]),ordered_hash(["b","a"]))
        self.assertNotEqual(ordered_hash(["ab","c"]),ordered_hash(["a","bc"]))
        records=[dict.fromkeys(("tokenize_s","inference_s","pooling_s","total_s"),x) for x in (9,1,2,3)]
        self.assertEqual(summarize_samples(records)["total_s"],{"first_s":9,"remaining_n":3,"remaining_p50_s":2,"remaining_p95_s":3})
        self.assertIsNone(summarize_samples(records[:1])["total_s"]["remaining_p95_s"])
    def test_pool(self):
        import numpy as np
        h=np.zeros((1,3,DIM),dtype=np.float32)
        h[0,0,0]=2; h[0,1,1]=2; h[0,2,2]=100
        v=pool(h,np.array([[1,1,0]],dtype=np.float32))
        np.testing.assert_allclose(v[0,:3],[2**-.5,2**-.5,0],rtol=1e-6)
        with self.assertRaises(ValueError):
            pool(h,np.zeros((1,3)))
    def test_path(self):
        for p in ("tools/out.json","../escape.json",".local-test/../../escape"):
            with self.assertRaises(ValueError):
                local_path(p)
    def test_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"test"
            p.write_bytes(b"x")
            verify(p,hashlib.sha256(b"x").hexdigest(),1)
            with self.assertRaises(ValueError):
                verify(p,"0"*64,1)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    subs=parser.add_subparsers(dest="cmd",required=True)
    for name in ("prepare","embed"):
        p=subs.add_parser(name)
        p.add_argument("--model",choices=MODELS,required=True)
        if name=="embed":
            p.add_argument("--input",required=True)
            p.add_argument("--output",required=True)
    subs.add_parser("self-test")
    args=parser.parse_args()
    if args.cmd=="self-test":
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    try:
        if args.cmd=="prepare":
            prepare(args.model)
        else:
            embed(args.model,args.input,args.output)
    except Exception as exc:
        print(f"Reference failed: {type(exc).__name__}: {exc}",file=sys.stderr)
        return 1
    return 0
if __name__=="__main__":
    sys.exit(main())

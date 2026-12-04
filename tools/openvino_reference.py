"""Local-only pinned Bekko OpenVINO CPU comparison, never a quality gate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sqlite3
import math
import sys
import tempfile
import time
import unittest
import urllib.request
import bekko_reference as ref

IR = {
    "a8m": ("03330e53ab0dd085ff7e24e0dceb9669177f06414657b76276c130eb9e40d53a",
            "b7ff2725e50679f93684bc3f17e9f8c87528839d"),
    "a25m": ("681376c9649f9bec865afe3121c279611ec4d3a1d7d0effbb90edc2bf52e740a",
             "1ed6cbab4dd6180266199dac5130d9f4750f4aa0"),
}
MAX_SAMPLES = 16
MAX_ARTIFACT = 512 * 1024**2
FIXED_BYTES = {
    "a8m": (130013028, 176731, "087070db9d3f9fbf00b61bd672aac28f046b316db5b073a4c25086ad1ce7d9e6"),
    "a25m": (199050084, 489025, "29ca51ef30430408d503dd494c31daf8c9f74e03c64c992f559142254fc356c4"),
}
MIN_AVAILABLE = 3 * 1024**3
MAX_CPU_PERCENT = 50

def resource_gate():
    import psutil
    ram=psutil.virtual_memory()
    cpu=psutil.cpu_percent(interval=1)
    gpu=None
    try:
        p=subprocess.run(["nvidia-smi","--query-gpu=memory.total,memory.used,utilization.gpu",
                          "--format=csv,noheader,nounits"],capture_output=True,text=True,timeout=5,check=True)
        gpu=[dict(zip(("total_mib","used_mib","utilization_percent"),map(int,line.split(","))))
             for line in p.stdout.splitlines() if line.strip()]
    except (OSError,ValueError,subprocess.SubprocessError):
        pass
    return dict(available_ram_bytes=ram.available,total_ram_bytes=ram.total,cpu_percent=cpu,
                gpu_observation=gpu,minimum_available_bytes=MIN_AVAILABLE,
                maximum_cpu_percent=MAX_CPU_PERCENT,
                admitted=ram.available>=MIN_AVAILABLE and cpu<=MAX_CPU_PERCENT,
                scope="CPU admission snapshot, not an enforced memory cap; GPU observation only")

def save_evidence(path,value):
    out=ref.local_path(path)
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf8") as f:json.dump(value,f,allow_nan=False,sort_keys=True)
    print(json.dumps({k:v for k,v in value.items() if k not in ("vectors","sample_timings")},sort_keys=True),flush=True)

def digest(path, kind):
    size = path.stat().st_size
    if not 0 < size <= MAX_ARTIFACT:
        raise ValueError("invalid artifact size")
    h = hashlib.sha1() if kind == "git" else hashlib.sha256()
    if kind == "git":
        h.update(f"blob {size}\0".encode("ascii"))
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(ref.CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()

def verify(path, kind, expected, size):
    if path.stat().st_size != size or digest(path, kind) != expected:
        raise ValueError("IR size or identity mismatch")

def urls(model):
    revision = ref.MODELS[model][0]
    repo = f"hotchpotch/bekko-embedding-v1-{model}"
    return (f"https://huggingface.co/api/models/{repo}/revision/{revision}?blobs=true",
            f"https://huggingface.co/{repo}/resolve/{revision}/")

def ir_dir(model):
    return ref.local_path(f".local-slice-g/ir/{model}/{ref.MODELS[model][0]}")

def catalog(model, data):
    if data.get("sha") != ref.MODELS[model][0]:
        raise ValueError("repository revision mismatch")
    result = {}
    for entry in data["siblings"]:
        name = entry.get("rfilename", "")
        if name not in ("openvino/openvino_model.xml", "openvino/openvino_model.bin"):
            continue
        kind, expected = ("git", IR[model][1]) if name.endswith(".xml") else ("sha", IR[model][0])
        actual = entry.get("blobId") if kind == "git" else (entry.get("lfs") or {}).get("sha256")
        size = entry.get("size")
        fixed_size=FIXED_BYTES[model][1 if kind=="git" else 0]
        if actual != expected or type(size) is not int or size!=fixed_size:
            raise ValueError("pinned IR metadata mismatch")
        result[Path(name).name] = dict(remote=name, kind=kind, identity=expected, bytes=size)
    if set(result) != {"openvino_model.xml", "openvino_model.bin"}:
        raise ValueError("pinned IR files absent")
    return result

def fetch(url, path, spec):
    if path.exists():
        verify(path, spec["kind"], spec["identity"], spec["bytes"])
        return
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            temp = Path(f.name)
            count = 0
            start = time.monotonic()
            with urllib.request.urlopen(url, timeout=20) as response:
                if not response.geturl().startswith("https://"):
                    raise ValueError("insecure redirect")
                while True:
                    if time.monotonic()-start > 180:
                        raise TimeoutError("IR download budget exceeded")
                    chunk = response.read(ref.CHUNK)
                    if not chunk:
                        break
                    count += len(chunk)
                    if count > spec["bytes"]:
                        raise ValueError("IR download exceeds size")
                    f.write(chunk)
        verify(temp, spec["kind"], spec["identity"], spec["bytes"])
        os.link(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)

def prepare(model):
    api, base = urls(model)
    with urllib.request.urlopen(api, timeout=20) as response:
        data = json.loads(response.read(2*1024**2))
    specs = catalog(model, data)
    directory = ir_dir(model)
    directory.mkdir(parents=True, exist_ok=True)
    for name, spec in specs.items():
        fetch(base+spec["remote"], directory/name, spec)
        spec["sha256"] = digest(directory/name, "sha")
        if name.endswith(".xml") and spec["sha256"]!=FIXED_BYTES[model][2]:
            raise ValueError("fixed XML SHA256 mismatch")
    manifest = dict(model=model, revision=ref.MODELS[model][0], metadata_url=api,
                    artifacts=specs, license_scope="model card MIT; IR redistribution not audited",
                    local_only=True)
    path = directory/"manifest.json"
    if path.exists():
        if json.loads(path.read_bytes()) != manifest:
            raise ValueError("existing manifest differs")
    else:
        with path.open("x", encoding="utf8") as f:
            json.dump(manifest, f, sort_keys=True)
    print(json.dumps(manifest, sort_keys=True))

def artifacts(model):
    directory = ir_dir(model)
    m = json.loads((directory/"manifest.json").read_bytes())
    if m["model"] != model or m["revision"] != ref.MODELS[model][0]:
        raise ValueError("IR manifest identity mismatch")
    for name, kind, expected in (
        ("openvino_model.xml","git",IR[model][1]),
        ("openvino_model.bin","sha",IR[model][0])):
        spec=m["artifacts"][name]
        size=FIXED_BYTES[model][1 if kind=="git" else 0]
        sha=FIXED_BYTES[model][2] if kind=="git" else IR[model][0]
        if spec["bytes"]!=size or spec["sha256"]!=sha:
            raise ValueError("fixed IR manifest mismatch")
        verify(directory/name,kind,expected,size)
        verify(directory/name,"sha",sha,size)
    return directory,m

def compare_vectors(a,b):
    import numpy as np
    a,b=np.asarray(a,dtype=np.float32),np.asarray(b,dtype=np.float32)
    if a.shape!=b.shape or a.ndim!=2 or a.shape[1]!=ref.DIM or not len(a):
        raise ValueError("vector shape mismatch")
    if not all(np.isfinite(v).all() and np.allclose(np.linalg.norm(v,axis=1),1,atol=1e-5) for v in (a,b)):
        raise ValueError("invalid normalized vectors")
    a,b=a.astype(np.float64),b.astype(np.float64)
    cos=(a*b).sum(axis=1)/(np.linalg.norm(a,axis=1)*np.linalg.norm(b,axis=1))
    return dict(cosine_min=float(cos.min()),cosine_mean=float(cos.mean()),
                max_abs_error=float(np.max(np.abs(a-b))),sample_count=len(a))

def link_pilot(model,pilot,index):
    import sqlite_vectors as sv
    p=ref.local_path(pilot); idx=ref.local_path(index)
    raw=p.read_bytes()
    data=json.loads(raw)
    s=data["summary"]
    if s["scope"]!="authored_dev_pilot_not_formal_gold" or s["groups"]!=16 or len(data["records"])!=16:
        raise ValueError("invalid development pilot")
    conn=sv.open_read(idx)
    try:
        m=sv.validate_old(conn)
    finally:
        conn.close()
    profile=m["profile"]
    rev,sha,_=ref.MODELS[model]
    expected=dict(model=model,model_revision=rev,model_sha256=sha,tokenizer_sha256=ref.TOKENIZER[0],
                  input_template="identity (no prefix)",pooling="attention-mask mean then L2 normalization",
                  dimensions=384,max_length=512,batch_size=1,intra_op_threads=2,inter_op_threads=1)
    if (any(profile.get(k)!=v for k,v in expected.items()) or profile!=s["model_load"][model]["profile"]
            or idx.stat().st_size!=s["model_load"][model]["index_bytes"]
            or any(m[k]!=s[k] for k in ("corpus_sha256","provenance_sha256"))):
        raise ValueError("pilot/index identity mismatch")
    return dict(pilot_sha256=hashlib.sha256(raw).hexdigest(),pilot_groups=16,
                index_sha256=m["index_sha256"],index_file_sha256=digest(idx,"sha"),
                corpus_sha256=m["corpus_sha256"],provenance_sha256=m["provenance_sha256"],
                model_profile=profile,row_count=m["row_count"],index_bytes=idx.stat().st_size,
                scope="validated present index; historical pilot did not record index digest")

def stage_stats(records):
    return {k:dict(n=len(records),p50_s=sorted(r[k] for r in records)[math.ceil(len(records)*.5)-1],
                   p95_s=sorted(r[k] for r in records)[math.ceil(len(records)*.95)-1])
            for k in ("tokenize_s","inference_s","pooling_s","total_s")}

def compare(model,input_path,output_path,pilot=None,index=None,blocked=None):
    out=ref.local_path(output_path)
    if out.exists():raise ValueError("output exists")
    evidence=dict(model=model,revision=ref.MODELS[model][0],status="blocked",
                  agreement=None,latency_summary=None,ort_latency_summary=None,
                  vram_backend_bytes=None,measurement_scope="development smoke only",
                  ort_rss_sampled_peak_bytes=None,rss_sampled_peak_bytes=None,
                  cold_load_s=None,ort_cold_load_s=None,warm_latency_summary=None,
                  ort_warm_latency_summary=None)
    try:
        directory,manifest=artifacts(model)
        evidence["ir"]=manifest
        for path,_,sha,size in ref.paths(model):ref.verify(path,sha,size)
        evidence["ort_artifacts_verified"]=True
        inp=ref.local_path(input_path)
        raw=inp.read_bytes()
        samples=json.loads(raw)
        if not isinstance(samples,list) or not 1<=len(samples)<=MAX_SAMPLES or not all(isinstance(s,str) and s.strip() for s in samples):
            raise ValueError("invalid smoke input")
        evidence.update(input_raw_sha256=hashlib.sha256(raw).hexdigest(),ordered_text_sha256=ref.ordered_hash(samples),sample_count=len(samples))
        if bool(pilot)!=bool(index):raise ValueError("pilot and index required together")
        if pilot:evidence["identity"]=link_pilot(model,pilot,index)
        if blocked:
            prior=ref.local_path(blocked).read_bytes()
            b=json.loads(prior)
            if b["model"]!=model or b["revision"]!=evidence["revision"] or b["status"]!="blocked" or b["reason"]!="resource_gate_refused" or b["input_raw_sha256"]!=evidence["input_raw_sha256"]:
                raise ValueError("prior blocked evidence mismatch")
            evidence["resources"]=b["resources"]
            evidence["prior_blocked_sha256"]=hashlib.sha256(prior).hexdigest()
            evidence["reason"]="resource_gate_refused"
            save_evidence(out,evidence)
            return False
        evidence["resources"]=resource_gate()
        if not evidence["resources"]["admitted"]:
            evidence["reason"]="resource_gate_refused"
        else:
            import openvino as ov
            evidence["runtime"]=ov.__version__
            return compare_admitted(model,input_path,output_path,evidence)
    except Exception as exc:
        evidence["reason"]=type(exc).__name__
        evidence["failure_detail"]=str(exc)
    save_evidence(out,evidence)
    return False

def compare_admitted(model,input_path,output_path,evidence):
    import numpy as np
    import openvino as ov
    import tokenizers
    import psutil
    inp,out=ref.local_path(input_path),ref.local_path(output_path)
    if out.exists() or inp==out:
        raise ValueError("output exists")
    if inp.stat().st_size>ref.CHUNK:
        raise ValueError("input exceeds budget")
    raw=inp.read_bytes()
    samples=json.loads(raw)
    if not isinstance(samples,list) or not 1<=len(samples)<=MAX_SAMPLES or not all(isinstance(s,str) and s.strip() and len(s)<=65536 for s in samples):
        raise ValueError("expected bounded development smoke texts")
    available=psutil.virtual_memory().available
    if available<MIN_AVAILABLE:
        raise ValueError(f"memory admission refused: {available} bytes available")
    directory,manifest=artifacts(model)
    tokenizer_path,_,sha,size=ref.paths(model)[1]
    ref.verify(tokenizer_path,sha,size)
    # Run ORT in-process via the existing reference, identical input order.
    # Three warm passes over identical ordered inputs after an initial pass.
    # Same process; not independent cold process trials.
    repeated=samples*4
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        repeat_input=Path(tmp)/"repeat.json"
        repeat_input.write_text(json.dumps(repeated,ensure_ascii=False),encoding="utf8")
        with ref.RssSampler(psutil.Process()) as ort_rss:
            ort,_=ref.embed_measured(model,str(repeat_input),str(out),require_fp32=True)
    evidence["before_ov_resources"]=resource_gate()
    if not evidence["before_ov_resources"]["admitted"]:
        raise ValueError("resource gate refused before OpenVINO")
    with ref.RssSampler(psutil.Process()) as rss:
        t=time.perf_counter()
        tok=tokenizers.Tokenizer.from_file(str(tokenizer_path))
        pad=tok.token_to_id("[PAD]")
        if pad is None:pad=tok.token_to_id("<pad>")
        if pad is None:raise ValueError("missing pad token")
        tok.enable_truncation(max_length=ref.MAX_LENGTH)
        tok.enable_padding(pad_id=pad,pad_token=tok.id_to_token(pad))
        core=ov.Core()
        ir=core.read_model(str(directory/"openvino_model.xml"),str(directory/"openvino_model.bin"))
        compiled=core.compile_model(ir,"CPU",{"INFERENCE_PRECISION_HINT":"f32","INFERENCE_NUM_THREADS":2,"NUM_STREAMS":"1","PERFORMANCE_HINT":"LATENCY"})
        ports={p.get_any_name():p for p in compiled.inputs}
        if not {"input_ids","attention_mask"}<=set(ports)<= {"input_ids","attention_mask","token_type_ids"}:
            raise ValueError("unsupported IR input names")
        outputs=[p for p in compiled.outputs if p.partial_shape.rank.is_static and p.partial_shape.rank.get_length()==3 and p.partial_shape[2].is_static and p.partial_shape[2].get_length()==ref.DIM]
        if len(outputs)!=1:raise ValueError("unsupported IR output shape")
        load=time.perf_counter()-t
        records=[];vectors=[]
        for sample in repeated:
            start=time.perf_counter()
            e=tok.encode_batch([sample])[0]
            fields={"input_ids":e.ids,"attention_mask":e.attention_mask,"token_type_ids":e.type_ids}
            feed={}
            for name,p in ports.items():
                dtype=p.element_type
                if dtype not in (ov.Type.i32,ov.Type.i64):raise ValueError("unsupported IR input dtype")
                feed[name]=np.asarray([fields[name]],dtype=np.int32 if dtype==ov.Type.i32 else np.int64)
            mask=np.asarray([e.attention_mask],dtype=np.float32)
            token_time=time.perf_counter()-start
            t=time.perf_counter()
            hidden=compiled(feed)[outputs[0]]
            inference=time.perf_counter()-t
            t=time.perf_counter()
            if hidden.dtype!=np.float32 or not np.isfinite(hidden).all():raise ValueError("nonfinite or non-FP32 IR output")
            vectors.extend(ref.pool(hidden,mask).tolist())
            pooling=time.perf_counter()-t
            records.append(dict(index=len(records),token_count=int(mask.sum()),tokenize_s=token_time,inference_s=inference,pooling_s=pooling,total_s=time.perf_counter()-start))
    if [r["token_count"] for r in records]!=[r["token_count"] for r in ort["sample_timings"]]:
        raise ValueError("token count mismatch")
    result=dict(model=model,revision=ref.MODELS[model][0],ir=manifest,input_raw_sha256=hashlib.sha256(raw).hexdigest(),
                ordered_text_sha256=ref.ordered_hash(samples),tokenizer_sha256=sha,dimensions=ref.DIM,
                batch_size=1,max_length=ref.MAX_LENGTH,input_template="identity (no prefix)",
                pooling="existing reference masked mean / L2",runtime=dict(openvino=ov.__version__,numpy=np.__version__,tokenizers=tokenizers.__version__,python=sys.version.split()[0]),
                precision_hint=str(compiled.get_property("INFERENCE_PRECISION_HINT")),device="CPU",threads=2,
                available_bytes_before=available,load_s=load,latency_summary=ref.summarize_samples(records),
                ort_runtime=ort["runtime"],ort_load_s=ort["timings"]["load_s"],ort_latency_summary=ort["latency_summary"],
                ort_file_bytes=ort["file_bytes"],agreement=compare_vectors(vectors,ort["vectors"]),
                rss_sampled_peak_bytes=max(rss.samples),rss_sample_count=len(rss.samples),
                rss_scope="same process after ORT; not isolated OpenVINO peak",sample_timings=records,
                vectors=vectors,scope="development smoke numerical comparison only; no quality claim",
                status="measured",resources=evidence["resources"],before_ov_resources=evidence["before_ov_resources"],vram_backend_bytes=0,
                vram_scope="CPU-only backend selection, not system GPU memory measurement",
                latency_scope="same process; initial pass followed by three repeated warm passes; no independent cold process",
                warm_latency_summary=stage_stats(records[len(samples):]),
                ort_warm_latency_summary=stage_stats(ort["sample_timings"][len(samples):]),
                ort_rss_sampled_peak_bytes=max(ort_rss.samples),ort_rss_sample_count=len(ort_rss.samples),
                identity=evidence.get("identity"),warm_repetitions=3,
                cold_load_s=load,ort_cold_load_s=ort["timings"]["load_s"])
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x",encoding="utf8") as f:json.dump(result,f,allow_nan=False)
    print(json.dumps({k:v for k,v in result.items() if k not in ("vectors","sample_timings")},sort_keys=True))
    return True

class Tests(unittest.TestCase):
    def test_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"x";p.write_bytes(b"abc")
            verify(p,"git",hashlib.sha1(b"blob 3\0abc").hexdigest(),3)
            with self.assertRaises(ValueError):verify(p,"sha","0"*64,3)
    def test_catalog(self):
        model="a8m"
        data=dict(sha=ref.MODELS[model][0],siblings=[
            dict(rfilename="openvino/openvino_model.xml",blobId=IR[model][1],size=FIXED_BYTES[model][1]),
            dict(rfilename="openvino/openvino_model.bin",lfs=dict(sha256=IR[model][0]),size=FIXED_BYTES[model][0])])
        self.assertEqual(len(catalog(model,data)),2)
        data["siblings"][0]["blobId"]="bad"
        with self.assertRaises(ValueError):catalog(model,data)
    def test_vectors(self):
        import importlib.util
        if importlib.util.find_spec("numpy") is None:self.skipTest("numpy unavailable; optional numerical test")
        v=[[1.]+[0.]*383]
        self.assertEqual(compare_vectors(v,v)["max_abs_error"],0)
        with self.assertRaises(ValueError):compare_vectors(v,[[0.]*384])
        with self.assertRaises(ValueError):compare_vectors(v,[[float("nan")]*384])
    def test_stage_stats(self):
        rows=[dict.fromkeys(("tokenize_s","inference_s","pooling_s","total_s"),v) for v in (1,2,3)]
        self.assertEqual(stage_stats(rows)["total_s"],dict(n=3,p50_s=2,p95_s=3))
    def test_blocked_evidence(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); inp=root/"input.json";inp.write_text('["synthetic"]')
            out=root/"blocked.json"
            with patch.object(ref,"local_path",side_effect=Path),patch(__name__+".artifacts",return_value=(root,{})),patch.object(ref,"verify"),patch(__name__+".resource_gate",return_value={"admitted":False}):
                self.assertFalse(compare("a8m",inp,out))
                data=json.loads(out.read_bytes())
                self.assertEqual(data["reason"],"resource_gate_refused")
                self.assertIsNone(data["agreement"])
                with self.assertRaises(ValueError):compare("a8m",inp,out)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("self-test")
    for name in ("prepare","compare"):
        s=sub.add_parser(name);s.add_argument("--model",choices=IR,required=True)
        if name=="compare":
            s.add_argument("--input",required=True);s.add_argument("--output",required=True)
            s.add_argument("--pilot");s.add_argument("--index");s.add_argument("--blocked")
    a=p.parse_args()
    if a.cmd=="self-test":
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    try:
        if a.cmd=="prepare":prepare(a.model)
        else:return 0 if compare(a.model,a.input,a.output,a.pilot,a.index,a.blocked) else 2
    except Exception as e:
        print(f"OpenVINO reference failed: {type(e).__name__}: {e}",file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":sys.exit(main())

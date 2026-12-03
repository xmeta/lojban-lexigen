"""Read-only resource preflight; does not download, convert or run any LLM."""
import argparse
import importlib.util
import json
import shutil
import subprocess
import unittest

import eval_exposure_audit as ex
import local_semantic as ls


def candidate(model, available, runtime, gpu):
    admission=ls.memory_admission(model,available)
    files=ls.files(model)
    root=ls.model_path(model)
    present=sum((root/name).is_file() and (root/name).stat().st_size==spec[0] for name,spec in files.items())
    return {"model":model,"revision":ls.MODELS[model][1],"matching_size_files":present,"expected_files":len(files),
            "size_only_check":True,"fp32_admission":admission,
            "low_resource":{"candidate":"pinned local GGUF with compatible llama.cpp backend",
                            "runtime_discovery":runtime,"gpu_observation":gpu,
                            "artifact_identity_verified":False,"compatibility_verified":False,
                            "admitted":False,"status":"blocked_unverified_quantized_artifact_and_runtime",
                            "weight_storage_lower_bound_4bit_bytes":admission["weight_file_bytes"]//4,
                            "bound_scope":"assuming 16-bit source weights; illustrative packed payload, not GGUF size or peak RAM"},
            "inference_executed":False,"successful_latency_s":None}


def run():
    import psutil
    memory=psutil.virtual_memory()
    runtime={"llama_cpp_python_found":importlib.util.find_spec("llama_cpp") is not None,
             "llama_cli_on_path":shutil.which("llama-cli") is not None,
             "llama_server_on_path":shutil.which("llama-server") is not None}
    gpu=None
    try:
        p=subprocess.run(["nvidia-smi","--query-gpu=memory.total,memory.used,utilization.gpu","--format=csv,noheader,nounits"],capture_output=True,text=True,check=True,timeout=5)
        gpu=[dict(zip(("total_mib","used_mib","utilization_percent"),map(int,line.split(",")))) for line in p.stdout.splitlines() if line.strip()]
    except (OSError,ValueError,subprocess.SubprocessError):
        pass
    return {"scope":"read_only_resource_preflight","available_ram_bytes":memory.available,
            "total_ram_bytes":memory.total,"cpu_percent":psutil.cpu_percent(interval=1),
            "candidates":[candidate(m,memory.available,runtime,gpu) for m in ("1.7b","4b")],
            "historical_1_7b_timeout_s":240,"historical_timeout_is_success":False,
            "model_downloaded_or_converted":False,"formal_gate":False}


class Tests(unittest.TestCase):
    def test_refused_unverified(self):
        from unittest.mock import patch
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as d, patch.object(ls,"model_path",return_value=Path(d)):
            for m in ("1.7b","4b"):
                v=candidate(m,0,{},None)
                self.assertEqual(v["matching_size_files"],0)
                self.assertFalse(v["fp32_admission"]["admitted"])
                self.assertFalse(v["low_resource"]["admitted"])
                self.assertIsNone(v["successful_latency_s"])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output");p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.output:p.error("--output required")
    out=ex.output_path(a.output)
    if out.exists():raise ValueError("output exists")
    data=run()
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("xb") as f:f.write(ex.canonical(data))
    print(json.dumps(data,sort_keys=True))
    return 0

if __name__=="__main__":raise SystemExit(main())

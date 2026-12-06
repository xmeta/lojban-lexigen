"""Verify a historical Windows-only observation; never probe or admit runtime."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = "docs/evidence/g0-host-resource-observation-20261206T081509Z.json"
RAW = "26ca90c11fc78c9e3452c296e0dd81bd8ca23617929cd5876fcc096d24acc759"
CANON = "e69e5a46f37d092b7441e57e888959d953c247d73f3f2dd040e19d2361805718"
BLOB = "27b638fd22eb7e0a2d5d53dda7a8cdb3a07dddc7"
RUNTIME = "docs/evidence/g0-runtime-configuration-20261206.json"
RUNTIME_PIN = "7adb3dc9c5882d1d4283b10d824313b2cb484e79bc561a548643672d7f0c75c8"
HOST_POLICY = "tools/native_runtime_venv.py"
HOST_POLICY_SHA256 = "5b066acbf463a7de684be70f262e18af43f709a86d8464a9b7b80edbba80e5d3"
HOST_POLICY_BLOB = "767cce9ac8ce6ccc2c0fb5781922c86447a5f574"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def unique(pairs):
    d = {}
    for k, v in pairs:
        require(k not in d, "duplicate JSON key")
        d[k] = v
    return d


def reject_constant(value):
    raise ValueError("non-finite JSON constant: " + value)


def parse(raw):
    require(type(raw) is bytes and len(raw) < 16384, "bounded observation")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=reject_constant)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(d):
    return json.dumps(d, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def integer(v, low, high):
    return type(v) is int and low <= v <= high


def validate(d, qwen_ram):
    require(type(d) is dict and set(d) == {"schema", "captured_at_utc", "scope",
            "host", "gpu", "collection", "comparison"}
            and type(d["schema"]) is int and d["schema"] == 1,
            "observation schema")
    host = d["host"]
    require(set(host) == {"physical_total_bytes", "physical_available_bytes",
            "cpu_load_percent", "workspace_disk_available_bytes",
            "workspace_disk_total_bytes"}, "host schema")
    for total, free in (("physical_total_bytes", "physical_available_bytes"),
                        ("workspace_disk_total_bytes", "workspace_disk_available_bytes")):
        require(integer(host[total], 1, 2**60) and integer(host[free], 0, host[total]),
                "host resource arithmetic")
    require(type(host["cpu_load_percent"]) is list and host["cpu_load_percent"]
            and all(integer(v, 0, 100) for v in host["cpu_load_percent"]), "CPU observation")
    require(type(d["gpu"]) is list and len(d["gpu"]) == 1, "GPU census")
    for gpu in d["gpu"]:
        require(set(gpu) == {"total_mib", "free_mib", "utilization_percent"}
                and integer(gpu["total_mib"], 1, 2**30)
                and integer(gpu["free_mib"], 0, gpu["total_mib"])
                and integer(gpu["utilization_percent"], 0, 100), "GPU arithmetic")
    collection = d["collection"]
    require(set(collection) == {"host", "gpu", "wsl_observed", "process_stopped",
            "inference_executed", "benchmark_executed"}
            and all(collection[k] is False for k in ("wsl_observed", "process_stopped",
                    "inference_executed", "benchmark_executed")), "collection boundary")
    c = d["comparison"]
    require(set(c) == {"existing_non_llm_host_minimum_ram_bytes",
            "existing_qwen_0_6b_cpu_admission_ram_bytes", "non_llm_host_ram_minimum_met",
            "qwen_host_ram_minimum_met", "full_runtime_admission_verified",
            "formal_performance_measurements", "formal_g0_accepted"}, "comparison schema")
    require(type(c["existing_non_llm_host_minimum_ram_bytes"]) is int
            and c["existing_non_llm_host_minimum_ram_bytes"] == 3 * 2**30
            and type(qwen_ram) is int and qwen_ram == 6120513720
            and type(c["existing_qwen_0_6b_cpu_admission_ram_bytes"]) is int
            and c["existing_qwen_0_6b_cpu_admission_ram_bytes"] == qwen_ram,
            "historical RAM policy")
    available = host["physical_available_bytes"]
    require(c["non_llm_host_ram_minimum_met"] is (available >= 3 * 2**30)
            and c["qwen_host_ram_minimum_met"] is (available >= qwen_ram), "RAM comparison")
    require(c["full_runtime_admission_verified"] is False
            and c["formal_g0_accepted"] is False
            and type(c["formal_performance_measurements"]) is int
            and c["formal_performance_measurements"] == 0, "no admission/performance promotion")
    require(sha(canonical(d)) == CANON, "complete observation pin")
    return {"captured_at_utc": d["captured_at_utc"], "host_available_ram_bytes": available,
            "non_llm_host_ram_minimum_met": c["non_llm_host_ram_minimum_met"],
            "qwen_host_ram_minimum_met": c["qwen_host_ram_minimum_met"],
            "wsl_observed": False, "formal_g0_accepted": False}


def load(root=ROOT):
    raw = (root / PATH).read_bytes()
    require(sha(raw) == RAW and hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
            + b"\0" + raw).hexdigest() == BLOB, "raw observation identity")
    runtime = (root / RUNTIME).read_bytes().replace(b"\r\n", b"\n")
    require(sha(runtime) == RUNTIME_PIN, "historical runtime pin")
    # Git stores LF source bytes; accept only that canonical LF content when
    # the historical helper is checked out with Windows CRLF.
    policy = (root / HOST_POLICY).read_bytes().replace(b"\r\n", b"\n")
    require(sha(policy) == HOST_POLICY_SHA256 and hashlib.sha1(b"blob "
            + str(len(policy)).encode("ascii") + b"\0" + policy).hexdigest() == HOST_POLICY_BLOB,
            "host policy source pin")
    prior = json.loads(runtime, object_pairs_hook=unique, parse_constant=reject_constant)
    return parse(raw), prior["runtime_selection"]["qwen_generation"]["qwen_0_6b_required_available_ram_bytes"]


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc, cls.ram = load()

    def mutation(self, fn):
        doc = copy.deepcopy(self.doc)
        fn(doc)
        with self.assertRaises(ValueError):
            validate(doc, self.ram)

    def test_exact(self):
        self.assertFalse(validate(*load())["qwen_host_ram_minimum_met"])

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            parse(b'{"schema":1,"schema":2}')

    def test_nonfinite(self):
        with self.assertRaises(ValueError):
            parse(b'{"schema":NaN}')

    def test_host_arithmetic(self):
        self.mutation(lambda d: d["host"].update(physical_available_bytes=2**60))

    def test_bool_as_integer(self):
        self.mutation(lambda d: d["host"].update(physical_available_bytes=True))

    def test_gpu_arithmetic(self):
        self.mutation(lambda d: d["gpu"][0].update(free_mib=9000))

    def test_wsl_promotion(self):
        self.mutation(lambda d: d["collection"].update(wsl_observed=True))

    def test_admission_promotion(self):
        self.mutation(lambda d: d["comparison"].update(full_runtime_admission_verified=True))

    def test_ram_promotion(self):
        self.mutation(lambda d: d["comparison"].update(non_llm_host_ram_minimum_met=True))

    def test_threshold_change(self):
        self.mutation(lambda d: d["comparison"].update(existing_qwen_0_6b_cpu_admission_ram_bytes=1))

    def test_observation_changed(self):
        self.mutation(lambda d: d["host"].update(cpu_load_percent=[20]))

    def test_formal_promotion(self):
        self.mutation(lambda d: d["comparison"].update(formal_g0_accepted=True))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    if a.self_test:
        unittest.main(argv=[__file__])
    else:
        print(json.dumps(validate(*load()), sort_keys=True))

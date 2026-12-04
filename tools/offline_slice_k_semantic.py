"""Native isolated CLI regression using only previously exposed development data."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import eval_exposure_audit as ex
import local_semantic as semantic

ELF = ".local-slice-j/linux-target/debug/lexigen"
ELF_SHA = "5c1eeef62c269720e6e63c31af7d8c7792dbd802925ed938645c2cd0c3f19726"
DB = ".local-slice-c-dictionary/store.sqlite"
QUERY = ".local-slice-d/query-ja.json"
INDEX = ".local-slice-d/full-a8m.vectors.sqlite"
VECTOR = ".local-slice-d/a8m-query.json"
EXPOSURE = ".local-slice-i/e2e-i-v1/exposures-v6.json"
PINS = {
    ELF: ELF_SHA,
    DB: "a44da37f42865ba7a112bbcbe52e98603f4a7dee1912b32d6cc6da84aa6ca17a",
    QUERY: "4344d790b59f250e4e6e3c1c9f9e242b6c11cd328187ac4a17ca66cfea75f6ac",
    INDEX: "2fbdb8577604bbe85a482b50bbce780fe1e57deb3caaaf09112eb59067911e53",
    VECTOR: "2c3a92ba6bfa85fe52ec93a235ffd5d0f446ea73feafad33ce3204730aeb5a8d",
    EXPOSURE: "2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791",
    ".local-source-audit/gismu.txt": "f2fc4cff4f265ad02717d56733b4627ffa78c616db78dcaa44caab694e1dd5b7",
    ".local-source-audit/rafsi.txt": "31b90a8551cb3cb9f4d0c6873867af1906e9210c398bf49f20e5c21aa02d0d24",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def pins():
    for path, expected in PINS.items():
        require(digest(ex.local_path(path)) == expected, "pinned input mismatch")


def run(a):
    net = os.readlink("/proc/self/ns/net")
    require(sys.platform == "linux" and net != a.parent_net and a.parent_net.startswith("net:["), "native namespace required")
    require(sorted(n for _, n in socket.if_nameindex()) == ["lo"], "unexpected interface")
    require(not [line for line in Path("/proc/net/route").read_text().splitlines()
                 if line.strip() and not line.startswith("Iface")], "unexpected IPv4 route")
    require(not semantic.model_path("4b").exists(), "missing model fixture no longer missing; no inference permitted")
    pins()
    folder = ex.output_path(a.directory)
    require(folder == ex.ROOT / a.directory, "invalid output directory")
    folder.mkdir(parents=True, exist_ok=False)
    q = json.loads(ex.local_path(QUERY).read_bytes())[0]
    require(q in json.loads(ex.local_path(EXPOSURE).read_bytes()), "new exposure prohibited")
    code = digest(ex.ROOT / "tools/local_semantic.py")
    py = [sys.executable, "-B", "-S", "tools/local_semantic.py"]
    base = [*py, "run", "--native-elf", ELF, "--native-elf-sha256", ELF_SHA, "--db", DB, "--query", q]
    checks = {}

    def invoke(name, cmd, success=True):
        started = time.perf_counter()
        result = subprocess.run(cmd, cwd=ex.ROOT, capture_output=True, timeout=45)
        require((result.returncode == 0) == success, "unexpected exit: " + name)
        checks[name] = dict(exit_code=result.returncode, elapsed_s=time.perf_counter()-started,
                            stdout_sha256=ex.sha(result.stdout), stderr_sha256=ex.sha(result.stderr))
        return json.loads(result.stdout) if success else None

    def safe(v):
        require(v["result"]["approval_status"] == "unapproved", "unexpected approval")

    lex = invoke("lexical", base + ["--model", "none"])
    safe(lex)
    require(lex["runner"]["status"] == "not_requested", "unexpected model use")
    dense = invoke("hybrid_a8m", base + ["--model", "none", "--index", INDEX, "--query-embedding", VECTOR])
    safe(dense)
    require(dense["index_status"] == "validated_index", "unexpected index fallback")
    missing = invoke("missing_model", base + ["--model", "4b"])
    safe(missing)
    require(missing["runner"]["status"] == "model_unavailable_or_failed", "missing-model fallback absent")
    bad = base + ["--model", "4b", "--index", str(folder / "missing.sqlite"), "--query-embedding", VECTOR]
    fallback = invoke("invalid_index", bad)
    safe(fallback)
    require(fallback["runner"]["status"] == "retrieval_failed_non_llm_fallback", "unexpected inference fallback")
    require(fallback["request_sha256"] == lex["request_sha256"], "fallback changed lexical request")
    wrong = list(base)
    wrong[wrong.index("--native-elf-sha256")+1] = "0"*64
    invoke("wrong_elf_digest", wrong, False)
    invoke("stale_selection", base+["--select-existing", "s0", "--request-sha256", "0"*64], False)
    request = folder / "oversize.json"
    with request.open("xb") as f:
        f.truncate(semantic.MAX_JSON_BYTES+1)
    output = folder / "refused.json"
    invoke("oversize_request", [*py, "infer-worker", "--model", "4b", "--request", str(request), "--output", str(output)], False)
    require(not output.exists(), "unexpected worker output")
    pins()
    require(digest(ex.ROOT / "tools/local_semantic.py") == code, "runner changed during execution")
    data = dict(scope="native ELF local_semantic CLI regression; no model inference", checks=checks,
                elf_sha256=ELF_SHA, runner_sha256=code, parent_namespace=a.parent_net, child_namespace=net,
                interfaces=["lo"], ipv4_route_rows=0, original_pins_verified=True, new_exposures=0,
                new_model_inference=False, external_llm_calls=0, formal_offline_gate=False,
                formal_quality_gate=False, freeze_allowed=False)
    raw = ex.canonical(data)
    with (folder / "evidence.json").open("xb") as f:
        f.write(raw)
    print(json.dumps(dict(checks=len(checks), evidence_sha256=ex.sha(raw), formal_offline_gate=False)))


if __name__ == "__main__":
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--parent-net", required=True)
    p.add_argument("--directory", choices=[".local-slice-k/semantic-v1"], required=True)
    run(p.parse_args())

"""Lightweight isolated validation of pinned exposed-development requests.

No model import/inference, Rust execution, private test or new query generation.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import curation_workflow as cw
import eval_exposure_audit as ex
import local_semantic as ls
from offline_slice_k_semantic import digest, DB, ELF, ELF_SHA, EXPOSURE

PINS = {
    DB: "a44da37f42865ba7a112bbcbe52e98603f4a7dee1912b32d6cc6da84aa6ca17a",
    ELF: ELF_SHA,
    EXPOSURE: "2779a40491bce12b77afef578878ec12f8bc4ad9c25371ed979aad52cff56791",
    ".local-slice-e/semantic-0.6b-detail-replay.json": "f20a994d138b04712e501216caf2973dfd9d050e3f618cf4d4487397c411582c",
    ".local-slice-e/semantic-0.6b.json": "1f29f7dec08de0becfe533e61b168a4c602ef90d7dd62fef8ee728d07795ee9a",
    ".local-slice-f/selection-recheck.json": "54296a2b3451344c75f17f1329eb87f504ed8065e02b2900a57acff7befe67ce",
    ".local-slice-f/missing-index-fallback.json": "3e4cb9c5af6747f83b3367b02f50a2d9255d08e3abbe6551593273c1fe7c03c3",
}
OUTPUT = ".local-slice-l/request-v1"


def run(parent_net):
    require = cw.require
    net = os.readlink("/proc/self/ns/net")
    require(sys.platform == "linux" and parent_net.startswith("net:[") and net != parent_net, "network namespace required")
    require([n for _, n in socket.if_nameindex()] == ["lo"], "unexpected interface")
    require(not [x for x in Path("/proc/net/route").read_text().splitlines() if x.strip() and not x.startswith("Iface")], "route present")
    def verify():
        require(all(digest(ex.local_path(p)) == h for p,h in PINS.items()), "pin mismatch")
    verify()
    out = ex.output_path(OUTPUT)
    require(out == ex.ROOT / OUTPUT, "invalid output path")
    out.mkdir(parents=True, exist_ok=False)
    runner_sha = digest(ex.ROOT / "tools/local_semantic.py")
    registry = set(json.loads(ex.local_path(EXPOSURE).read_bytes()))
    db = cw.sv.open_read(ex.local_path(DB))
    counts = []
    try:
        corpus, provenance, keys, _, _ = cw.corpus(db)
        require(len(keys) == 15685, "unexpected dictionary size")
        for p in list(PINS)[3:]:
            envelope = ls.read_local_json(p)
            r = ls.validate_worker_request(envelope)
            require(r["corpus_sha256"] == corpus and r["provenance_sha256"] == provenance, "stale corpus")
            require({r["query"],*r["hints"]} <= registry, "new exposure prohibited")
            candidates = r["existing"] + r["roots"]
            for candidate in candidates:
                row = candidate["row"]
                values = db.execute("SELECT source_id,sense_id,word,language,kind,gloss FROM senses WHERE source_id=? AND sense_id=?", (row["source_id"],row["sense_id"])).fetchall()
                require(len(values)==1 and dict(zip(("source_id","sense_id","word","language","kind","gloss"),values[0]))==row, "stale candidate")
            counts.append(len(candidates))
        # Alter only the digest, not a real query or dictionary definition.
        bad=copy.deepcopy(envelope);bad["request_sha256"]="0"*64
        request=out/"invalid-request.json"
        with request.open("xb") as f:f.write(ex.canonical(bad))
        target=out/"refused.json"
        proc=subprocess.run([sys.executable,"-B","-S",str(ex.ROOT/"tools/local_semantic.py"),"infer-worker","--model","0.6b","--request",str(request),"--output",str(target)],capture_output=True,timeout=15)
        require(proc.returncode==1 and proc.stderr.strip()==b"local semantic operation failed: ValueError" and not target.exists(), "invalid request not refused before dependency import")
    finally:
        db.close()
    verify()
    require(digest(ex.ROOT / "tools/local_semantic.py")==runner_sha,"runner changed")
    data=dict(scope="stored exposed-development request validation only",requests=len(counts),candidate_rows=sum(counts),corpus_rows=15685,pins_verified=len(PINS),runner_sha256=runner_sha,elf_sha256=ELF_SHA,parent_namespace=parent_net,child_namespace=net,interfaces=["lo"],ipv4_route_rows=0,invalid_request_refused=True,model_inference=False,rust_executed=False,new_exposures=0,external_llm_calls=0,formal_quality_gate=False,formal_offline_gate=False,freeze_allowed=False)
    raw=ex.canonical(data)
    with (out/"evidence.json").open("xb") as f:f.write(raw)
    print(json.dumps(dict(requests=len(counts),candidate_rows=sum(counts),evidence_sha256=hashlib.sha256(raw).hexdigest())))


if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--parent-net",required=True)
    run(p.parse_args().parent_net)

"""Linux network-namespace smoke of the development curation CLI.

Run via unshare -Urn. This verifies the Linux process namespace only, not
Windows interop, arbitrary subprocesses, Rust or a model inference runtime.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import eval_exposure_audit as ex
import curation_workflow as cw


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parent-net",required=True);p.add_argument("--output",required=True)
    p.add_argument("--exposures",default=".local-slice-g/exposures-v3.json")
    a=p.parse_args()
    if sys.platform!="linux":
        raise ValueError("Linux namespace required")
    net=os.readlink("/proc/self/ns/net")
    interfaces=sorted(n for _,n in socket.if_nameindex())
    routes=[line for line in Path("/proc/net/route").read_text().splitlines() if line.strip() and not line.startswith("Iface")]
    if net==a.parent_net or not a.parent_net.startswith("net:[") or interfaces!=["lo"] or routes:
        print(json.dumps({"status":"blocked","parent":a.parent_net,"child":net,"interfaces":interfaces,"route_lines":len(routes)}),flush=True)
        raise ValueError("isolated network namespace not demonstrated")
    out=ex.output_path(a.output)
    if out.exists():raise ValueError("output exists")
    state=out.with_name(out.stem+"-curation.json")
    command=[sys.executable,"-B",str(ex.ROOT/"tools/curation_workflow.py"),
             "--intake",".local-slice-g/dev-curation-intake.json",
             "--draft",".local-slice-e/dev-draft96.json",
             "--pilot",".local-slice-e/dev-pilot.json",
             "--exposures",str(ex.local_path(a.exposures)),
             "--db",".local-slice-c-dictionary/store.sqlite","--output",str(state)]
    proc=subprocess.run(command,capture_output=True,timeout=60,check=True)
    summary=json.loads(proc.stdout)
    if summary["cases"]!=96 or summary["corpus_rows"]!=15685 or summary["human_gate"] is not False:
        raise ValueError("unexpected development corpus result")
    evidence={"status":"measured_scoped_offline","parent_namespace":a.parent_net,
              "child_namespace":net,"interfaces":interfaces,"ipv4_route_rows":len(routes),
              "curation_summary":summary,"state_sha256":hashlib.sha256(cw.read(state)).hexdigest(),
              "scope":"Linux curation CLI only; no Windows interop or model launched; full offline gate not tested",
              "formal_offline_gate":False}
    with out.open("x",encoding="utf8") as f:json.dump(evidence,f,sort_keys=True)
    print(json.dumps(evidence,sort_keys=True))
    return 0


if __name__=="__main__":raise SystemExit(main())

"""Replay exposed development context CLI in an isolated Linux namespace.

Uses a new SQLite backup and an explicitly supplied native Linux executable.
No model, hidden test, Windows interop, or full offline acceptance claim.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys

import eval_exposure_audit as ex


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent-net', required=True)
    p.add_argument('--exe', required=True)
    p.add_argument('--output', required=True)
    a = p.parse_args()
    if sys.platform != 'linux':
        raise ValueError('native Linux required')
    net = os.readlink('/proc/self/ns/net')
    interfaces = sorted(name for _, name in socket.if_nameindex())
    routes = [line for line in Path('/proc/net/route').read_text().splitlines()
              if line.strip() and not line.startswith('Iface')]
    if net == a.parent_net or not a.parent_net.startswith('net:[') or interfaces != ['lo'] or routes:
        raise ValueError('isolated network namespace not demonstrated')
    exe = ex.local_path(a.exe)
    with exe.open('rb') as f:
        if f.read(4) != b'\x7fELF':
            raise ValueError('native ELF required')
    out = ex.output_path(a.output)
    copy = out.with_suffix('.sqlite')
    if out.exists() or copy.exists():
        raise ValueError('new output and backup required')
    pilot = ex.local_path('.local-slice-g/context-pilot.json').read_bytes()
    data = json.loads(pilot)
    records = data['records']
    if len(records) != 6 or data['summary']['human_gate'] is not False:
        raise ValueError('unexpected development pilot')
    db = ex.local_path('.local-slice-c-dictionary/store.sqlite')
    out.parent.mkdir(parents=True, exist_ok=True)
    with copy.open('xb'):
        pass
    with sqlite3.connect(db.as_uri()+'?mode=ro', uri=True) as source, sqlite3.connect(copy) as dest:
        source.backup(dest)
    results = []
    for rec in records:
        proc = subprocess.run([str(exe), 'context-candidates', str(copy), rec['query'], rec['context']],
                              capture_output=True, check=True, timeout=60)
        actual = json.loads(proc.stdout)
        if actual != rec['result']:
            raise ValueError('context replay differs')
        results.append(hashlib.sha256(ex.canonical(actual)).hexdigest())
    evidence = dict(status='measured_scoped_offline', parent_namespace=a.parent_net, child_namespace=net,
                    interfaces=interfaces, ipv4_route_rows=len(routes), native_elf=True,
                    executable_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                    pilot_sha256=hashlib.sha256(pilot).hexdigest(), exact_replay_cases=len(results),
                    result_digests=results, corpus_sha256=data['corpus_sha256'],
                    provenance_sha256=data['provenance_sha256'], formal_offline_gate=False,
                    scope='Linux context-candidates on a new real corpus backup; no model launched')
    with out.open('xb') as f:
        f.write(ex.canonical(evidence))
    print(json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

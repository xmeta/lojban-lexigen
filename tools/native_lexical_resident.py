"""P: scoped resident SQLite/FTS5 candidate-retrieval diagnostic.

The pinned J Rust CLI takes argv, calls execute once and exits (src/main.rs).
Its lookup includes Store::open integrity checks, candidate retrieval, provenance,
JSON serialization and process startup. No resident Rust API is exposed.
This diagnostic uses Python's system SQLite, one readonly connection, the exact
pinned Rust search SQL, and only the existing exposed query. Tokenization is
restricted to a checked ASCII/CJK subset; Unicode versions and SQLite engines
can differ. Ordered candidate equality against a real Rust lookup is required
for this query only. No equivalence of engines, provenance, complete CLI,
model/dense retrieval or formal warm performance is claimed. No cache flush.
Run only explicitly, after resource admission; self-test uses synthetic memory DB.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing

import native_lexical_cold_v4 as cold
from offline_slice_k_semantic import ELF, ELF_SHA, DB, QUERY, EXPOSURE, digest
import local_semantic as ls

ROOT = ls.ROOT
OUT = ROOT / ".local-slice-p/native-lexical-resident-v1"
N = 5
FIELDS = ("source_id", "sense_id", "word", "language", "kind", "gloss")
SQL = """SELECT source_id,sense_id,word,language,kind,gloss FROM senses
          LEFT JOIN (SELECT rowid, bm25(search_fts) AS score FROM search_fts WHERE search_fts MATCH ?1 LIMIT -1) f ON f.rowid=senses.id
          WHERE (word=?2 OR gloss=?2 OR f.rowid IS NOT NULL) AND (?4 IS NULL OR kind=?4)
          ORDER BY CASE WHEN word=?2 THEN 0 WHEN gloss=?2 THEN 1 ELSE 2 END,
          f.score, source_id, sense_id LIMIT ?3"""
PINS = {
    "tools/native_lexical_cold_v4.py": "63d71f5c5600bfd85d97a7164c534a684b39d226c205749a2e7acd612831148d",
    "tools/native_lexical_cold_v4.sh": "07d2cb648ef7b3a2591924f6b84aeffd70f69d3352773f177b4027c24529ef13",
    "src/store.rs": "34e1119495e9a0dec2a54bcbbac77a5842ab1ee8c4c6db6e42f6f3f2c15a673d",
    "src/main.rs": "6715e0ccec631870d63732390901ea144f850cc21674a9857ce979ee8715964a",
}
SQL_SHA = hashlib.sha256(SQL.encode()).hexdigest()
SCOPE = "Python system SQLite readonly resident candidate query only; first query plus 5 repeats; not formal warm"
RUST_SCOPE = "one process including open, provenance and JSON; OS cache uncontrolled"
FLAGS = dict(formal_warm_gate=False, formal_performance_gate=False, model_inference=False,
             new_exposures=0, dense_index_used=False, rust_resident=False)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def source_pins():
    return {**cold.source_pins(), **{p: digest(ROOT/p) for p in (
        "tools/native_lexical_resident.py", "tools/native_lexical_resident.sh",
        "tools/native_runtime_wheelhouse.py", "src/store.rs", "src/main.rs")}}


def verify_pins(sources):
    cold.pins()
    require(all(digest(ROOT/p) == h for p, h in PINS.items()), "source_pin_mismatch")
    require(source_pins() == sources, "runner_changed")
    store = (ROOT/"src/store.rs").read_text(encoding="utf-8")
    require(store.count('self.db.prepare("'+SQL+'")?') == 1, "search_sql_mismatch")
    with (ROOT/ELF).open("rb") as f:
        require(f.read(4) == b"\x7fELF", "native_elf_required")


def cjk(ch):
    n = ord(ch)
    return 0x3040 <= n <= 0x30ff or 0x3400 <= n <= 0x9fff or 0xf900 <= n <= 0xfaff


def expression(query):
    require(isinstance(query, str) and query.strip() and "\0" not in query
            and len(query) <= 128 and all(ch.isascii() or cjk(ch) for ch in query),
            "unsupported_query_subset")
    tokens, current = [], ""
    for ch in query.lower():
        if cjk(ch):
            if current:
                tokens.append(current)
                current = ""
            tokens.append(ch)
        elif ch.isascii() and ch.isalnum():
            current += ch
        elif current:
            tokens.append(current)
            current = ""
    if current:
        tokens.append(current)
    return " OR ".join('"'+t+'"' for t in tokens)


def candidates(conn, query):
    match = expression(query)
    if not match:
        return []
    return [dict(zip(FIELDS, row)) for row in conn.execute(SQL, (match, query, 20, None))]


def compare(rows, reference):
    require(isinstance(rows, list) and isinstance(reference, list) and rows == reference,
            "ordered_candidates_mismatch")
    keys = set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == set(FIELDS)
                and all(isinstance(v, str) for v in row.values()), "invalid_candidate")
        key = (row["source_id"], row["sense_id"])
        require(key not in keys, "duplicate_candidate")
        keys.add(key)
    return hashlib.sha256(json.dumps(rows, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":")).encode()).hexdigest()


def summary(samples, n=N):
    require(len(samples) == n and n >= 3 and all(type(x) in (int, float)
            and math.isfinite(x) and x > 0 for x in samples), "incomplete_metrics")
    s = sorted(samples)
    return dict(n=n, p50=s[math.ceil(n*.5)-1], p95=s[math.ceil(n*.95)-1])


def rss_bytes():
    return int(next(x.split()[1] for x in Path("/proc/self/status").read_text().splitlines()
                    if x.startswith("VmRSS:")))*1024


def exact(a, b):
    return json.dumps(a, sort_keys=True, allow_nan=False, separators=(",", ":")) == json.dumps(b, sort_keys=True, allow_nan=False, separators=(",", ":"))


def sha_ok(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def positive(value, integer=False):
    return type(value) in ((int,) if integer else (int, float)) and 0 < value <= 2**64-1 and math.isfinite(value)


def namespace_ok(net, probe, parent):
    require(isinstance(net, dict) and set(net) == {"parent_namespace", "child_namespace", "interfaces", "ipv4_routes", "ipv6_nonloopback_usable_routes"}
            and isinstance(parent, str) and re.fullmatch(r"net:\[\d+\]", parent)
            and net["parent_namespace"] == parent and isinstance(net["child_namespace"], str)
            and re.fullmatch(r"net:\[\d+\]", net["child_namespace"]) and net["child_namespace"] != parent
            and net["interfaces"] == ["lo"] and type(net["ipv4_routes"]) is int and net["ipv4_routes"] == 0
            and type(net["ipv6_nonloopback_usable_routes"]) is int and net["ipv6_nonloopback_usable_routes"] == 0,
            "namespace_receipt_invalid")
    require(isinstance(probe, dict) and set(probe) == {"ipv4", "ipv6"}
            and all(type(x) is int and x in cold.LINUX_ROUTE_ERRORS for x in probe.values()), "route_probe_invalid")


def native_resources(folder):
    from native_runtime_venv import cpu_sample
    from native_runtime_venv_v3 import strict_resources
    x, y = cpu_sample(); time.sleep(.5); u, v = cpu_sample()
    require(u > x and 0 <= v-y <= u-x, "cpu_unavailable")
    result = dict(cpu_percent=100*(1-(v-y)/(u-x)),
        available_ram_bytes=int(next(z.split()[1] for z in Path("/proc/meminfo").read_text().splitlines() if z.startswith("MemAvailable:")))*1024,
        disk_free_bytes=shutil.disk_usage(folder).free)
    require(strict_resources(result), "wsl_resource_refused")
    return result


def binding(admission_sha, sources, fixture_sha, net, probe):
    return dict(admission_sha256=admission_sha, source_sha256=sources, fixture_sha256=fixture_sha,
                sql_sha256=SQL_SHA, namespace=net, route_probe=probe, elf_sha256=ELF_SHA,
                original_db_sha256=cold.PINS[DB], query_sha256=cold.PINS[QUERY])


def validate_sample(sample, index, bind, candidate_sha):
    from native_runtime_venv_v3 import strict_resources
    require(isinstance(sample, dict) and set(sample) == {"elapsed_s", "current_process_rss_bytes", "candidate_sha256", "candidate_count", "repetition", "binding", "wsl_resources"}, "sample_schema")
    require(type(sample["repetition"]) is int and sample["repetition"] == index and exact(sample["binding"], bind), "sample_binding")
    require(type(sample["candidate_count"]) is int and sample["candidate_count"] == cold.EXPECTED_COUNT
            and sha_ok(candidate_sha) and sample["candidate_sha256"] == candidate_sha, "sample_candidate_mismatch")
    require(positive(sample["elapsed_s"]) and positive(sample["current_process_rss_bytes"], True)
            and strict_resources(sample["wsl_resources"]), "sample_metrics_or_resources")


def census(folder, native_file):
    names = {"admission.json", "fixture.sqlite", "rust-lookup.json", *("sample-%02d.json" % i for i in range(N+1))}
    if native_file:
        names.add("native-evidence.json")
    entries = list(folder.iterdir())
    require({p.name for p in entries} == names and all(p.is_file() and not p.is_symlink() for p in entries), "unexpected_output_files")


def validate_report(report, folder, parent, admission_sha, sources, candidate_sha, native_file):
    """Same strict acceptance path in Linux child and Windows host; no real lookup here."""
    from native_runtime_venv_v3 import strict_resources
    keys = {"scope", *FLAGS, "repetitions", "binding", "wsl_resources", "rust_resources", "connection_resources",
            "pins_before", "pins_after", "corpus_rows", "rust_single_lookup", "connection_open_s", "sqlite_version", "python_version",
            "first_query", "latency_s", "current_rss_bytes", "peak_python_process_rss_bytes", "complete_diagnostic", "sample_receipts"}
    require(isinstance(report, dict) and set(report) == keys, "native_report_schema")
    require(report["scope"] == SCOPE and exact({k:report[k] for k in FLAGS}, FLAGS)
            and report["pins_before"] is True and report["pins_after"] is True and report["complete_diagnostic"] is True,
            "native_report_scope")
    census(folder, native_file)
    require(sha_ok(admission_sha) and digest(folder/"admission.json") == admission_sha, "admission_changed")
    admission = ls.strict_json((folder/"admission.json").read_bytes())
    require(isinstance(admission, dict) and set(admission) == {"host", "disk_free_bytes", "sources"}
            and exact(admission["sources"], sources) and cold.admission(admission["host"], admission["disk_free_bytes"]), "host_admission_binding")
    b = report["binding"]
    require(isinstance(b, dict) and "namespace" in b and "route_probe" in b, "native_binding_schema")
    namespace_ok(b["namespace"], b["route_probe"], parent)
    expected = binding(admission_sha, sources, digest(folder/"fixture.sqlite"), b["namespace"], b["route_probe"])
    require(exact(b, expected), "native_binding_mismatch")
    require(all(strict_resources(report[k]) for k in ("wsl_resources", "rust_resources", "connection_resources")), "stage_resources_invalid")
    require(type(report["corpus_rows"]) is int and report["corpus_rows"] == 15685, "corpus_count_invalid")
    rust = report["rust_single_lookup"]
    require(isinstance(rust, dict) and set(rust) == {"elapsed_s", "peak_child_rss_bytes", "candidate_count", "stdout_sha256", "candidate_sha256", "scope"}
            and rust["scope"] == RUST_SCOPE and positive(rust["elapsed_s"]) and rust["elapsed_s"] <= 16
            and positive(rust["peak_child_rss_bytes"], True) and type(rust["candidate_count"]) is int and rust["candidate_count"] == cold.EXPECTED_COUNT
            and rust["stdout_sha256"] == cold.EXPECTED_STDOUT == digest(folder/"rust-lookup.json")
            and sha_ok(candidate_sha) and rust["candidate_sha256"] == candidate_sha, "rust_receipt_invalid")
    require(positive(report["connection_open_s"]) and all(isinstance(report[k], str) and re.fullmatch(r"\d+\.\d+\.\d+", report[k])
            for k in ("sqlite_version", "python_version")), "runtime_metrics_invalid")
    repeats = report["repetitions"]
    require(isinstance(repeats, list) and len(repeats) == N, "incomplete_repetitions")
    receipts = {}
    for i, sample in enumerate([report["first_query"], *repeats]):
        validate_sample(sample, i, expected, candidate_sha)
        name = "sample-%02d.json" % i
        require(exact(sample, ls.strict_json((folder/name).read_bytes())), "sample_receipt_mismatch")
        receipts[name] = digest(folder/name)
    require(exact(report["sample_receipts"], receipts), "sample_receipt_hash_mismatch")
    require(exact(report["latency_s"], summary([r["elapsed_s"] for r in repeats]))
            and exact(report["current_rss_bytes"], summary([r["current_process_rss_bytes"] for r in repeats])), "summary_mismatch")
    require(positive(report["peak_python_process_rss_bytes"], True)
            and report["peak_python_process_rss_bytes"] >= max(r["current_process_rss_bytes"] for r in [report["first_query"], *repeats]), "peak_rss_invalid")


def reference_digest(folder, q):
    raw = (folder/"rust-lookup.json").read_bytes()
    cold.checked_lookup(raw, q, folder/"fixture.sqlite")
    rows = ls.strict_json(raw)["candidates"]
    return compare(rows, rows)


def native(parent, admission_sha):
    import resource
    from offline_qwen_native import namespace, route_probe
    require(sys.platform == "linux", "native_required")
    report = dict(scope=SCOPE, **FLAGS, repetitions=[], sample_receipts={})
    sources = None
    try:
        net, probe = namespace(parent), route_probe()
        namespace_ok(net, probe, parent)
        receipt = OUT/"admission.json"
        require(digest(receipt) == admission_sha, "admission_pin_mismatch")
        a = ls.strict_json(receipt.read_bytes())
        require(set(a) == {"host", "disk_free_bytes", "sources"} and cold.admission(a["host"], a["disk_free_bytes"]), "host_resource_refused")
        sources = a["sources"]
        require({p.name for p in OUT.iterdir()} == {"admission.json"}, "exclusive_fixture_required")
        report["wsl_resources"] = native_resources(OUT)
        verify_pins(sources); report["pins_before"] = True
        q = ls.read_local_json(QUERY)
        require(isinstance(q, list) and len(q) == 1 and q[0] in ls.read_local_json(EXPOSURE), "unexposed_query")
        q = q[0]; require(bool(expression(q)), "empty_query_expression")
        db = OUT/"fixture.sqlite"
        report["corpus_rows"] = cold.prior.snapshot(ROOT/DB, db)
        report["binding"] = binding(admission_sha, sources, digest(db), net, probe)
        report["rust_resources"] = native_resources(OUT)
        start = time.perf_counter()
        proc = subprocess.run([str(ROOT/ELF), "lookup", str(db), q], capture_output=True, timeout=15)
        elapsed = time.perf_counter()-start
        require(proc.returncode == 0, "rust_lookup_failed")
        count = cold.checked_lookup(proc.stdout, q, db)
        ref = ls.strict_json(proc.stdout)["candidates"]
        expected = compare(ref, ref)
        with (OUT/"rust-lookup.json").open("xb") as f:
            f.write(proc.stdout); f.flush(); os.fsync(f.fileno())
        report["rust_single_lookup"] = dict(elapsed_s=elapsed, peak_child_rss_bytes=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss*1024,
            candidate_count=count, stdout_sha256=hashlib.sha256(proc.stdout).hexdigest(), candidate_sha256=expected, scope=RUST_SCOPE)
        require(digest(db) == report["binding"]["fixture_sha256"], "rust_fixture_changed")
        report["connection_resources"] = native_resources(OUT)
        start = time.perf_counter()
        with closing(sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1", uri=True)) as conn:
            conn.execute("PRAGMA query_only=ON")
            report["connection_open_s"] = time.perf_counter()-start
            report["sqlite_version"] = sqlite3.sqlite_version
            report["python_version"] = sys.version.split()[0]
            require(conn.execute("PRAGMA query_only").fetchone() == (1,), "readonly_required")
            for i in range(N+1):
                resources = native_resources(OUT)
                start = time.perf_counter(); rows = candidates(conn, q); elapsed = time.perf_counter()-start
                got = compare(rows, ref)
                require(got == expected and len(rows) == count, "candidate_hash_mismatch")
                sample = dict(elapsed_s=elapsed, current_process_rss_bytes=rss_bytes(), candidate_sha256=got,
                              candidate_count=len(rows), repetition=i, binding=report["binding"], wsl_resources=resources)
                validate_sample(sample, i, report["binding"], expected)
                name = "sample-%02d.json" % i
                report["sample_receipts"][name] = cold.write_new(OUT/name, sample)
                if i == 0: report["first_query"] = sample
                else: report["repetitions"].append(sample)
        report["latency_s"] = summary([r["elapsed_s"] for r in report["repetitions"]])
        report["current_rss_bytes"] = summary([r["current_process_rss_bytes"] for r in report["repetitions"]])
        report["peak_python_process_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
        report["complete_diagnostic"] = True
    except (ValueError, OSError, KeyError, TypeError, IndexError, sqlite3.Error, subprocess.SubprocessError) as e:
        report["failure"] = str(e) if type(e) is ValueError and re.fullmatch(r"[a-z0-9_ ]{1,80}", str(e)) else type(e).__name__
    finally:
        if report.get("pins_before"):
            try:
                verify_pins(sources)
                require(digest(OUT/"admission.json") == admission_sha, "admission_changed")
                if "binding" in report:
                    require(digest(OUT/"fixture.sqlite") == report["binding"]["fixture_sha256"], "fixture_changed")
                report["pins_after"] = True
                if report.get("complete_diagnostic"):
                    validate_report(report, OUT, parent, admission_sha, sources, reference_digest(OUT, q), False)
            except (ValueError, OSError, KeyError, TypeError, IndexError, sqlite3.Error, OverflowError):
                report["failure"] = "post_pin_failure"
        if "failure" in report:
            report.update(complete_diagnostic=False, latency_s=None, current_rss_bytes=None)
        cold.write_new(OUT/"native-evidence.json", report)
    return 0 if report.get("complete_diagnostic") and report.get("pins_after") else 2


def host():
    from openvino_reference import resource_gate
    require(OUT.parent.resolve().parent == ROOT.resolve() and not OUT.exists(), "exclusive_output_required")
    OUT.mkdir(parents=True, exist_ok=False)
    report = dict(formal_warm_gate=False, formal_performance_gate=False, model_inference=False,
                  new_exposures=0, native_attempted=False, complete_diagnostic=False)
    sources = None
    try:
        gate = resource_gate(); disk = shutil.disk_usage(ROOT).free
        report.update(host_resources=gate, host_disk_free_bytes=disk)
        require(cold.admission(gate, disk), "host_resource_refused")
        sources = source_pins(); verify_pins(sources); report["pins_before"] = True
        h = cold.write_new(OUT/"admission.json", dict(host=gate, disk_free_bytes=disk, sources=sources))
        report["admission_sha256"] = h; report["native_attempted"] = True
        p = subprocess.run(["wsl.exe", "-d", "Ubuntu", "--", "bash", "tools/native_lexical_resident.sh", h], cwd=ROOT, capture_output=True, timeout=120)
        report.update(native_exit_code=p.returncode, stdout_sha256=hashlib.sha256(p.stdout).hexdigest(), stderr_sha256=hashlib.sha256(p.stderr).hexdigest())
        f = OUT/"native-evidence.json"
        if f.is_file():
            report["native_evidence_sha256"] = digest(f)
            report["native"] = ls.strict_json(f.read_bytes())
        require(p.returncode == 0 and not p.stderr, "native_diagnostic_failed")
        parent = p.stdout.decode("ascii").strip()
        q = ls.read_local_json(QUERY)
        require(isinstance(q,list) and len(q)==1 and q[0] in ls.read_local_json(EXPOSURE), "unexposed_query")
        validate_report(report["native"], OUT, parent, h, sources, reference_digest(OUT, q[0]), True)
        require(exact(ls.strict_json((OUT/"admission.json").read_bytes()), dict(host=gate,disk_free_bytes=disk,sources=sources)), "host_admission_changed")
        report["complete_diagnostic"] = True
    except (ValueError, OSError, KeyError, TypeError, IndexError, sqlite3.Error, OverflowError, subprocess.SubprocessError) as e:
        report["failure"] = str(e) if type(e) is ValueError and re.fullmatch(r"[a-z0-9_ ]{1,80}", str(e)) else type(e).__name__
    finally:
        report["sample_receipts"] = {f.name:digest(f) for f in sorted(OUT.glob("sample-*.json"))}
        if report.get("pins_before"):
            try:
                verify_pins(sources); report["originals_unchanged"] = True
                if report["complete_diagnostic"]:
                    require(digest(OUT/"native-evidence.json") == report["native_evidence_sha256"], "native_evidence_changed")
                    validate_report(report["native"], OUT, parent, h, sources, reference_digest(OUT,q[0]), True)
            except (ValueError, OSError, KeyError, TypeError, IndexError, sqlite3.Error, OverflowError): report.update(failure="post_pin_failure", complete_diagnostic=False)
        if "failure" in report: report["complete_diagnostic"] = False
        h = cold.write_new(OUT/"evidence.json", report)
        print(json.dumps(dict(evidence_sha256=h, complete_diagnostic=report["complete_diagnostic"], failure=report.get("failure"))))
    return 0 if report["complete_diagnostic"] else 2


class Tests(unittest.TestCase):
    def test_token_subset(self):
        self.assertEqual(expression('A OR "x"'), '"a" OR "or" OR "x"')
        self.assertEqual(expression("日a本"), '"日" OR "a" OR "本"')
        self.assertEqual(expression("!!"), "")
        for q in ("", "\0", "é", "Ａ", "x"*129):
            with self.assertRaises(ValueError): expression(q)

    def test_sql_and_order(self):
        with closing(sqlite3.connect(":memory:")) as conn:
            conn.executescript("CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id,sense_id,word,language,kind,gloss); CREATE VIRTUAL TABLE search_fts USING fts5(tokens);")
            conn.executemany("INSERT INTO senses VALUES(?,?,?,?,?,?,?)", [
                (1,"s","2","other","en","gismu","cat"),(2,"s","1","cat","en","gismu","another"),(3,"s","3","third","en","gismu","cat extra")])
            conn.executemany("INSERT INTO search_fts(rowid,tokens) VALUES(?,?)", [(1,"other cat"),(2,"cat another"),(3,"third cat extra")])
            rows = candidates(conn,"cat")
            self.assertEqual([r["sense_id"] for r in rows], ["1","2","3"])
            self.assertEqual(len(compare(rows, candidates(conn,"cat"))),64)
            with self.assertRaises(ValueError): compare(rows,list(reversed(rows)))
            with self.assertRaises(ValueError): compare(rows+rows,rows+rows)
            self.assertEqual(candidates(conn,"!!"),[])

    def test_metrics(self):
        self.assertEqual(summary([5,1,3,2,4]),dict(n=5,p50=3,p95=5))
        for v in ([1]*4,[True]*5,[0]*5,[float("nan")]*5):
            with self.assertRaises(ValueError): summary(v)

    def test_full_receipts(self):
        from copy import deepcopy
        from unittest.mock import patch
        resources = dict(cpu_percent=50, available_ram_bytes=3*1024**3, disk_free_bytes=1024**3)
        gate = dict(admitted=True, cpu_percent=50, available_ram_bytes=3*1024**3,
                    gpu_observation=[dict(total_mib=8192,used_mib=1,utilization_percent=0)])
        sources = {"synthetic-source":"a"*64}
        net = dict(parent_namespace="net:[1]", child_namespace="net:[2]", interfaces=["lo"], ipv4_routes=0, ipv6_nonloopback_usable_routes=0)
        probe = dict(ipv4=101, ipv6=99)
        candidate_sha = "b"*64
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            admission_sha = cold.write_new(folder/"admission.json",dict(host=gate,disk_free_bytes=1024**3,sources=sources))
            (folder/"fixture.sqlite").write_bytes(b"synthetic fixture identity only")
            (folder/"rust-lookup.json").write_bytes(b"synthetic lookup identity only")
            stdout_sha = digest(folder/"rust-lookup.json")
            b = binding(admission_sha,sources,digest(folder/"fixture.sqlite"),net,probe)
            samples = [dict(repetition=i,elapsed_s=(i+1)/10,current_process_rss_bytes=1024+i,
                            candidate_count=cold.EXPECTED_COUNT,candidate_sha256=candidate_sha,binding=b,wsl_resources=resources) for i in range(N+1)]
            receipts = {"sample-%02d.json"%i:cold.write_new(folder/("sample-%02d.json"%i),s) for i,s in enumerate(samples)}
            report = dict(scope=SCOPE, **FLAGS, binding=b,wsl_resources=resources,rust_resources=resources,connection_resources=resources,
                pins_before=True,pins_after=True,corpus_rows=15685,complete_diagnostic=True,connection_open_s=.1,sqlite_version="3.45.1",python_version="3.12.1",
                rust_single_lookup=dict(elapsed_s=.5,peak_child_rss_bytes=4096,candidate_count=cold.EXPECTED_COUNT,stdout_sha256=stdout_sha,candidate_sha256=candidate_sha,scope=RUST_SCOPE),
                first_query=samples[0],repetitions=samples[1:],sample_receipts=receipts,peak_python_process_rss_bytes=8192,
                latency_s=summary([s["elapsed_s"] for s in samples[1:]]),current_rss_bytes=summary([s["current_process_rss_bytes"] for s in samples[1:]]))
            def check(r, parent="net:[1]", native_file=False):
                validate_report(r,folder,parent,admission_sha,sources,candidate_sha,native_file)
            with patch.object(cold,"EXPECTED_STDOUT",stdout_sha):
                check(report)
                for key,val in (("scope","wrong"),("formal_warm_gate",0),("pins_after",1),("latency_s",dict(n=5,p50=0,p95=0)),
                                ("wsl_resources",dict(resources,cpu_percent=50.1)),("rust_resources",dict(resources,available_ram_bytes=0)),
                                ("connection_resources",dict(resources,disk_free_bytes=0)),("repetitions",list(reversed(samples[1:]))),
                                ("sample_receipts",{}),("binding",dict(b,sql_sha256="c"*64)),("binding",dict(b,fixture_sha256="c"*64)),
                                ("binding",dict(b,source_sha256={})),("binding",dict(b,admission_sha256="c"*64)),
                                ("binding",dict(b,route_probe=dict(ipv4=10051,ipv6=99))), ("first_query",dict(samples[0],candidate_sha256="c"*64))):
                    with self.subTest(key=key),self.assertRaises(ValueError): check(dict(report,**{key:val}))
                with self.assertRaises(ValueError): check({"complete_diagnostic":True})
                with self.assertRaises(ValueError): check(report,parent="net:[3]")
                for change in (dict(wsl_resources=dict(resources,cpu_percent=51)),dict(repetition=False),dict(binding=dict(b,elf_sha256="c"*64))):
                    with self.assertRaises(ValueError): check(dict(report,first_query=dict(samples[0],**change)))
                tampered=deepcopy(report);tampered["repetitions"][0]["elapsed_s"]=.99
                with self.assertRaises(ValueError): check(tampered)
                (folder/"unexpected").write_bytes(b"synthetic")
                with self.assertRaises(ValueError): check(report)
                (folder/"unexpected").unlink()
                cold.write_new(folder/"native-evidence.json",report);check(report,native_file=True)
                (folder/"sample-00.json").write_bytes(b"{}")
                with self.assertRaises(ValueError): check(report,native_file=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(allow_abbrev=False)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-test", action="store_true"); g.add_argument("--run", action="store_true"); g.add_argument("--native", nargs=2)
    a = p.parse_args()
    if a.self_test:
        sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)
    if a.native:
        require(re.fullmatch(r"net:\[\d+\]",a.native[0]) and re.fullmatch(r"[a-f0-9]{64}",a.native[1]), "invalid_native_args")
        sys.exit(native(*a.native))
    require(os.name == "nt", "Windows_host_required"); sys.exit(host())

"""Append public aggregate revisions, never read a private test or certify a gate.

The independent custodian retains the manifest, eligibility and prior head
digests outside this workflow. This verifies supplied anchors, not custody.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import public_evaluation_result as result
import preregistration_preflight as pre


NAME = "public-evaluation-revision.json"
ANCHORS = ("expected_sha256", "development_sha256", "exposure_sha256", "eligibility_sha256")


def anchors(a):
    out = {key: getattr(a, key) for key in ANCHORS}
    for value in out.values():
        pre.digest(value)
    return out


def validate_record(record, expected_anchors):
    pre.exact(record, {"schema", "revision", "anchors", "previous_sha256", "result_sha256",
                       "revision_reason", "validation", "formal_gate_pass", "freeze_allowed"})
    if record["schema"] != "public-evaluation-revision-v1" or record["anchors"] != expected_anchors:
        raise ValueError("revision identity changed")
    n = result.count(record["revision"], 1000000)
    if not n or record["formal_gate_pass"] is not False or record["freeze_allowed"] is not False:
        raise ValueError("invalid revision state")
    pre.digest(record["result_sha256"])
    v = record["validation"]
    if (v.get("structure_valid") is not True or v.get("external_anchor_matched") is not True
            or v.get("eligibility_anchor_matched") is not True or v.get("gate_pass") is not False
            or v.get("freeze_allowed") is not False or v.get("result_sha256") != record["result_sha256"]):
        raise ValueError("invalid validation state")
    if n == 1:
        if record["previous_sha256"] is not None or record["revision_reason"] is not None:
            raise ValueError("invalid initial revision")
    else:
        pre.digest(record["previous_sha256"])
        reason = record["revision_reason"]
        # Only enumerated public reasons; never copy private reviewer free text.
        if reason not in {"corrected_aggregate", "completed_missing_measurements", "corrected_reporting"}:
            raise ValueError("invalid public revision reason")
    return n


def run(a):
    identity = anchors(a)
    validation = result.run(a)
    head = None
    previous = None
    revision = 1
    paths = [a.previous, *a.ancestor] if a.previous else []
    if not a.previous and (a.previous_sha256 or a.ancestor or a.reason):
        raise ValueError("orphan revision arguments")
    if paths:
        pre.digest(a.previous_sha256)
        expected = a.previous_sha256
        last_n = None
        for path in paths:
            raw, record = result.read_public(path, NAME)
            if result.sha(raw) != expected:
                raise ValueError("revision digest mismatch")
            n = validate_record(record, identity)
            if last_n is not None and n != last_n - 1:
                raise ValueError("noncontiguous revision history")
            if head is None:
                head = record
                previous = expected
                revision = n + 1
            last_n = n
            expected = record["previous_sha256"]
        if last_n != 1 or expected is not None:
            raise ValueError("incomplete revision history")
        if validation["result_sha256"] == head["result_sha256"]:
            raise ValueError("unchanged result; no revision needed")
    record = dict(schema="public-evaluation-revision-v1", revision=revision, anchors=identity,
                  previous_sha256=previous, result_sha256=validation["result_sha256"],
                  revision_reason=a.reason, validation=validation, formal_gate_pass=False,
                  freeze_allowed=False)
    validate_record(record, identity)
    output = Path(a.output)
    if output.name != NAME:
        raise ValueError("invalid revision filename")
    raw = result.canonical(record)
    if len(raw) > 2 * 1024**2:
        raise ValueError("revision exceeds public size bound")
    with output.open("xb") as f:
        f.write(raw)
    return dict(revision=revision, sha256=result.sha(raw), result_sha256=record["result_sha256"],
                formal_gate_pass=False, freeze_allowed=False, independent_custody_verified=False)


class Tests(unittest.TestCase):
    def test_cli_revisions(self):
        r, m, _, arms, eligibility_sha = result.Tests().fixture_v2()
        m["commitments"]["evaluation_contract_sha256"] = result.sha((pre.ROOT / "docs/EVALUATION_PROTOCOL.md").read_bytes())
        raw = result.canonical(m)
        r["manifest_sha256"] = result.sha(raw)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            manifest = root / "preregistration-manifest.json"
            registry = root / "registered-arms.json"
            aggregate = root / "public-evaluation-result.json"
            manifest.write_bytes(raw)
            registry.write_bytes(result.canonical(arms))
            aggregate.write_bytes(result.canonical(r))
            cmd = [sys.executable, "-B", "-S", str(Path(__file__).resolve()),
                   "--manifest", str(manifest), "--arms", str(registry), "--result", str(aggregate),
                   "--expected-sha256", result.sha(raw),
                   "--development-sha256", m["commitments"]["development_commitment_sha256"],
                   "--exposure-sha256", m["evidence"]["development_exposure_audit"]["sha256"],
                   "--eligibility-sha256", eligibility_sha]
            def invoke(n, extra=(), ok=True):
                directory = root / str(n)
                directory.mkdir(exist_ok=True)
                path = directory / NAME
                p = subprocess.run(cmd + ["--output", str(path), *extra], capture_output=True, timeout=30)
                self.assertEqual(p.returncode, 0 if ok else 1, p.stdout)
                return path, json.loads(p.stdout)
            first, head = invoke(1)
            self.assertFalse(head["formal_gate_pass"])
            invoke(1, ok=False)  # exclusive output
            prev = ["--previous", str(first), "--previous-sha256", head["sha256"], "--reason", "corrected_reporting"]
            invoke(2, prev, ok=False)  # unchanged aggregate
            r["arms"]["L"]["resources"]["cold_total_s"]["reason"] = "failed"
            aggregate.write_bytes(result.canonical(r))
            second, newer = invoke(2, prev)
            self.assertEqual(newer["revision"], 2)
            r["arms"]["L"]["resources"]["cold_total_s"]["reason"] = "not_measured"
            aggregate.write_bytes(result.canonical(r))
            args = ["--previous", str(second), "--previous-sha256", newer["sha256"], "--reason", "corrected_reporting"]
            invoke(3, args, ok=False)  # missing ancestor
            _, newest = invoke(3, [*args, "--ancestor", str(first)])
            self.assertEqual(newest["revision"], 3)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test", action="store_true")
    for name in ("manifest", "arms", "result", "expected-sha256", "development-sha256", "exposure-sha256",
                 "eligibility-sha256", "output", "previous", "previous-sha256", "reason"):
        p.add_argument("--" + name)
    p.add_argument("--ancestor", action="append", default=[])
    a = p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    try:
        print(json.dumps(run(a), sort_keys=True))
    except (ValueError, OSError, TypeError, KeyError, AttributeError, OverflowError):
        print(json.dumps(dict(formal_gate_pass=False, freeze_allowed=False, revision_written=False)))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Local exploratory exact-token comparison of pinned LLG gismu and negatives.

Not a CLL oracle or syntax validator. No dictionary words/definitions emitted.
"""
import argparse
import collections
import json
import subprocess
import unittest

import audit_dictionary as audit
import normalize_llg as llg
import bekko_reference as ref

STATUSES = {"exact_match", "unknown", "parser_rejected", "type_or_token_disagreement", "surface_disagreement"}
NEGATIVES = ("", "mi klama", "klama klama", "12345", "aaaaa", "bbbbb", "klam", "kla ma", ".klama.", "KLAMA", "spageti", "melnau")


def summarize(flags, expected, positive):
    if not isinstance(flags,list) or len(flags) != expected or any(not isinstance(x, str) or x not in STATUSES for x in flags):
        raise ValueError("invalid parser response")
    counts = dict(sorted(collections.Counter(flags).items()))
    unknown = counts.get("unknown", 0)
    match = counts.get("exact_match", 0)
    return {"total": expected, "status_counts": counts, "unknown": unknown,
            "agreement": match if positive else expected - unknown - match,
            "disagreement": expected - unknown - match if positive else match}


def compare(pkg, words, node, positive):
    flags = []
    for start in range(0, len(words), 128):
        batch = words[start:start + 128]
        p = subprocess.run([node, "-e", audit.NODE, str(pkg)], input=json.dumps([["gismu", w] for w in batch]).encode(), capture_output=True, check=True, timeout=90)
        values = json.loads(p.stdout)
        summarize(values, len(batch), positive)
        flags.extend(values)
    return summarize(flags, len(words), positive)


def run(parser, node):
    pkg = audit.parser_path(parser)
    raw = llg.pinned(llg.ROOT / ".local-source-audit/gismu.txt", llg.GISM_HASH)
    rows, stats, rejected = llg.parse(raw)
    if stats["input_lines"] != 1437 or len(rows) != 1342 or stats["rejected"] != 95:
        raise ValueError("pinned source counts changed")
    version = subprocess.check_output([node, "--version"], timeout=10).decode().strip()
    major = int(version.lstrip("v").split(".")[0])
    return {"scope": "exploratory_exact_gismu_token_not_certified",
            "node_version": version, "declared_node_requirement_met": major >= 25,
            "parser_version": "2.0.48", "parser_lock_sha256": audit.LOCK_SHA,
            "raw_sha256": llg.GISM_HASH, "normalized_sha256": llg.digest(llg.json_bytes(rows)),
            "positive": compare(pkg, [r["word"] for r in rows], node, True),
            "negative_exact_gismu_surface": compare(pkg, list(NEGATIVES), node, False),
            "excluded_source_lines_not_evaluated": sum(rejected.values()),
            "formal_gate": False, "syntax_verified": False, "redistribution_verified": False}


class Tests(unittest.TestCase):
    def test_counts_and_unknown(self):
        flags = ["exact_match", "unknown", "parser_rejected"]
        for positive in (True, False):
            self.assertEqual(summarize(flags, 3, positive)["agreement"], 1)
            self.assertEqual(summarize(flags, 3, positive)["unknown"], 1)
            self.assertEqual(summarize(flags, 3, positive)["disagreement"], 1)
    def test_invalid_response(self):
        for flags in (["unknown"], [True, "unknown"], ["other", "unknown"]):
            with self.assertRaises(ValueError):
                summarize(flags, 2, True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--parser")
    p.add_argument("--node", default="node")
    p.add_argument("--output")
    p.add_argument("--self-test", action="store_true")
    a = p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.parser or not a.output:
        p.error("--parser and --output required")
    output = ref.local_path(a.output)
    if output.relative_to(ref.ROOT).parts[0].casefold() in {".local-models", ".local-source-audit"}:
        raise ValueError("reserved output directory")
    if output.exists():
        raise ValueError("output already exists")
    result = run(a.parser, a.node)
    with output.open("xb") as f:
        f.write(llg.json_bytes(result))
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

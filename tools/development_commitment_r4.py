"""Append a fixed exposed-development r4 commitment; never read private tests."""
import argparse
import json
import sys
import unittest

import development_evidence_commitment as prior
import dev_evaluation as de
import eval_exposure_audit as ex

J = ".local-slice-j/"
PINS = {
    "previous": (J + "commitment-v2/development-commitment.json", "30c997edfe356eee029f2fe702b0dd15748b33f3969cad4f6de9cc4e2156e02c"),
    "r4": (J + "e2e-j-v1/dev-evaluation-r4.json", "a097c35e079fe8e82bff1234a9eee5d49619446bdefe595cd83da0c2075118eb"),
    "e2e": (J + "e2e-j-v1/evidence.json", "17f24569a53472dc87e732ce6f2d394caeb3b7bad0c215a921bd1891860fc8ed"),
}
ELF = "5c1eeef62c269720e6e63c31af7d8c7792dbd802925ed938645c2cd0c3f19726"
OUTPUT = ".local-slice-k/commitment-v3/development-commitment.json"
require = prior.require


def read_pin(key):
    path, digest = PINS[key]
    p = ex.local_path(path)
    require(p == ex.ROOT / path)
    with p.open("rb") as f:
        raw = f.read(ex.MAX_BYTES + 1)
    require(len(raw) <= ex.MAX_BYTES and ex.sha(raw) == digest)
    return raw


def cross_check(r4, e2e, summary, chain, exposure):
    require(r4["revision"] == 4 and r4["verified_ancestor_sha256"] == chain[1:])
    require(r4["previous_sha256"] == chain[1])
    require(r4["executable_sha256"] == e2e["executable_sha256"] == ELF)
    require(e2e["development_sha256"] == chain[0])
    require(r4["summary"] == summary == e2e["development_summary"])
    require(r4["curation"]["exposures_sha256"] == prior.PINS["exposure_v6"][1])
    require(set(r4["curation"]["exposure_registry"]) == set(exposure) and len(exposure) == 467)
    require(summary["counts"] == dict(ambiguous=96, context_available=0, observed=96, retrieved_senses=1884))
    require(summary["formal_gold_groups"] == 0 and all(m["value"] is None for m in summary["metrics"].values()))
    require(summary["metrics"]["false_adoption"]["adopted"] == 0)
    require(summary["gates_pass"] is summary["human_gate"] is r4["freeze_allowed"] is False)
    require(e2e["formal_offline_gate"] is e2e["formal_quality_gate"] is e2e["freeze_allowed"] is False)
    require(e2e["external_llm_calls"] == 0 and e2e["new_model_inference"] is False)
    require(e2e["interfaces"] == ["lo"] and e2e["ipv4_route_rows"] == 0)
    require(e2e["parent_namespace"] != e2e["child_namespace"])
    require(e2e["baseline"]["checks"] == 21 and len(e2e["checks"]) == 30 and "baseline_e2e" in e2e["checks"])


def build():
    raw = {k: read_pin(k) for k in PINS}
    previous = prior.parse(raw["previous"])
    # Reconstruct the old content from its fixed inputs, rather than trust a
    # chain of self-reported digests. No previous file is rewritten.
    require(previous == prior.build())
    r4, e2e = (prior.parse(raw[k]) for k in ("r4", "e2e"))
    chain = de.verify_ancestry(raw["r4"], PINS["r4"][1], [prior.read_pin(k) for k in ("r3", "r2", "r1", "g")])
    require(chain == [PINS["r4"][1]] + [prior.PINS[k][1] for k in ("r3", "r2", "r1", "g")])
    packet = prior.parse(prior.read_pin("intake"))
    state = r4["curation"]
    prior.read_pin("db")
    db = de.sv.open_read(ex.local_path(prior.PINS["db"][0]))
    try:
        counts = de.verify_curation_records(state, packet, db)
    finally:
        db.close()
    prior.read_pin("db")
    require(counts["cases"] == counts["unresolved_groups"] == 96 and counts["corpus_rows"] == 15685)
    require(counts["reviewer_records"] == counts["provisional_resolutions"] == 0)
    summary = de.summarize(packet, state, r4["retrieval"])
    cross_check(r4, e2e, summary, chain, prior.parse(prior.read_pin("exposure_v6")))
    require(all(read_pin(k) == raw[k] for k in PINS))
    return dict(schema_version=1, commitment_revision=3, previous_commitment_sha256=PINS["previous"][1],
                hashes={"r4": PINS["r4"][1], "e2e": PINS["e2e"][1], "elf": ELF,
                        "exposure_v6": prior.PINS["exposure_v6"][1]}, history_revisions=4,
                development=dict(groups=96, candidates=1884, ambiguous=96, corpus_rows=15685,
                                 reviewer_records=0, formal_gold_groups=0, unresolved_groups=96),
                scoped_e2e_checks=50, exposure_unique=467, formal_gate_pass=False, freeze_allowed=False,
                formal_offline_gate=False, expert_verified=False, independent_custody_verified=False,
                rights_verified=False, private_test_accessed=False, private_test_created=False)


class Tests(unittest.TestCase):
    def test_fixed_pins(self):
        self.assertEqual(len(set(v[1] for v in PINS.values())), 3)
        self.assertTrue(all(len(v[1]) == 64 for v in PINS.values()))

    def test_reject_wrong_revision(self):
        with self.assertRaises(ValueError):
            cross_check({"revision": 3}, {}, {}, [], [])

    def test_reject_wrong_parent(self):
        with self.assertRaises(ValueError):
            cross_check({"revision": 4, "verified_ancestor_sha256": ["a"], "previous_sha256": "b"}, {}, {}, ["c", "a"], [])


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    try:
        out = ex.output_path(OUTPUT)
        require(out == ex.ROOT / OUTPUT and not out.exists() and not out.is_symlink())
        data = ex.canonical(build())
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("xb") as f:
            f.write(data)
        print(json.dumps(dict(development_commitment_sha256=ex.sha(data), formal_gate_pass=False)))
        return 0
    except (ValueError, OSError, KeyError, TypeError):
        print("Development r4 commitment refused", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

"""Verify a complete public evaluation history using separately retained anchors.

No filesystem intake, private observations, identities or authentication.
The custodian must explicitly authorize every supplied byte for disclosure.
A successful check certifies public structural consistency only.
"""
import argparse
import json
import sys
import unittest

import preregistration_preflight as pre
import public_evaluation_result as p
import public_evaluation_workflow as w
import public_auxiliary_bundle as q

MAX_REVISIONS = 32
MAX_TOTAL = 32 * 1024**2
ANCHORS = {"manifest_sha256", "registry_sha256", "development_sha256",
           "exposure_sha256", "eligibility_sha256", "contract_sha256",
           "overlay_fixture_sha256", "head_revision_sha256",
           "head_auxiliary_sha256", "head_result_sha256"}
FLAGS = dict(formal_gate_pass=False, freeze_allowed=False,
             public_release_authorized=False, independent_custody_verified=False,
             expert_authenticity_verified=False, rights_verified=False,
             interval_resampling_verified=False, private_test_accessed=False)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def verify(manifest_raw, registry_raw, auxiliary_raw, history, *, anchors):
    """history: newest first, pairs of (revision raw, matching result raw).

    All anchors are separately retained by the independent custodian, not
    reconstructed from the submitted files. No file paths are accepted.
    Every revision is revalidated against its actual matching aggregate, not
    merely the previous-record hash chain. Earlier auxiliary versions are
    not certified; only the anchored head auxiliary is accepted here.
    """
    pre.exact(anchors, ANCHORS)
    for value in anchors.values():
        pre.digest(value)
    require(type(history) in (tuple, list) and 0 < len(history) <= MAX_REVISIONS,
            "bounded history required")
    raws = [manifest_raw, registry_raw, auxiliary_raw]
    for pair in history:
        require(type(pair) in (tuple, list) and len(pair) == 2, "revision/result pair required")
        raws.extend(pair)
    require(all(type(raw) is bytes and 0 < len(raw) <= 2 * 1024**2 for raw in raws)
            and sum(map(len, raws)) <= MAX_TOTAL, "public byte budget")
    # Check actual local contract, not a caller-selected alternative.
    contract = p.sha((pre.ROOT / "docs/EVALUATION_PROTOCOL.md").read_bytes())
    require(contract == anchors["contract_sha256"], "local contract mismatch")
    manifest = q.anchored(manifest_raw, anchors["manifest_sha256"], pre.MAX_BYTES)
    pre.validate(manifest, contract)
    pre.verify_anchor(manifest_raw, manifest, anchors["manifest_sha256"],
                      anchors["development_sha256"], anchors["exposure_sha256"])
    registry = q.anchored(registry_raw, anchors["registry_sha256"])
    identity = dict(expected_sha256=anchors["manifest_sha256"],
                    development_sha256=anchors["development_sha256"],
                    exposure_sha256=anchors["exposure_sha256"],
                    eligibility_sha256=anchors["eligibility_sha256"])
    expected = anchors["head_revision_sha256"]
    previous_result = None
    for index, (revision_raw, result_raw) in enumerate(history):
        rec = q.anchored(revision_raw, expected)
        pre.integer(w.validate_record(rec, identity), len(history)-index)
        require(rec["result_sha256"] != previous_result, "unchanged consecutive aggregate")
        if index == 0:
            require(rec["result_sha256"] == anchors["head_result_sha256"], "head result anchor")
        main = q.anchored(result_raw, rec["result_sha256"])
        validated = p.validate(main, manifest, anchors["manifest_sha256"], registry,
                               anchors["eligibility_sha256"])
        expected_validation = dict(validated, result_sha256=rec["result_sha256"],
                                   external_anchor_matched=True)
        require(p.canonical(rec["validation"]) == p.canonical(expected_validation),
                "revision validation does not match recomputed aggregate")
        for arm in main["arms"].values():
            require(arm["overlay_fixture"]["fixture_sha256"] == anchors["overlay_fixture_sha256"],
                    "overlay fixture differs from independent commitment")
        previous_result = rec["result_sha256"]
        expected = rec["previous_sha256"]
    require(expected is None, "incomplete history")
    joined = q.validate(manifest_raw, registry, history[0][1], auxiliary_raw,
                        [pair[0] for pair in history], **identity,
                        contract_sha256=contract, main_sha256=anchors["head_result_sha256"],
                        auxiliary_sha256=anchors["head_auxiliary_sha256"],
                        revision_sha256=anchors["head_revision_sha256"])
    return dict(structure_valid=True, revision_count=len(history),
                arm_count=joined["arm_count"], public_history_recomputed=True,
                overlay_anchor_matched=True, registry_bytes_anchor_matched=True,
                head_result_sha256=anchors["head_result_sha256"],
                head_revision_sha256=anchors["head_revision_sha256"],
                head_auxiliary_sha256=anchors["head_auxiliary_sha256"], **FLAGS)


def fixture():
    args, kw = q.missing_fixture()
    manifest, registry, main, aux, revisions = args
    obj = json.loads(main)
    anchors = dict(manifest_sha256=kw["expected_sha256"], registry_sha256=p.sha(p.canonical(registry)),
                   development_sha256=kw["development_sha256"], exposure_sha256=kw["exposure_sha256"],
                   eligibility_sha256=kw["eligibility_sha256"], contract_sha256=kw["contract_sha256"],
                   overlay_fixture_sha256=next(iter(obj["arms"].values()))["overlay_fixture"]["fixture_sha256"],
                   head_revision_sha256=kw["revision_sha256"], head_auxiliary_sha256=kw["auxiliary_sha256"],
                   head_result_sha256=kw["main_sha256"])
    return [manifest, p.canonical(registry), aux, [(revisions[0], main)]], anchors


def append_fixture(args, anchors):
    """Public numeric fixture only, with no actual queries or gold."""
    manifest, registry, aux, history = args
    main = json.loads(history[0][1])
    first = next(iter(main["arms"]))
    main["arms"][first]["resources"]["cold_total_s"]["reason"] = "failed"
    raw = p.canonical(main)
    rec = json.loads(history[0][0])
    rec.update(revision=2, previous_sha256=anchors["head_revision_sha256"],
               result_sha256=p.sha(raw), revision_reason="corrected_reporting")
    rec["validation"] = dict(p.validate(main, json.loads(manifest), anchors["manifest_sha256"],
                                       json.loads(registry), anchors["eligibility_sha256"]),
                             result_sha256=p.sha(raw), external_anchor_matched=True)
    rev = p.canonical(rec)
    aux_obj = json.loads(aux)
    aux_obj["main_result_sha256"] = p.sha(raw)
    aux = p.canonical(aux_obj)
    return [manifest, registry, aux, [(rev, raw), *history]], dict(
        anchors, head_revision_sha256=p.sha(rev), head_result_sha256=p.sha(raw),
        head_auxiliary_sha256=p.sha(aux))


class Tests(unittest.TestCase):
    def test_complete(self):
        args, anchors = fixture()
        result = verify(*args, anchors=anchors)
        self.assertEqual(result["revision_count"], 1)
        self.assertTrue(result["public_history_recomputed"])
        self.assertTrue(all(result[k] is False for k in FLAGS))
        args, anchors = append_fixture(args, anchors)
        self.assertEqual(verify(*args, anchors=anchors)["revision_count"], 2)

    def test_anchors(self):
        args, anchors = fixture()
        for key in ANCHORS:
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify(*args, anchors=dict(anchors, **{key:"f"*64}))
        with self.assertRaises(ValueError):
            verify(*args, anchors=dict(anchors, extra=True))

    def test_old_validation_mismatch(self):
        args, anchors = append_fixture(*fixture())
        # Even an internally rehashed chain cannot assert a false historical
        # validation record. The head is externally anchored for this test.
        old = json.loads(args[3][1][0])
        old["validation"]["aggregates"]["L"]["missing_groups"] = 0
        old_raw = p.canonical(old)
        head = json.loads(args[3][0][0])
        head["previous_sha256"] = p.sha(old_raw)
        head_raw = p.canonical(head)
        args[3] = [(head_raw,args[3][0][1]),(old_raw,args[3][1][1])]
        with self.assertRaisesRegex(ValueError, "recomputed aggregate"):
            verify(*args, anchors=dict(anchors, head_revision_sha256=p.sha(head_raw)))

    def test_history_and_private_fields(self):
        args, anchors = append_fixture(*fixture())
        with self.assertRaises(ValueError):
            verify(*args[:3], args[3][:1], anchors=anchors)
        with self.assertRaises(ValueError):
            verify(*args[:3], list(reversed(args[3])), anchors=anchors)
        with self.assertRaises(ValueError):
            verify(*args[:3], [(args[3][0][0], args[3][1][1]),args[3][1]], anchors=anchors)
        for bad in ([], args[3]*33, [("not bytes",b"x")]):
            with self.assertRaises(ValueError):
                verify(*args[:3], bad, anchors=anchors)
        old = json.loads(args[3][1][0])
        old["validation"]["private_observations"] = []
        raw = p.canonical(old)
        head = json.loads(args[3][0][0])
        head["previous_sha256"] = p.sha(raw)
        head_raw = p.canonical(head)
        args[3] = [(head_raw,args[3][0][1]),(raw,args[3][1][1])]
        with self.assertRaises(ValueError):
            verify(*args, anchors=dict(anchors, head_revision_sha256=p.sha(head_raw)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--self-test", required=True, action="store_true")
    parser.parse_args()
    sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)

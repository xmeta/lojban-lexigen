"""Synthetic full-census retrieval and native managed interaction tests."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
V = runpy.run_path(str(ROOT / "tools/product_ja_search_v2.py"))
S = runpy.run_path(str(ROOT / "tools/product_ja_native_session_v1.py"))
Session = S["Session"]
SOURCE, DRAFT = S["SOURCE"], S["DRAFT"]
ROWS = S["fixture"]()
STATES = S["STATES"]


def words(view):
    return [x["row"]["word"] for x in view["candidates"]]


def legacy():
    return [V["key"](r) for r in ROWS[:20]]


class RankTests(unittest.TestCase):
    def test_operation_identity_never_reissued(self):
        # Isolate the consent state machine; real DB lifecycle is tested below.
        def stub():
            s = Session.__new__(Session)
            s._init_consent()
            s._assert_current = lambda: None
            s._admit = lambda _: None
            s.rank = V
            s.view = {"query": "synthetic"}
            s.db_pin = "a" * 64
            return s
        s, other = stub(), stub()
        payload = {"sense_id": "fixture-test"}
        first = s._prepare("revoke", payload)
        s.dispatch({"op": "cancel"})
        s.view = {"query": "synthetic"}
        second = s._prepare("revoke", payload)
        third = s._prepare("revoke", payload)
        cross = other._prepare("revoke", payload)
        pins = [x["operation_sha256"] for x in (first, second, third, cross)]
        self.assertEqual(len(set(pins)), 4)
        for owner, old in ((s, first), (s, second), (other, third)):
            owner._prepare("revoke", payload)
            pin = old["operation_sha256"]
            with self.assertRaisesRegex(ValueError, "separate synthetic consent"):
                owner.confirm(pin, "APPROVE SYNTHETIC " + pin)
            self.assertIsNone(owner.pending)

    def test_cargo_fixture_path_contract(self):
        check = S["ci_harness_path"]
        base = ROOT / "target/debug"
        tag = "95065b6a2ffb9f0e"
        exe = "product_public_fixture-" + tag
        self.assertTrue(check(base / "deps" / exe))
        self.assertTrue(check(base / "build" / "lexigen" / tag / "out" / exe))
        for path in (base / exe, base / "build" / "other" / tag / "out" / exe,
                     base / "build" / "lexigen" / "abc" / "out" / exe,
                     base / "deps" / "lexigen", ROOT / exe):
            self.assertFalse(check(path))

    def test_candidate_missing_from_legacy_limit_and_draft_echo(self):
        view = V["search"]("木が生えている", ROWS, STATES, legacy())
        self.assertEqual(words(view)[0], "tricu")
        self.assertIsNone(view["candidates"][0]["legacy_rank"])
        self.assertTrue(view["candidate_scan_complete"])
        self.assertGreater(view["omitted_rows"], 0)
        self.assertGreater(view["new_candidate_count"], 0)
        self.assertFalse(view["semantic_retrieval_complete"])
        self.assertEqual(view["candidates"][0]["source_state"], "synthetic")
        phrase = V["search"]("水生動物", ROWS, STATES, legacy())
        self.assertEqual(phrase["candidates"][0]["row"]["sense_id"], "aquatic")
        self.assertIsNone(phrase["candidates"][0]["legacy_rank"])

    def test_kana_and_inflection(self):
        for query, expected in (("ネコ", "mlatu"), ("ねこ", "mlatu"),
                                ("ﾈｺ", "mlatu"), ("走った", "bajra"),
                                ("走っている", "bajra"), ("歩いている", "cadzu"),
                                ("青い色", "blanu")):
            with self.subTest(query=query):
                self.assertEqual(words(V["search"](query, ROWS, STATES))[0], expected)

    def test_grammar_only_and_absence(self):
        view = V["search"]("ている", ROWS, STATES)
        self.assertEqual(view["matching_rows"], 0)
        view = V["search"]("ている", ROWS, STATES, legacy())
        self.assertEqual(view["matching_rows"], 20)
        self.assertTrue(all(x["evidence"] == "weak_or_absent" for x in view["candidates"]))
        self.assertFalse(view["composition_authorized"])
        self.assertFalse(view["sqlite_mutation_authorized"])

    def test_ties_order_invariance_and_legacy_non_japanese(self):
        a = V["search"]("生えている", ROWS, STATES, legacy())
        b = V["search"]("生えている", list(reversed(ROWS)), STATES, legacy())
        self.assertEqual(a, b)
        view = V["search"]("blanu", ROWS, STATES, list(reversed(legacy())))
        self.assertEqual([V["key"](x["row"]) for x in view["candidates"]],
                         list(reversed(legacy())))
        self.assertFalse(view["candidate_scan_complete"])

    def test_invalid_unselected_and_duplicate(self):
        for query in ("", "   ", "\x00", "x" * 257):
            with self.assertRaises(ValueError):
                V["search"](query, ROWS, STATES)
        for rows in (ROWS + [ROWS[0]], [dict(ROWS[0], source_id="unselected")],
                     [dict(ROWS[0], source_id="approved")], [dict(ROWS[0], gloss="")]):
            with self.assertRaises(ValueError):
                V["search"]("木", rows, STATES)
        with self.assertRaises(ValueError):
            V["search"]("木", ROWS, STATES, [("unselected", "x")])

    def test_selection_cannot_mutate_or_cross_view(self):
        view = V["search"]("木が生えている", ROWS, STATES)
        pin = V["digest"](view)
        ident = view["candidates"][0]["candidate_id"]
        out = V["select"](view, ident, pin)
        self.assertFalse(out["sqlite_mutation_authorized"])
        self.assertTrue(out["separate_operation_approval_required"])
        with self.assertRaises(ValueError):
            V["select"](V["search"]("猫", ROWS, STATES), ident, pin)
        changed = copy.deepcopy(view)
        changed["candidates"][0]["row"]["gloss"] = "改竄"
        with self.assertRaises(ValueError):
            V["select"](changed, ident, pin)


def native_test(binary, harness, ci):
    def command(session, op, **args):
        return session.dispatch(dict(op=op, **args))

    def reject(session, op, **args):
        before = S["regular_hash"](session.db)
        try:
            command(session, op, **args)
        except (ValueError, KeyError, TypeError, OSError):
            pass
        else:
            raise AssertionError("unexpected success: " + op)
        assert S["regular_hash"](session.db) == before

    with Session(binary, test_harness=harness, ci_test=ci) as s:
        before = s.db_pin
        start = perf_counter()
        first = command(s, "search", query="木が生えている")
        elapsed = (perf_counter() - start) * 1000
        v = first["view"]
        assert words(v)[0] == "tricu", words(v)
        assert v["native_lexical_evidence_verified"]
        assert v["candidates"][0]["provenance"]["manifests"][0] == s.manifests[SOURCE]
        assert v["omitted_rows"] > 0
        selected = command(s, "select", candidate_id=v["candidates"][0]["candidate_id"],
                           view_sha256=first["view_sha256"])
        assert selected["sqlite_mutation_authorized"] is False
        reject(s, "confirm", operation_sha256="0"*64, confirmation="approve")
        start = perf_counter()
        recovered = command(s, "search", query="水生動物")["view"]
        recovery_elapsed = (perf_counter() - start) * 1000
        assert recovered["candidates"][0]["row"]["sense_id"] == "aquatic", recovered["candidates"][0]
        assert recovered["candidates"][0]["legacy_rank"] is None, recovered["candidates"][0]
        assert recovered["new_candidate_count"] > 0 and recovered["omitted_rows"] > 0
        assert recovered["candidates"][0]["provenance"]["manifests"][0] == s.manifests[SOURCE]
        for q, w in (("ネコ", "mlatu"), ("走った", "bajra"), ("歩いている", "cadzu"), ("青色", "blanu")):
            assert words(command(s, "search", query=q)["view"])[0] == w
        reject(s, "search", query="")
        reject(s, "production", db="anything")
        first = command(s, "search", query="木が生えている")
        reject(s, "compose", roots=["melbi", "nanmu"], view_sha256=first["view_sha256"])
        assert s.db_pin == before == S["regular_hash"](s.db)
        print(json.dumps(dict(native_full_census=True, legacy_top20_omission_recovered=True,
                              corpus_rows=recovered["corpus_rows"], legacy_candidate_count=recovered["legacy_candidate_count"],
                              matching_rows=recovered["matching_rows"], omitted_rows=recovered["omitted_rows"],
                              new_candidate_count=recovered["new_candidate_count"],
                              tree_search_and_proof_ms=round(elapsed, 3),
                              recovery_search_and_proof_ms=round(recovery_elapsed, 3), scope="synthetic; not formal latency")))

        if harness is not None:
            def propose():
                out = command(s, "search", query="zzsyntheticunmatched")
                assert out["view"]["matching_rows"] == 0
                return command(s, "compose", roots=["melbi", "nanmu"],
                               view_sha256=out["view_sha256"])

            def prepare():
                out = propose()
                assert any(x["word"] == "melnau" for x in out["generated"]["candidates"])
                return command(s, "prepare-adopt", word="melnau", definition="合成試験専用",
                               sense_id="fixture-new", generated_sha256=out["generated_sha256"])

            def consent(packet):
                pin = packet["operation_sha256"]
                return command(s, "confirm", operation_sha256=pin, confirmation="APPROVE SYNTHETIC " + pin)

            absent = command(s, "search", query="zzsyntheticunmatched")
            reject(s, "compose", roots=["xxxxx", "nanmu"], view_sha256=absent["view_sha256"])
            generated = propose()
            reject(s, "prepare-adopt", word="melyynau", definition="合成試験専用",
                   sense_id="fixture-new", generated_sha256=generated["generated_sha256"])
            pending = prepare()
            assert s.db_pin == before
            reject(s, "confirm", operation_sha256=pending["operation_sha256"], confirmation="APPROVE")
            pending = prepare()
            command(s, "search", query="青色")
            reject(s, "confirm", operation_sha256=pending["operation_sha256"],
                   confirmation="APPROVE SYNTHETIC " + pending["operation_sha256"])
            pending = prepare()
            reject(s, "confirm", operation_sha256="f"*64, confirmation="APPROVE SYNTHETIC " + "f"*64)
            cancelled = prepare()
            command(s, "cancel")
            fresh = prepare()
            assert fresh["operation_sha256"] != cancelled["operation_sha256"]
            reject(s, "confirm", operation_sha256=cancelled["operation_sha256"],
                   confirmation="APPROVE SYNTHETIC " + cancelled["operation_sha256"])
            replaced = prepare()
            fresh = prepare()
            assert fresh["operation_sha256"] != replaced["operation_sha256"]
            reject(s, "confirm", operation_sha256=replaced["operation_sha256"],
                   confirmation="APPROVE SYNTHETIC " + replaced["operation_sha256"])
            foreign = prepare()
            with Session(binary, test_harness=harness, ci_test=ci) as other:
                absent = command(other, "search", query="zzsyntheticunmatched")
                generated = command(other, "compose", roots=["melbi", "nanmu"],
                                    view_sha256=absent["view_sha256"])
                local = command(other, "prepare-adopt", word="melnau",
                                definition="合成試験専用", sense_id="fixture-new",
                                generated_sha256=generated["generated_sha256"])
                assert foreign["operation_sha256"] != local["operation_sha256"]
                reject(other, "confirm", operation_sha256=foreign["operation_sha256"],
                       confirmation="APPROVE SYNTHETIC " + foreign["operation_sha256"])
            adopted = consent(prepare())
            assert adopted["history"][-1]["action"] == "approved"
            assert adopted["actual_user_operation_authorized"] is False
            def choose_approved():
                x = command(s, "search", query="melnau")
                item = x["view"]["candidates"][0]
                assert item["row"]["source_id"] == "approved"
                command(s, "select", candidate_id=item["candidate_id"], view_sha256=x["view_sha256"])
                return item
            assert choose_approved()["row"]["gloss"] == "合成試験専用"
            reject(s, "prepare-edit", revision=0, definition="合成修正")
            choose_approved()
            edit = command(s, "prepare-edit", revision=1, definition="合成修正")
            edited = consent(edit)
            reject(s, "confirm", operation_sha256=edit["operation_sha256"],
                   confirmation="APPROVE SYNTHETIC " + edit["operation_sha256"])
            assert edited["history"][-1]["revision"] == 2
            assert choose_approved()["row"]["gloss"] == "合成修正"
            assert words(command(s, "search", query="合成修正")["view"])[0] == "melnau"
            choose_approved()
            revoke = command(s, "prepare-revoke", revision=2)
            revoked = consent(revoke)
            assert [x["action"] for x in revoked["history"]] == ["approved", "edited", "revoked"]
            assert "melnau" not in words(command(s, "search", query="melnau")["view"])
            print("Native managed synthetic lifecycle: compose/decompose, separate consent, edit/revoke/history, stale/tampered/replayed consent rejected")

    # Fault injection only on our disposable synthetic fixture. No caller DB.
    with Session(binary, ci_test=ci) as s:
        s.manifests["unselected"] = dict(s.manifests[SOURCE], source_id="unselected")
        reject(s, "search", query="木")
        del s.manifests["unselected"]
        s.manifests[SOURCE] = dict(s.manifests[SOURCE], revision="tampered")
        reject(s, "search", query="木")
    with Session(binary, ci_test=ci) as s:
        with s.db.open("ab") as f:
            f.write(b"tampered synthetic fixture")
        reject(s, "search", query="木")
    print("Native managed synthetic source/DB tampering and unselected assets rejected")


def cli_test(binary):
    entry = ROOT / "tools/run_product_managed_entry_v13.py"
    p = subprocess.run([sys.executable, "-I", "-B", "-S", str(entry),
                        "native-ja-fixture", "--binary", str(binary)],
                       input='{"op":"search","query":"木が生えている"}\n{"op":"search","query":""}\n'.encode(),
                       capture_output=True, timeout=60, cwd=ROOT)
    assert p.returncode == 0 and not p.stderr, p.stderr
    lines = [json.loads(x) for x in p.stdout.splitlines()]
    assert lines[0]["status"] == "ready"
    assert words(lines[1]["view"])[0] == "tricu"
    assert lines[2]["status"] == "REJECTED"
    p = subprocess.run([sys.executable, "-I", "-B", "-S", str(entry), "production"],
                       capture_output=True, timeout=10, cwd=ROOT)
    assert p.returncode == 2 and json.loads(p.stdout)["production_authorized"] is False
    print("Managed v13 subprocess: actual native lexical search, empty/production rejection PASS")


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--binary", type=Path)
    p.add_argument("--fixture-harness", type=Path)
    a = p.parse_args()
    if a.fixture_harness and not a.binary:
        p.error("binary required")
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(RankTests))
    if not result.wasSuccessful():
        return 1
    if a.binary:
        native_test(a.binary, a.fixture_harness, ci=a.fixture_harness is not None)
        if not a.fixture_harness:
            cli_test(a.binary.resolve(strict=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

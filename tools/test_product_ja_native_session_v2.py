"""Public synthetic regression: actual Rust decision, native fixture in CI."""
import argparse
import copy
from pathlib import Path
import runpy
import subprocess

ROOT = Path(__file__).resolve().parents[1]
V = runpy.run_path(str(ROOT / "tools/product_ja_native_session_v2.py"))
Session, V1 = V["Session"], V["V1"]
R = runpy.run_path(str(ROOT / "tools/product_ja_search_v2.py"))


def ids(view):
    return [c["candidate_id"] for c in view["candidates"]]


def packet_tests(gate):
    def execute(view, dismissed):
        raw = V["decision_packet"]("1"*64, "2"*64, "3"*64, view, dismissed)
        p = subprocess.run([str(gate)], input=raw, capture_output=True, timeout=10)
        assert not p.stderr
        return p.returncode, p.stdout.decode("ascii").strip()

    def view(query):
        return R["search"](query, V1["fixture"](), V1["STATES"])

    nohit = view("宇宙船")
    assert nohit["matching_rows"] == 0 and execute(nohit, []) == (0, "NO_HITS")
    weak = view("猫")
    assert 0 < weak["matching_rows"] == len(ids(weak)) <= 20
    assert execute(weak, ids(weak)) == (0, "ALL_NONEXACT_DISMISSED")
    for bad in ([], ids(weak)[:-1], ids(weak)*2, ["j2-"+"f"*64]):
        assert execute(weak, bad) == (2, "REJECTED")
    exact = view("青色。")
    assert any(c["evidence"] == "exact_gloss" for c in exact["candidates"])
    assert execute(exact, ids(exact)) == (2, "REJECTED")
    crowded = view("木が生えている")
    assert crowded["omitted_rows"] > 0 and execute(crowded, ids(crowded)) == (2, "REJECTED")
    incomplete = view("unmatched")
    assert execute(incomplete, []) == (2, "REJECTED")
    bad = copy.deepcopy(weak)
    bad["omitted_rows"] += 1
    try:
        execute(bad, ids(bad))
    except ValueError:
        pass
    else:
        raise AssertionError("bad census accepted")
    print("Actual Rust wire gate: no-hit, full nonexact, partial/duplicate/unknown, exact, truncated, incomplete, inconsistent census PASS")


def native_tests(binary, harness, gate):
    def command(s, op, **args):
        return s.dispatch(dict(op=op, **args))

    def reject(s, op, **args):
        before = V1["regular_hash"](s.db)
        try:
            command(s, op, **args)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            pass
        else:
            raise AssertionError("unexpected success: " + op)
        assert before == V1["regular_hash"](s.db)

    def search(s, query="猫"):
        return command(s, "search", query=query)

    def request(v, dismissed=None):
        return dict(roots=["melbi", "nanmu"], view_sha256=v["view_sha256"],
                    review_token=v["review_token"], dismissed_ids=ids(v["view"]) if dismissed is None else dismissed)

    def propose(s):
        v = search(s)
        assert 0 < v["view"]["matching_rows"] == len(ids(v["view"])) <= 20
        assert all(c["evidence"] not in ("exact_word", "exact_gloss", "normalized_exact") for c in v["view"]["candidates"])
        out = command(s, "compose-reviewed", **request(v))
        assert out["generated"]["review_decision"] == "ALL_NONEXACT_DISMISSED"
        assert out["approval_status"] == "unapproved" and not out["production_authorized"]
        return out

    def prepare(s):
        out = propose(s)
        assert any(x["word"] == "melnau" for x in out["generated"]["candidates"])
        op = command(s, "prepare-adopt", word="melnau", definition="合成試験専用",
                     sense_id="fixture-reviewed", generated_sha256=out["generated_sha256"])
        assert op["operation"]["payload"]["reviewed_generation_sha256"] == out["generated_sha256"]
        assert op["operation"]["payload"]["native_operation_snapshot_sha256"] == s.view["native_operation_snapshot_sha256"]
        return op

    def consent(s, op):
        pin = op["operation_sha256"]
        return command(s, "confirm", operation_sha256=pin, confirmation="APPROVE SYNTHETIC " + pin)

    kwargs = dict(test_harness=harness, review_gate=gate, ci_test=True)
    with Session(binary, **kwargs) as s:
        before = s.db_pin
        first = search(s)
        assert first["view"]["candidates"][0]["row"]["word"] == "mlatu"
        reject(s, "compose", roots=["melbi", "nanmu"], view_sha256=first["view_sha256"])
        for bad in ([], ["j2-"+"f"*64]):
            reject(s, "compose-reviewed", **request(search(s), bad))
        v = search(s)
        reject(s, "compose-reviewed", **request(v, ids(v["view"])*2))
        for q in ("青色。", "木が生えている", "zzsyntheticunmatched"):
            reject(s, "compose-reviewed", **request(search(s, q)))
        old = search(s)
        fresh = search(s)
        assert old["view_sha256"] == fresh["view_sha256"] and old["review_token"] != fresh["review_token"]
        reject(s, "compose-reviewed", **request(old))
        v = search(s)
        command(s, "select", candidate_id=ids(v["view"])[0], view_sha256=v["view_sha256"])
        reject(s, "compose-reviewed", **request(v))
        v = search(s)
        command(s, "cancel")
        reject(s, "compose-reviewed", **request(v))
        with Session(binary, **kwargs) as other:
            search(other)
            reject(other, "compose-reviewed", **request(search(s)))
        absent = search(s, "宇宙船")
        assert absent["view"]["matching_rows"] == 0
        out = command(s, "compose-reviewed", **request(absent))
        assert out["generated"]["review_decision"] == "NO_HITS"
        v = search(s)
        bad = request(v); bad["roots"] = ["xxxxx", "nanmu"]
        reject(s, "compose-reviewed", **bad)
        # Independently exercise the native bridge's omission and exact-row checks.
        v = search(s)
        rows = [item["row"] for item in v["view"]["candidates"]]
        try:
            s._morph("compose-reviewed-multi", s.db, s.g, s.rf, "猫",
                     s._canonical(rows).decode(), "0" * 64, "melbi", "nanmu")
        except ValueError:
            pass
        else:
            raise AssertionError("stale native snapshot accepted")
        for rows in ([], [dict(v["view"]["candidates"][0]["row"], gloss="改竄")]):
            try:
                s._morph("compose-reviewed-multi", s.db, s.g, s.rf, "猫", s._canonical(rows).decode(),
                         v["view"]["native_operation_snapshot_sha256"], "melbi", "nanmu")
            except ValueError:
                pass
            else:
                raise AssertionError("native row omission/tamper accepted")
        for q in ("青色。", "水生動物", "木が生えている"):
            v = search(s, q)
            rows = [item["row"] for item in v["view"]["candidates"]]
            try:
                s._morph("compose-reviewed-multi", s.db, s.g, s.rf, q,
                         s._canonical(rows).decode(), v["view"]["native_operation_snapshot_sha256"], "melbi", "nanmu")
            except ValueError:
                pass
            else:
                raise AssertionError("native exact/truncated census accepted")
        assert s.db_pin == before == V1["regular_hash"](s.db)
        old = prepare(s)
        command(s, "cancel")
        fresh = prepare(s)
        assert old["operation_sha256"] != fresh["operation_sha256"]
        reject(s, "confirm", operation_sha256=old["operation_sha256"], confirmation="APPROVE SYNTHETIC " + old["operation_sha256"])
        op = prepare(s)
        reject(s, "confirm", operation_sha256=op["operation_sha256"], confirmation="APPROVE")
        adopted = consent(s, prepare(s))
        assert [r["action"] for r in adopted["history"]] == ["approved"]
        assert not adopted["actual_user_operation_authorized"]
        # Even after all unrelated lexical matches were dismissed, an
        # existing generated word cannot be offered as a new word.
        v = search(s)
        rows = [item["row"] for item in v["view"]["candidates"]]
        collision = s._morph("compose-reviewed-multi", s.db, s.g, s.rf, "猫",
                             s._canonical(rows).decode(), v["view"]["native_operation_snapshot_sha256"], "melbi", "nanmu")
        assert all(c["word"] != "melnau" for c in collision["candidates"])

        def choose():
            v = search(s, "melnau")
            c = v["view"]["candidates"][0]
            assert c["row"]["source_id"] == "approved" and c["row"]["word"] == "melnau"
            command(s, "select", candidate_id=c["candidate_id"], view_sha256=v["view_sha256"])
            return c

        assert choose()["row"]["gloss"] == "合成試験専用"
        edit = command(s, "prepare-edit", revision=1, definition="合成修正")
        assert consent(s, edit)["history"][-1]["revision"] == 2
        reject(s, "confirm", operation_sha256=edit["operation_sha256"], confirmation="APPROVE SYNTHETIC " + edit["operation_sha256"])
        assert choose()["row"]["gloss"] == "合成修正"
        assert search(s, "合成修正")["view"]["candidates"][0]["row"]["word"] == "melnau"
        choose()
        revoke = consent(s, command(s, "prepare-revoke", revision=2))
        assert [r["action"] for r in revoke["history"]] == ["approved", "edited", "revoked"]
        assert all(c["row"]["word"] != "melnau" for c in search(s, "melnau")["view"]["candidates"])
    with Session(binary, **kwargs) as s:
        v = search(s)
        with s.db.open("ab") as f:
            f.write(b"synthetic tamper")
        reject(s, "compose-reviewed", **request(v))
    print("Actual native reviewed synthetic lifecycle: lexical rejection, generation/decomposition, separate consent, SQLite adopt/edit/revoke, history, exact re-search PASS")


def local_lexical_preconditions(binary):
    # The existing v1 constructor restricts this to the fixed Windows
    # public-core binary. No test harness, real source or caller DB.
    with V1["Session"](binary) as s:
        before = s.db_pin
        cat = s.dispatch({"op": "search", "query": "猫"})["view"]
        assert 0 < cat["matching_rows"] == len(ids(cat)) <= 20
        assert cat["candidates"][0]["row"]["word"] == "mlatu"
        assert all(c["evidence"] not in ("exact_word", "exact_gloss", "normalized_exact") for c in cat["candidates"])
        assert s._lookup("猫")["candidates"]
        assert s.dispatch({"op": "search", "query": "宇宙船"})["view"]["matching_rows"] == 0
        assert s.dispatch({"op": "search", "query": "木が生えている"})["view"]["omitted_rows"] > 0
        exact = s.dispatch({"op": "search", "query": "青色。"})["view"]
        assert any(c["evidence"] == "exact_gloss" for c in exact["candidates"])
        assert before == s.db_pin == V1["regular_hash"](s.db)
    print("Fixed local native CLI: reviewed-route lexical test preconditions and unchanged disposable DB PASS")


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--review-gate", required=True, type=Path)
    p.add_argument("--binary", type=Path)
    p.add_argument("--fixture-harness", type=Path)
    p.add_argument("--local-public-core", type=Path)
    a = p.parse_args()
    if bool(a.binary) != bool(a.fixture_harness):
        p.error("both native fixture paths required")
    if a.local_public_core and a.binary:
        p.error("local public core and CI fixture are mutually exclusive")
    gate = a.review_gate.resolve(strict=True)
    packet_tests(gate)
    if a.binary:
        native_tests(a.binary, a.fixture_harness, gate)
    elif a.local_public_core:
        local_lexical_preconditions(a.local_public_core)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

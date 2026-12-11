#!/usr/bin/env python3
"""Tests for tools/frozen_lineage.py and tools/verify_live_closure.py (ADR 0006).

Each test builds a throwaway git repository; nothing touches the real repo.
Negative cases: the frozen evidence set must not be modified or deleted, a
frozen workflow must equal the allowlisted transform, the manifest must match
its freeze_ref, and a live source change must update the live closure.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import frozen_lineage as fl  # noqa: E402

WORKFLOW = (
    "name: Example\n"
    "on:\n"
    "  pull_request:\n"
    "permissions:\n"
    "  contents: read\n"
    "jobs:\n"
    "  test:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - uses: actions/checkout@v4\n"
    "      - run: echo historical\n"
    "      - run: echo pin-bound\n"
)


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def head(repo):
    return subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, check=True).stdout.decode().strip()


def write(repo, rel, text):
    p = Path(repo) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf8"))


def tool(repo, script, *args):
    p = subprocess.run([sys.executable, "-I", str(TOOLS / script), "--repo", str(repo), *args], capture_output=True)
    return p.returncode, p.stdout.decode("utf8", "replace")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)
        git(self.repo, "init", "-q", "-b", "main")
        write(self.repo, ".github/workflows/rust.yml", WORKFLOW)
        write(self.repo, ".github/workflows/g0-policy-v2.yml", WORKFLOW.replace("Example", "policy"))
        write(self.repo, "docs/evidence/a.json", '{"a":1}\n')
        write(self.repo, "docs/evidence/product-managed-source-capsule-v1-20261207.json", '{"capsule":1}\n')
        write(self.repo, "tools/native_product_q_source.sha256", "00  src/lib.rs\n")
        write(self.repo, "src/lib.rs", "pub fn a() {}\n")
        write(self.repo, "tests/t.rs", "fn t() {}\n")
        write(self.repo, "Cargo.toml", "[package]\n")
        write(self.repo, "Cargo.lock", "# lock\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "freeze")
        self.freeze = head(self.repo)
        steps = self.repo / "steps.json"
        steps.write_text("[2]")
        rc, out = tool(self.repo, "frozen_lineage.py", "generate", "--freeze-ref", self.freeze,
                       "--frozen-only-steps", str(steps))
        steps.unlink()
        self.assertEqual(rc, 0, out)
        # the originals are retired in the migration commit
        (self.repo / ".github/workflows/rust.yml").unlink()
        (self.repo / ".github/workflows/g0-policy-v2.yml").unlink()
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "mechanism")
        rc, out = tool(self.repo, "verify_live_closure.py", "--update")
        self.assertEqual(rc, 0, out)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "closure")

    def tearDown(self):
        self.tmp.cleanup()

    def commit(self, msg="change"):
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", msg)

    def guard(self):
        return tool(self.repo, "frozen_lineage.py", "guard")


class GuardTests(Base):
    def test_clean_state_passes(self):
        rc, out = self.guard()
        self.assertEqual(rc, 0, out)

    def test_modified_evidence_fails(self):
        write(self.repo, "docs/evidence/a.json", '{"a":2}\n')
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("frozen file modified: docs/evidence/a.json", out)

    def test_deleted_evidence_fails(self):
        (self.repo / "docs/evidence/a.json").unlink()
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("frozen file deleted", out)

    def test_modified_q_manifest_fails(self):
        write(self.repo, "tools/native_product_q_source.sha256", "11  src/lib.rs\n")
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("native_product_q_source", out)

    def test_new_evidence_file_is_allowed(self):
        write(self.repo, "docs/evidence/new-versioned.json", "{}\n")
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 0, out)

    def test_source_change_does_not_trip_guard(self):
        write(self.repo, "src/lib.rs", "pub fn changed() {}\n")
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 0, out)

    def test_frozen_workflow_edit_fails(self):
        p = self.repo / ".github/workflows/frozen-rust.yml"
        p.write_bytes(p.read_bytes().replace(b"echo historical", b"echo weakened"))
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("frozen-rust.yml", out)

    def test_removed_frozen_workflow_fails(self):
        (self.repo / ".github/workflows/frozen-rust.yml").unlink()
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("derived file missing", out)

    def test_live_workflow_is_generated_from_the_classification(self):
        live = (self.repo / ".github/workflows/live.yml").read_text()
        self.assertIn("echo historical", live)
        self.assertNotIn("pin-bound", live)
        self.assertIn("verify_live_closure.py", live)
        self.assertIn("  live:\n", live)

    def test_live_workflow_may_gain_a_step(self):
        p = self.repo / ".github/workflows/live.yml"
        p.write_bytes(p.read_bytes() + b"      - run: echo new live step\n")
        self.commit()
        self.assertEqual(self.guard()[0], 0)

    def test_live_workflow_without_closure_step_fails(self):
        p = self.repo / ".github/workflows/live.yml"
        p.write_bytes(p.read_bytes().replace(b"verify_live_closure.py", b"true"))
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("closure step", out)

    def test_live_workflow_with_frozen_only_step_fails(self):
        p = self.repo / ".github/workflows/live.yml"
        p.write_bytes(p.read_bytes() + b"      - run: echo pin-bound\n")
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("frozen-only step", out)

    def test_live_workflow_with_continue_on_error_fails(self):
        p = self.repo / ".github/workflows/live.yml"
        p.write_bytes(p.read_bytes().replace(b"      - run: echo historical", b"      - continue-on-error: true\n        run: echo historical"))
        self.commit()
        self.assertEqual(self.guard()[0], 1)

    def _live_edit(self, old, new):
        p = self.repo / ".github/workflows/live.yml"
        raw = p.read_bytes()
        self.assertIn(old, raw)
        p.write_bytes(raw.replace(old, new, 1))
        self.commit()
        return self.guard()

    def test_live_step_level_if_fails(self):
        rc, out = self._live_edit(b"      - run: echo historical", b"      - if: false\n        run: echo historical")
        self.assertEqual(rc, 1)

    def test_live_quoted_if_fails(self):
        rc, out = self._live_edit(b"    runs-on: ubuntu-latest", b"    'if': false\n    runs-on: ubuntu-latest")
        self.assertEqual(rc, 1)

    def test_live_trigger_filter_fails(self):
        rc, out = self._live_edit(b"  pull_request:\n", b"  pull_request:\n    paths: ['x']\n")
        self.assertEqual(rc, 1)
        self.assertIn("filters", out)

    def test_frozen_only_step_with_whitespace_or_comment_change_fails(self):
        p = self.repo / ".github/workflows/live.yml"
        p.write_bytes(p.read_bytes() + b"      - run: echo pin-bound   # sneaky\n")
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("frozen-only step", out)

    def test_reanchoring_freeze_ref_against_base_fails(self):
        base = head(self.repo)
        write(self.repo, "docs/evidence/a.json", '{"a":2}\n')
        write(self.repo, ".github/workflows/rust.yml", WORKFLOW)
        write(self.repo, ".github/workflows/g0-policy-v2.yml", WORKFLOW)
        (self.repo / fl.MANIFEST).unlink()
        self.commit("tamper, drop manifest, restore originals")
        steps = self.repo / "steps.json"
        steps.write_text("[2]")
        rc, out = tool(self.repo, "frozen_lineage.py", "generate", "--freeze-ref", head(self.repo), "--frozen-only-steps", str(steps))
        steps.unlink()
        self.assertEqual(rc, 0, out)
        self.commit("re-anchor")
        self.assertEqual(self.guard()[0], 0)
        rc, out = tool(self.repo, "frozen_lineage.py", "guard", "--base", base)
        self.assertEqual(rc, 1)
        self.assertIn("re-anchoring", out)

    def test_coverage_table_edit_fails(self):
        p = self.repo / "docs/FROZEN_LIVE_COVERAGE.md"
        p.write_bytes(p.read_bytes().replace(b"frozen-only", b"live", 1))
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("FROZEN_LIVE_COVERAGE", out)

    def test_reclassifying_a_step_as_live_requires_manifest_and_matches(self):
        doc = json.loads((self.repo / fl.MANIFEST).read_text())
        doc["frozen_only_steps"] = []
        write(self.repo, fl.MANIFEST, json.dumps(doc, indent=1, sort_keys=True) + "\n")
        self.commit()
        self.assertEqual(self.guard()[0], 1)

    def test_manifest_with_other_freeze_ref_fails(self):
        write(self.repo, "docs/evidence/b.json", "{}\n")
        self.commit("later")
        later = head(self.repo)
        doc = json.loads((self.repo / fl.MANIFEST).read_text())
        doc["freeze_ref"] = later
        write(self.repo, fl.MANIFEST, json.dumps(doc, indent=1, sort_keys=True) + "\n")
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)

    def test_unavailable_freeze_ref_fails(self):
        doc = json.loads((self.repo / fl.MANIFEST).read_text())
        doc["freeze_ref"] = "0" * 40
        write(self.repo, fl.MANIFEST, json.dumps(doc, indent=1, sort_keys=True) + "\n")
        self.commit()
        rc, out = self.guard()
        self.assertEqual(rc, 1)
        self.assertIn("not available", out)


class TransformTests(Base):
    def test_only_allowlisted_differences(self):
        original = WORKFLOW.encode()
        got = fl.transform(original, self.freeze).decode()
        self.assertIn(f"ref: {self.freeze}", got)
        self.assertIn("Assert frozen checkout", got)
        self.assertIn("workflow_call", got)
        # the original job body survives byte for byte
        self.assertIn("      - run: echo historical\n", got)
        self.assertNotIn("pull_request", got)

    def test_workflow_without_plain_checkout_is_rejected(self):
        with self.assertRaises(fl.Failure):
            fl.transform(WORKFLOW.replace("actions/checkout@v4", "actions/checkout@v5").encode(), self.freeze)

    def test_workflow_without_jobs_is_rejected(self):
        with self.assertRaises(fl.Failure):
            fl.transform(b"name: x\non:\n  push:\n", self.freeze)

    def test_short_freeze_ref_is_rejected(self):
        with self.assertRaises(fl.Failure):
            fl.build_manifest(self.repo, "abc123", [])

    def test_out_of_range_step_index_is_rejected(self):
        with self.assertRaises(fl.Failure):
            fl.build_manifest(self.repo, self.freeze, [99])


class NeededTests(Base):
    def test_trigger_path_makes_frozen_needed(self):
        base = head(self.repo)
        p = self.repo / "tools/frozen_lineage.py"
        write(self.repo, "tools/frozen_lineage.py", "# touched\n")
        self.commit()
        self.assertEqual(fl.needed(self.repo, base), ["tools/frozen_lineage.py"])

    def test_source_change_does_not_make_frozen_needed(self):
        base = head(self.repo)
        write(self.repo, "src/lib.rs", "pub fn b() {}\n")
        write(self.repo, "docs/README-note.md", "x\n")
        self.commit()
        self.assertEqual(fl.needed(self.repo, base), [])


class ClosureTests(Base):
    def test_clean_closure_passes(self):
        rc, out = tool(self.repo, "verify_live_closure.py")
        self.assertEqual(rc, 0, out)

    def test_source_change_without_closure_update_fails(self):
        write(self.repo, "src/lib.rs", "pub fn changed() {}\n")
        self.commit()
        rc, out = tool(self.repo, "verify_live_closure.py")
        self.assertEqual(rc, 1)
        self.assertIn("src/lib.rs", out)

    def test_new_source_file_without_closure_update_fails(self):
        write(self.repo, "src/new.rs", "pub fn n() {}\n")
        self.commit()
        rc, out = tool(self.repo, "verify_live_closure.py")
        self.assertEqual(rc, 1)
        self.assertIn("src/new.rs", out)

    def test_cargo_lock_change_without_update_fails(self):
        write(self.repo, "Cargo.lock", "# changed\n")
        self.commit()
        rc, out = tool(self.repo, "verify_live_closure.py")
        self.assertEqual(rc, 1)

    def test_source_change_with_closure_update_passes_and_guard_stays_clean(self):
        write(self.repo, "src/lib.rs", "pub fn changed() {}\n")
        self.commit()
        rc, out = tool(self.repo, "verify_live_closure.py", "--update")
        self.assertEqual(rc, 0, out)
        self.commit("update closure")
        self.assertEqual(tool(self.repo, "verify_live_closure.py")[0], 0)
        self.assertEqual(self.guard()[0], 0)

    def test_missing_closure_fails(self):
        (self.repo / "docs/evidence/product-live-closure-v2.json").unlink()
        self.commit()
        rc, out = tool(self.repo, "verify_live_closure.py")
        self.assertEqual(rc, 1)
        self.assertIn("missing", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)

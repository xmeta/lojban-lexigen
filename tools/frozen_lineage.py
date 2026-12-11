#!/usr/bin/env python3
"""ADR 0006 frozen-lineage helpers (standard library and git only).

Commands (all take --repo DIR, default: the repository containing this file):
  generate  --freeze-ref SHA    write docs/evidence/frozen-lineage-v1.json and the
                                frozen workflow files from the objects at SHA
  guard                         fail if the frozen evidence set changed, the manifest
                                no longer matches FREEZE_REF, or a frozen workflow is
                                not the allowlisted transform of its FREEZE_REF original
  needed    --base SHA          print needed=true|false (and write GITHUB_OUTPUT) for a PR

The frozen set is small and chosen by role (ADR 0006 rule 2): the files under
docs/evidence/ at FREEZE_REF plus the Q manifest. Source and tools files are not
frozen; they pin themselves through the live closure (tools/verify_live_closure.py).
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

MANIFEST = "docs/evidence/frozen-lineage-v1.json"
Q_MANIFEST = "tools/native_product_q_source.sha256"
EVIDENCE_PREFIX = "docs/evidence/"
# frozen workflow file -> original workflow path at FREEZE_REF
FROZEN_WORKFLOWS = {
    ".github/workflows/frozen-rust.yml": ".github/workflows/rust.yml",
    # whole workflow frozen: 6 of its steps hash src/Cargo.toml (canary runs 48857328227, 48858284323)
    ".github/workflows/frozen-policy.yml": ".github/workflows/g0-policy-v2.yml",
}
LIVE_WORKFLOW = ".github/workflows/live.yml"
COVERAGE_DOC = "docs/FROZEN_LIVE_COVERAGE.md"
ORIGINAL_RUST = ".github/workflows/rust.yml"
CLOSURE_STEP = (
    "      - name: Live closure matches the checked-out sources\n"
    "        run: python3 -I -B -S tools/verify_live_closure.py\n"
)
# Paths whose change in a PR makes the frozen job necessary (ADR 0006 rule 4).
TRIGGER_PATHS = set(FROZEN_WORKFLOWS) | {
    MANIFEST,
    LIVE_WORKFLOW,
    COVERAGE_DOC,
    "tools/frozen_lineage.py",
    "tools/test_frozen_lineage.py",
    ".github/workflows/gate.yml",
}
# Declared allowlist deviation: the toolchain pin (ADR 0006 rule 3). Empty means
# "record only"; a value makes the frozen job fail when rustc differs.
EXPECTED_RUSTC = ""
SHA40 = re.compile(r"^[0-9a-f]{40}$")


class Failure(Exception):
    pass


def run_git(repo, *args, check=True):
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if check and p.returncode != 0:
        raise Failure(f"git {' '.join(args)} failed: {p.stderr.decode('utf8', 'replace').strip()}")
    return p


def show(repo, ref, path):
    return run_git(repo, "show", f"{ref}:{path}").stdout


def blob_id(repo, ref, path):
    p = run_git(repo, "rev-parse", f"{ref}:{path}", check=False)
    return p.stdout.decode().strip() if p.returncode == 0 else None


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def frozen_paths(repo, freeze_ref):
    out = run_git(repo, "ls-tree", "-r", "--name-only", freeze_ref).stdout.decode("utf8").split("\n")
    paths = sorted(p for p in out if p.startswith(EVIDENCE_PREFIX))
    if blob_id(repo, freeze_ref, Q_MANIFEST) is None:
        raise Failure(f"{Q_MANIFEST} missing at {freeze_ref}")
    return sorted(set(paths) | {Q_MANIFEST})


def build_manifest(repo, freeze_ref, frozen_only):
    if not SHA40.match(freeze_ref):
        raise Failure("freeze ref must be a full 40-hex commit id")
    files = []
    for path in frozen_paths(repo, freeze_ref):
        files.append(
            {
                "path": path,
                "git_blob": blob_id(repo, freeze_ref, path),
                "sha256": sha256(show(repo, freeze_ref, path)),
            }
        )
    workflows = {w: blob_id(repo, freeze_ref, w) for w in sorted(FROZEN_WORKFLOWS.values())}
    steps = split_steps(show(repo, freeze_ref, ORIGINAL_RUST).decode("utf8"))[1]
    for i in frozen_only:
        if not 0 <= i < len(steps):
            raise Failure(f"frozen-only step index out of range: {i}")
    frozen_only = [{"index": i, "sha256": sha256(steps[i].encode("utf8"))} for i in sorted(frozen_only)]
    if None in workflows.values():
        raise Failure("an original workflow is missing at the freeze ref")
    doc = {
        "schema": 1,
        "scope": "frozen evidence set by role (ADR 0006 rule 2); no authority over live code",
        "freeze_ref": freeze_ref,
        "files": files,
        "original_workflows": workflows,
        "frozen_only_steps": frozen_only,
    }
    return (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def split_steps(text):
    """(header, [step blocks]) for the single-job workflow; blocks start at '      - '."""
    text = text.replace("\r\n", "\n")
    marker = "\n    steps:\n"
    head, sep, rest = text.partition(marker)
    if not sep:
        raise Failure("workflow has no steps section")
    blocks, cur = [], None
    for line in rest.split("\n"):
        if line.startswith("      - "):
            cur = [line]
            blocks.append(cur)
        elif cur is not None:
            cur.append(line)
    return head + marker, ["\n".join(b).rstrip("\n") + "\n" for b in blocks]


def build_live(original, frozen_only):
    head, steps = split_steps(original.decode("utf8"))
    drop = {row["index"] for row in frozen_only}
    first = head.split("\n", 1)[0]
    if not first.startswith("name: "):
        raise Failure("workflow must start with a name: line")
    head = "name: live\n" + head.split("\n", 1)[1]
    if "\n  test:\n" not in head:
        raise Failure("expected job id 'test'")
    head = head.replace("\n  test:\n", "\n  live:\n", 1)
    kept = [b for i, b in enumerate(steps) if i not in drop]
    if not kept or not kept[0].startswith("      - uses: actions/checkout@v4"):
        raise Failure("first kept step must be the plain checkout")
    out = head + kept[0] + CLOSURE_STEP + "".join(kept[1:])
    return out.encode("utf8")


def coverage_doc(original, frozen_only, freeze_ref):
    _, steps = split_steps(original.decode("utf8"))
    drop = {row["index"] for row in frozen_only}
    lines = [
        "# Frozen / live step coverage (ADR 0006 step 2)",
        "",
        f"Generated by `tools/frozen_lineage.py generate` from `{ORIGINAL_RUST}` at `{freeze_ref}`. Do not edit by hand;",
        "the guard regenerates it and fails on any difference.",
        "",
        "- **live**: the step is kept in `live.yml` at generation time (pin-insensitive). The guard checks live.yml structure",
        "  (closure step, trigger, no if/continue-on-error, no frozen-only step); it does not pin every live step, so deleting a",
        "  live step is caught by CODEOWNERS and review, not by the guard.",
        "- **frozen-only**: the step failed when `src/`, `tests/`, `Cargo.toml` and `Cargo.lock` were each given a harmless",
        "  one-line change on a canary branch (PR 143, runs 48857328179 and 48858284311), so it binds the historical",
        "  bytes. It runs only in the frozen workflow against `FREEZE_REF`.",
        "",
        f"{len(steps) - len(drop)} live, {len(drop)} frozen-only, {len(steps)} in the original.",
        "",
        "Other workflows: `g0-policy-v2.yml` is frozen as a whole (`frozen-policy.yml`): 6 of its steps failed under the",
        "same perturbation (source Git blob / ledger source pin mismatch on Cargo.toml); it is not split. `g0-manifest-census.yml`",
        "had no failing step and is path-filtered to frozen files; it stays as it is. Frozen-only steps are not re-run on",
        "PR heads that change only src/Cargo; the live closure and the live steps are what gate those PRs.",
        "",
        "| # | class | first line of the step |",
        "|--:|:--|:--|",
    ]
    for i, block in enumerate(steps):
        text = " ".join(x.strip() for x in block.split("\n")[:2]).replace("|", "\\|")
        lines.append(f"| {i} | {'frozen-only' if i in drop else 'live'} | `{text[:110]}` |")
    return ("\n".join(lines) + "\n").encode("utf8")


def transform(original, freeze_ref):
    """The only allowed differences between a frozen workflow and its original:
    name, triggers, checkout ref, a frozen-checkout assertion step (with the
    toolchain record/pin). Everything under `jobs:` is otherwise byte-identical."""
    text = original.decode("utf8").replace("\r\n", "\n")
    head, sep, jobs = text.partition("\njobs:")
    if not sep:
        raise Failure("workflow has no jobs: section")
    first = head.split("\n", 1)[0]
    if not first.startswith("name: "):
        raise Failure("workflow must start with a name: line")
    name = first[len("name: "):].strip()
    new_head = (
        f"name: frozen-lineage (historical evidence, not evidence for this PR head) / {name}\n"
        "on:\n"
        "  workflow_call:\n"
        "  workflow_dispatch:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  schedule:\n"
        "    - cron: '17 3 * * 1'\n"
        "permissions:\n"
        "  contents: read"
    )
    checkout = "      - uses: actions/checkout@v4\n"
    if jobs.count(checkout) < 1:
        raise Failure("workflow has no plain checkout step")
    assertion = (
        checkout
        + "        with:\n"
        + f"          ref: {freeze_ref}\n"
        + "      - name: Assert frozen checkout and record toolchain\n"
        + "        run: |\n"
        + f"          test \"$(git rev-parse HEAD)\" = \"{freeze_ref}\"\n"
        + "          rustc -vV\n"
        + "          cargo -V\n"
    )
    if EXPECTED_RUSTC:
        assertion += f"          test \"$(rustc --version)\" = \"{EXPECTED_RUSTC}\"\n"
    jobs = jobs.replace(checkout, assertion, 1)
    return (new_head + "\njobs:" + jobs).encode("utf8")


def read_head_blob(repo, path):
    p = run_git(repo, "show", f"HEAD:{path}", check=False)
    return p.stdout if p.returncode == 0 else None


def current_freeze_ref(repo):
    raw = read_head_blob(repo, MANIFEST)
    if raw is None:
        raise Failure(f"{MANIFEST} is missing at HEAD")
    return json.loads(raw)["freeze_ref"], raw


def guard(repo, base=None):
    problems = []
    try:
        freeze_ref, committed = current_freeze_ref(repo)
        if not SHA40.match(freeze_ref):
            raise Failure("freeze_ref is not a full commit id")
        if run_git(repo, "cat-file", "-e", f"{freeze_ref}^{{commit}}", check=False).returncode != 0:
            raise Failure(f"freeze ref {freeze_ref} is not available (fetch it first)")
        doc = json.loads(committed)
        recorded = [row["index"] for row in doc["frozen_only_steps"]]
        if build_manifest(repo, freeze_ref, recorded) != committed:
            problems.append("manifest differs from the objects at its freeze_ref")
        for row in doc["files"]:
            got = blob_id(repo, "HEAD", row["path"])
            if got is None:
                problems.append(f"frozen file deleted: {row['path']}")
            elif got != row["git_blob"]:
                problems.append(f"frozen file modified: {row['path']}")
        problems += check_live(repo, freeze_ref, doc["frozen_only_steps"])
        if base:
            old = run_git(repo, "show", f"{base}:{MANIFEST}", check=False)
            if old.returncode == 0 and old.stdout != committed:
                problems.append("manifest differs from the PR base: re-anchoring FREEZE_REF needs an owner-reviewed ADR change")
        for path, want in sorted(derived(repo, freeze_ref, doc["frozen_only_steps"]).items()):
            have = read_head_blob(repo, path)
            if have is None:
                problems.append(f"derived file missing: {path}")
            elif have != want:
                problems.append(f"derived file differs from its regeneration (frozen workflow, live workflow or coverage table): {path}")
    except (Failure, KeyError, ValueError) as error:
        problems.append(str(error))
    return problems


def needed(repo, base):
    changed = run_git(repo, "diff", "--name-only", f"{base}...HEAD").stdout.decode("utf8").split("\n")
    return sorted(set(changed) & TRIGGER_PATHS)


def derived(repo, freeze_ref, frozen_only):
    out = {w: transform(show(repo, freeze_ref, o), freeze_ref) for w, o in FROZEN_WORKFLOWS.items()}
    original = show(repo, freeze_ref, ORIGINAL_RUST)
    out[COVERAGE_DOC] = coverage_doc(original, frozen_only, freeze_ref)
    return out


def write_derived(repo, freeze_ref, frozen_only):
    for path, raw in derived(repo, freeze_ref, frozen_only).items():
        (repo / path).write_bytes(raw)
    original = show(repo, freeze_ref, ORIGINAL_RUST)
    (repo / LIVE_WORKFLOW).write_bytes(build_live(original, frozen_only))


def normalize(block):
    """Whitespace- and comment-insensitive form of a step block, for the frozen-only comparison."""
    out = []
    for line in block.split("\n"):
        line = re.sub(r"\s+#.*$", "", line.rstrip())
        if line.strip() and not line.lstrip().startswith("#"):
            out.append(" ".join(line.split()))
    return "\n".join(out)


def original_step(repo, freeze_ref, index):
    return split_steps(show(repo, freeze_ref, ORIGINAL_RUST).decode("utf8"))[1][index]


def check_live(repo, freeze_ref, frozen_only):
    """live.yml may evolve (new live steps, re-pins) but must keep the closure step,
    the pull_request trigger, the job id `live`, and must not contain a frozen-only step."""
    problems = []
    raw = read_head_blob(repo, LIVE_WORKFLOW)
    if raw is None:
        return [f"live workflow missing: {LIVE_WORKFLOW}"]
    text = raw.decode("utf8").replace("\r\n", "\n")
    if CLOSURE_STEP not in text:
        problems.append("live.yml lost the live closure step")
    if "\n  pull_request:" not in text or "\n  live:\n" not in text:
        problems.append("live.yml must keep the pull_request trigger and job id live")
    if "continue-on-error" in text or re.search(r"(?m)^\s*(-\s+)?['\"]?if['\"]?\s*:", text):
        problems.append("live.yml must not use continue-on-error or any if: condition")
    trigger = text.split("\njobs:", 1)[0]
    after = trigger.split("\n  pull_request:", 1)[-1] if "\n  pull_request:" in trigger else ""
    nested = after.split("\n  push:", 1)[0].split("\npermissions:", 1)[0]
    if nested.strip():
        problems.append("live.yml pull_request trigger must have no filters")
    try:
        _, steps = split_steps(text)
    except Failure as error:
        return problems + [str(error)]
    have = {sha256(normalize(b).encode("utf8")) for b in steps}
    for row in frozen_only:
        if sha256(normalize(original_step(repo, freeze_ref, row["index"])).encode("utf8")) in have:
            problems.append(f"live.yml contains frozen-only step {row['index']}")
    return problems


def cmd_generate(args):
    repo = Path(args.repo)
    frozen_only = json.loads(Path(args.frozen_only_steps).read_text())
    (repo / MANIFEST).write_bytes(build_manifest(repo, args.freeze_ref, frozen_only))
    write_derived(repo, args.freeze_ref, json.loads((repo / MANIFEST).read_text())["frozen_only_steps"])
    print(f"generated {MANIFEST}, frozen workflows, {LIVE_WORKFLOW} and {COVERAGE_DOC} for {args.freeze_ref}")
    return 0


def cmd_guard(args):
    problems = guard(Path(args.repo), args.base)
    for p in problems:
        print(f"GUARD FAIL: {p}")
    if not problems:
        print("guard ok: frozen evidence set unchanged, manifest and frozen workflows match FREEZE_REF")
    return 1 if problems else 0


def cmd_needed(args):
    hits = needed(Path(args.repo), args.base)
    value = "true" if hits else "false"
    print(f"needed={value} ({', '.join(hits) if hits else 'no frozen-lineage path changed'})")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf8") as f:
            f.write(f"needed={value}\n")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]))
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--freeze-ref", required=True)
    g.add_argument("--frozen-only-steps", required=True, help="JSON list of step indices")
    g.set_defaults(fn=cmd_generate)
    gd = sub.add_parser("guard")
    gd.add_argument("--base", default=None, help="PR base commit; the manifest must equal the base's")
    gd.set_defaults(fn=cmd_guard)
    n = sub.add_parser("needed")
    n.add_argument("--base", required=True)
    n.set_defaults(fn=cmd_needed)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except Failure as error:
        print(f"FAIL: {error}")
        return 1


if __name__ == "__main__":
    sys.exit(main())

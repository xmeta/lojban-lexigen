#!/usr/bin/env python3
"""Verify or regenerate the live closure v2 (ADR 0006 rule 5). Standard library and git only.

The closure pins the live production sources by git blob and SHA-256. It is
edited in place together with the sources it lists, so a source change that
does not update the closure fails here. It is not part of the frozen set and
no historical (v1) receipt applies to the bytes it lists.

  verify_live_closure.py            verify HEAD against docs/evidence/product-live-closure-v2.json
  verify_live_closure.py --update   rewrite the closure from HEAD (review the diff)
"""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

CLOSURE = "docs/evidence/product-live-closure-v2.json"
MANIFEST = "docs/evidence/frozen-lineage-v1.json"
CAPSULE = "docs/evidence/product-managed-source-capsule-v1-20261207.json"
SCOPE = "live production source closure v2; no v1 receipt applies to these bytes"
ROOT_FILES = ("Cargo.toml", "Cargo.lock")
TREES = (("src/", ".rs"), ("tests/", ".rs"))


def git(repo, *args):
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if p.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {p.stderr.decode('utf8', 'replace').strip()}")
    return p.stdout


def head_paths(repo):
    names = git(repo, "ls-tree", "-r", "--name-only", "HEAD").decode("utf8").split("\n")
    out = [p for p in names if p in ROOT_FILES or any(p.startswith(d) and p.endswith(e) for d, e in TREES)]
    return sorted(out)


def build(repo):
    files = []
    for path in head_paths(repo):
        raw = git(repo, "show", f"HEAD:{path}")
        files.append(
            {
                "path": path,
                "git_blob": git(repo, "rev-parse", f"HEAD:{path}").decode().strip(),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
            }
        )
    manifest = json.loads(git(repo, "show", f"HEAD:{MANIFEST}"))
    capsule = git(repo, "show", f"HEAD:{CAPSULE}")
    doc = {
        "schema": 1,
        "scope": SCOPE,
        "predecessor": {
            "freeze_ref": manifest["freeze_ref"],
            "v1_capsule_sha256": hashlib.sha256(capsule).hexdigest(),
        },
        "files": files,
    }
    return (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--update", action="store_true")
    args = ap.parse_args(argv)
    repo = Path(args.repo)
    want = build(repo)
    if args.update:
        (repo / CLOSURE).write_bytes(want)
        print(f"wrote {CLOSURE}")
        return 0
    p = subprocess.run(["git", "-C", str(repo), "show", f"HEAD:{CLOSURE}"], capture_output=True)
    if p.returncode != 0:
        print(f"FAIL: {CLOSURE} is missing at HEAD")
        return 1
    if p.stdout != want:
        have = {r["path"]: r for r in json.loads(p.stdout)["files"]}
        now = {r["path"]: r for r in json.loads(want)["files"]}
        for path in sorted(set(have) | set(now)):
            if have.get(path) != now.get(path):
                print(f"FAIL: live closure out of date for {path}")
        if json.loads(p.stdout).get("predecessor") != json.loads(want).get("predecessor"):
            print("FAIL: live closure predecessor differs")
        print("run tools/verify_live_closure.py --update and review the diff")
        return 1
    print(f"live closure ok: {len(json.loads(want)['files'])} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())

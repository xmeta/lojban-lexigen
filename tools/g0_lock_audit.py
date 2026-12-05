#!/usr/bin/env python3
"""Recompute the fixed jbotci static lock/notice inventory, without Cargo or networking."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import tomllib
import unittest

COMMIT = "a331d2de77b4346393243434b4f9cfe40fb16864"
BLOBS = {"Cargo.lock": "f56c905dd07440fd50fb411a4d1e590f556d1d1c",
         "THIRD-PARTY-NOTICES.md": "9ec6bcbbd778793d9daedd64d1d610d9e61acb71"}
LEDGER_BLOB = "72454b0d4792b879a2e38c2565df956b6ed95b51"
SCOPE = ("static Cargo.lock overapproximation (all recorded edges, including "
         "build/dev/optional/target; not resolved runtime SBOM or rights approval)")
ROOTS = {
    "jbotci-jvozba": (98, 83, 15, 71),
    "jbotci-morphology": (76, 66, 10, 55),
    "jbotci-dictionary": (80, 67, 13, 56),
    "jbotci-dictionary-data": (98, 83, 15, 71),
    "jbotci-embeddings": (312, 282, 30, 203),
    "jbotci-f2llm-core": (34, 30, 4, 26),
    "jbotci-f2llm-runtime": (182, 177, 5, 128),
    "jbotci": (434, 399, 35, 313),
}
LIMIT = 2 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_bounded(path):
    with Path(path).open("rb") as handle:
        raw = handle.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "file too large")
    return raw


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def git_blob(raw):
    return hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()


def decode_ledger(raw):
    require(git_blob(raw) == LEDGER_BLOB, "fixed ledger Git blob mismatch")
    return json.loads(raw, object_pairs_hook=unique_object)


def package_id(p):
    return p["name"] + " " + p["version"] + (
        " (" + p["source"] + ")" if p.get("source") else "")


def read_notices(raw):
    text = raw.decode("utf-8")
    begin = "<!-- BEGIN GENERATED CRATE NOTICES -->"
    end = "<!-- END GENERATED CRATE NOTICES -->"
    require(text.count(begin) == text.count(end) == 1, "notice markers")
    appendix = text.split(begin)[1].split(end)[0]
    groups = defaultdict(set)
    license_group = None
    used_by = False
    for line in appendix.splitlines():
        heading = re.fullmatch(r"### .* \(`([^`]+)`\)", line)
        if heading:
            license_group = heading[1]
            used_by = False
        if line == "Used by:":
            require(license_group is not None, "missing notice group")
            used_by = True
        elif line.startswith("```"):
            used_by = False
        elif used_by and line.startswith("- "):
            match = re.fullmatch(r"- \[([^\]]+)\]\([^)]+\)", line)
            require(match is not None, "unparsed notice entry")
            groups[match[1]].add(license_group)
    return groups


def reachable(packages, root_id):
    seen, stack = set(), [root_id]
    while stack:
        item = stack.pop()
        require(item in packages, "missing dependency")
        if item not in seen:
            seen.add(item)
            stack.extend(packages[item]["dependencies"])
    return seen


def root_summary(packages, root_id):
    keys = reachable(packages, root_id)
    registry = [packages[k] for k in keys
                if (packages[k]["source"] or "").startswith("registry+")]
    local = [packages[k] for k in keys if packages[k]["source"] is None]
    return dict(root_id=root_id, count=len(keys), registry=len(registry),
                local=len(local), registry_notice_listed=sum(
                    bool(p["upstream_notice_groups"]) for p in registry))


def derive(lock, notices):
    require(git_blob(lock) == BLOBS["Cargo.lock"], "lock Git blob mismatch")
    require(git_blob(notices) == BLOBS["THIRD-PARTY-NOTICES.md"],
            "notices Git blob mismatch")
    data = tomllib.loads(lock.decode("utf-8"))
    require(data["version"] == 4, "lock format")
    original = data["package"]
    raw = {package_id(p): p for p in original}
    require(len(raw) == len(original) == 878, "lock package census")
    lookup = defaultdict(set)
    for key, p in raw.items():
        for alias in {p["name"], p["name"] + " " + p["version"], key}:
            lookup[alias].add(key)

    def resolve(alias):
        matches = lookup[alias]
        require(len(matches) == 1, "missing or ambiguous dependency")
        return next(iter(matches))

    groups = read_notices(notices)
    require(len(groups) == 635, "notice census")
    packages = {}
    for key, p in raw.items():
        packages[key] = dict(id=key, name=p["name"], version=p["version"],
                             source=p.get("source"), declared_checksum=p.get("checksum"),
                             dependencies=sorted(resolve(d) for d in p.get("dependencies", [])),
                             upstream_notice_groups=sorted(groups.get(
                                 p["name"] + " " + p["version"], ())),
                             actual_archive_verified=False, rights_status="unconfirmed")
    roots = {root: root_summary(packages, resolve(root)) for root in ROOTS}
    union = set().union(*(reachable(packages, r["root_id"]) for r in roots.values()))
    return dict(schema=1, scope=SCOPE, source_commit=COMMIT, source_blobs=BLOBS,
                lock_package_count=len(raw), notice_package_name_version_count=len(groups),
                union_count=len(union), roots=roots,
                packages=[packages[key] for key in sorted(union)])


def check_ledger(doc):
    require(type(doc["schema"]) is int and doc["schema"] == 1
            and doc["scope"] == SCOPE and doc["source_commit"] == COMMIT
            and doc["source_blobs"] == BLOBS, "ledger identity")
    require(doc["lock_package_count"] == 878
            and doc["notice_package_name_version_count"] == 635
            and doc["union_count"] == 434, "ledger census")
    require(set(doc["roots"]) == set(ROOTS), "root set")
    packages = {p["id"]: p for p in doc["packages"]}
    require(len(packages) == len(doc["packages"]) == 434, "package census")
    for key, p in packages.items():
        require(package_id(p) == key and p["actual_archive_verified"] is False
                and p["rights_status"] == "unconfirmed", "identity or rights claim")
        require(p["dependencies"] == sorted(set(p["dependencies"]))
                and set(p["dependencies"]) <= packages.keys(), "dependency list")
        require(p["upstream_notice_groups"] ==
                sorted(set(p["upstream_notice_groups"])), "notice groups")
        if (p["source"] or "").startswith("registry+"):
            require(re.fullmatch(r"[0-9a-f]{64}", p["declared_checksum"] or ""),
                    "registry checksum")
        else:
            require(p["source"] is None and p["declared_checksum"] is None,
                    "unexpected source")
    union = set()
    for root, expected in ROOTS.items():
        root_id = root + " 0.3.0"
        got = root_summary(packages, root_id)
        require(doc["roots"][root] == got, "root summary mismatch")
        require(tuple(got[k] for k in ("count", "registry", "local",
                                      "registry_notice_listed")) == expected,
                "fixed root counts mismatch")
        union.update(reachable(packages, root_id))
    require(union == packages.keys(), "unreachable package")


class Tests(unittest.TestCase):
    def test_git_blob(self):
        self.assertEqual(git_blob(b""), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")

    def test_missing_dependency(self):
        with self.assertRaises(ValueError):
            reachable({"a": {"dependencies": ["b"]}}, "a")

    def test_source_tamper(self):
        with self.assertRaises(ValueError):
            derive(b"", b"")

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            json.loads('{"a":1,"a":2}', object_pairs_hook=unique_object)

    def test_ledger_tamper(self):
        with self.assertRaises(ValueError):
            decode_ledger(b'{"schema":1}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path)
    parser.add_argument("--lock", type=Path)
    parser.add_argument("--notices", type=Path)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        require(not (args.ledger or args.lock or args.notices), "test mode only")
        unittest.main(argv=["g0_lock_audit"], exit=True)
    require(args.ledger and bool(args.lock) == bool(args.notices), "ledger and both or neither sources required")
    doc = decode_ledger(read_bounded(args.ledger))
    check_ledger(doc)
    if args.lock:
        require(doc == derive(read_bounded(args.lock), read_bounded(args.notices)),
                "ledger differs from fixed public sources")
    print(json.dumps(dict(scope=SCOPE, union=434, roots=len(ROOTS),
                          source_recomputed=bool(args.lock),
                          actual_archive_verified=False, rights_verified=False)))


if __name__ == "__main__":
    main()

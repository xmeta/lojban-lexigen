#!/usr/bin/env python3
"""Static manifest declaration census; not cargo resolution, rights or build evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tomllib
import unittest

UPSTREAM = "a331d2de77b4346393243434b4f9cfe40fb16864"
COMPARISON = "dcadafa1155cdef3cd6986cd2093162852c888db"
PINS = {
    "upstream/Cargo.toml": "8ac0fb147510bccbcb6556d6448672fb499ff632",
    "upstream/apps/jbotci/Cargo.toml": "9ac24ed1fe3b2bcf48e8f739c8c32bb2a3be7b91",
    "upstream/crates/jbotci-jvozba/Cargo.toml": "048a4171d3f4d5398ae399edce9398aac7ef9d85",
    "upstream/crates/jbotci-morphology/Cargo.toml": "c519bc74a396139f79670cb25c30ffff1c60feef",
    "upstream/crates/jbotci-dictionary/Cargo.toml": "60bf995123c45451de0ad4c25d0281138a85baf1",
    "upstream/crates/jbotci-dictionary-data/Cargo.toml": "815088d606e5ba765c07aecadec76b6f636c29a2",
    "upstream/crates/jbotci-embeddings/Cargo.toml": "e26cfbc95537546bc5b6371b3dd8f83572ed7459",
    "upstream/crates/jbotci-f2llm-core/Cargo.toml": "a46c9dcdec202629e15b4aba0a9a83861e47dd2c",
    "upstream/crates/jbotci-f2llm-runtime/Cargo.toml": "e816a4147a9f92b212df29d2190126dfb525e173",
    "comparison/Cargo.toml": "4bf15c62c23ea84860e426ceee0dcd840c8962bd",
}
SECTIONS = {"dependencies": "normal", "build-dependencies": "build", "dev-dependencies": "dev"}
LIMIT = 1024 * 1024
LEDGER_SHA256 = "d9ff92d77a0cd692f0d6f5904d3b6020c5d5a82eadc3439656f78a036991737e"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def read_pin(root, name, pin):
    with (root / name).open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    require(len(raw) <= LIMIT and git_blob(raw) == pin, "manifest pin mismatch: " + name)
    return tomllib.loads(raw.decode("utf-8"))


def declarations(doc, workspace):
    rows = []
    for target, table in [(None, doc)] + sorted(doc.get("target", {}).items()):
        for section, kind in SECTIONS.items():
            for name, raw in sorted(table.get(section, {}).items()):
                declaration = {"version": raw} if isinstance(raw, str) else dict(raw)
                inherited = None
                if declaration.get("workspace") is True:
                    require(name in workspace, "missing workspace dependency: " + name)
                    raw_parent = workspace[name]
                    inherited = {"version": raw_parent} if isinstance(raw_parent, str) else dict(raw_parent)
                rows.append({"name": name, "kind": kind, "target": target,
                             "declaration": declaration, "workspace_declaration": inherited})
    return rows


def derive(root):
    docs = {name: read_pin(root, name, pin) for name, pin in PINS.items()}
    workspace = docs["upstream/Cargo.toml"]["workspace"]
    records = {}
    for name, doc in docs.items():
        if name == "upstream/Cargo.toml":
            continue
        package = doc["package"]
        ws = workspace if name.startswith("upstream/") else doc.get("workspace", {})
        package_identity = {k: ws.get("package", {}).get(k) if isinstance(package.get(k), dict)
                            and package[k].get("workspace") is True else package.get(k)
                            for k in ("name", "version", "edition", "rust-version", "license")}
        records[name] = {
            "package": package_identity,
            "features": doc.get("features", {}),
            "direct_declarations": declarations(doc, ws.get("dependencies", {})),
        }
    return {"schema": 1, "scope": "static-direct-manifest-declarations-only",
            "upstream_revision": UPSTREAM, "comparison_revision": COMPARISON,
            "manifest_git_blobs": PINS, "workspace_resolver": workspace.get("resolver"),
            "workspace_patch": docs["upstream/Cargo.toml"].get("patch", {}),
            "records": records, "runtime_closure_verified": False,
            "archive_rights_verified": False, "build_verified": False,
            "formal_g0_accepted": False}


def encoded(doc):
    return (json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def unique_object(pairs):
    doc = {}
    for key, value in pairs:
        require(key not in doc, "duplicate JSON key")
        doc[key] = value
    return doc


def validate(doc):
    require(doc["scope"] == "static-direct-manifest-declarations-only" and type(doc["schema"]) is int
            and doc["schema"] == 1, "scope/schema")
    require(doc["upstream_revision"] == UPSTREAM and doc["comparison_revision"] == COMPARISON
            and doc["manifest_git_blobs"] == PINS, "source pins")
    require(set(doc["records"]) == set(PINS) - {"upstream/Cargo.toml"}, "manifest census")
    for flag in ("runtime_closure_verified", "archive_rights_verified", "build_verified", "formal_g0_accepted"):
        require(doc[flag] is False, "unsupported admission")
    for record in doc["records"].values():
        seen = set()
        for row in record["direct_declarations"]:
            key = (row["name"], row["kind"], row["target"])
            require(key not in seen and row["kind"] in SECTIONS.values(), "duplicate/invalid declaration")
            require((row["declaration"].get("workspace") is True) ==
                    (row["workspace_declaration"] is not None), "workspace binding")
            seen.add(key)
    cli = doc["records"]["upstream/apps/jbotci/Cargo.toml"]
    require(any(r["name"] == "jbotci-embeddings" and r["kind"] == "normal"
                and r["target"] is None and "native-llama" in r["declaration"].get("features", [])
                for r in cli["direct_declarations"]), "CLI native dependency")
    jvozba = doc["records"]["upstream/crates/jbotci-jvozba/Cargo.toml"]
    require({r["kind"] for r in jvozba["direct_declarations"] if r["name"] == "jbotci-dictionary-data"}
            == {"dev"}, "jvozba dictionary-data scope")


class Tests(unittest.TestCase):
    def test_declarations_preserve_target_kind_and_inheritance(self):
        doc = {"dependencies": {"a": {"workspace": True, "features": ["x"]}},
               "dev-dependencies": {"a": "2"}, "target": {"cfg(unix)": {
                   "build-dependencies": {"b": {"version": "1", "optional": True}}}}}
        rows = declarations(doc, {"a": {"version": "1", "default-features": False}})
        self.assertEqual([(r["name"], r["kind"], r["target"]) for r in rows],
                         [("a", "normal", None), ("a", "dev", None), ("b", "build", "cfg(unix)")])
        self.assertEqual(rows[0]["workspace_declaration"]["default-features"], False)
        self.assertEqual(rows[0]["declaration"]["features"], ["x"])
        self.assertTrue(rows[2]["declaration"]["optional"])

    def test_missing_inheritance_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing workspace dependency"):
            declarations({"dependencies": {"a": {"workspace": True}}}, {})

    def test_duplicate_json_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"a":1,"a":2}', object_pairs_hook=unique_object)

    def test_blob_is_byte_sensitive(self):
        self.assertEqual(git_blob(b"hello\n"), "ce013625030ba8dba906f756967f9e9ca394464a")
        self.assertNotEqual(git_blob(b"hello\n"), git_blob(b"hello\r\n"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--self-test", action="store_true")
    modes.add_argument("--derive", action="store_true")
    modes.add_argument("--ledger", type=Path)
    parser.add_argument("--sources", type=Path, help="directory containing exactly pinned public manifest paths")
    args = parser.parse_args()
    if args.self_test:
        require(args.sources is None, "self-test uses synthetic inputs")
        unittest.main(argv=[sys.argv[0]])
    elif args.derive:
        require(args.sources is not None, "explicit public source directory required")
        doc = derive(args.sources)
        validate(doc)
        sys.stdout.buffer.write(encoded(doc))
    else:
        with args.ledger.open("rb") as stream:
            raw = stream.read(LIMIT + 1)
        require(len(raw) <= LIMIT, "ledger too large")
        require(hashlib.sha256(raw).hexdigest() == LEDGER_SHA256, "ledger pin mismatch")
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        validate(doc)
        if args.sources is not None:
            require(raw == encoded(derive(args.sources)), "ledger differs from pinned source declarations")
        print("Static manifest ledger validated; source reproduction: " +
              ("verified" if args.sources else "not run"))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError) as error:
        print("audit rejected:", type(error).__name__, file=sys.stderr)
        sys.exit(2)

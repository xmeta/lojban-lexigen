#!/usr/bin/env python3
"""Reproduce a bounded Python AST import inventory from exact public source pins.

This tool reads only three pinned Python source files and one pinned Git tree
evidence document. It does not install/import the inspected modules, resolve
packages, build, download, access payloads, or claim a runtime closure/SBOM.
"""
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent.parent
MAIN = "e3570bf2991884792cea2e0818e702121c6193b7"
TREE_SHA = "0e023ec10b521805838957179a24d9f02b72f4f5"
TREE_PATH = "docs/evidence/g0-python-manifest-tree-20261206.json"
TREE_SHA256 = "0e0e373767efb6808f67eeb347414978f71be00c0b8b873cadfd83a3c183e07a"
TREE_BLOB = "c0393ef53fb475acc9b90ba596bc23a1e1dc46ec"
OUTPUT_PATH = "docs/evidence/g0-python-import-inventory-20261206.json"

SOURCE_PINS = {
    "tools/bekko_reference.py": (
        "f2384a27b275efda22cda94be0992b6c4882cdfa",
        "8b75aec7c32e9a0ea66aa672708f6bcf6b0e773a1b7690efb7765379c492b081", 14389),
    "tools/local_semantic.py": (
        "ca02d72960266b93b66e19ab04487259b1b3d87d",
        "3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1", 55029),
    "tools/sqlite_vectors.py": (
        "0bda9f86692695c64268f93eff9d04e7e10127e8",
        "49b00bff56ba93b79c55c9bb71ab16ecb19078637d52c2ba0165f8fe42e836c8", 23491),
}
STDLIB_ROOTS = {
    "argparse", "contextlib", "copy", "fcntl", "hashlib", "importlib", "io",
    "json", "math", "msvcrt", "os", "pathlib", "queue", "re", "shutil",
    "sqlite3", "stat", "struct", "subprocess", "sys", "tempfile", "threading",
    "time", "types", "unittest", "urllib",
}
LOCAL_ROOTS = {"bekko_reference"}
MANIFEST_PATTERNS = [
    "pyproject.toml", "setup.py", "setup.cfg", "requirements*.txt",
    "requirements/*.txt", "requirements/**/*.txt", "constraints*.txt", "uv.lock",
    "Pipfile", "Pipfile.lock", "poetry.lock", "pdm.lock", "environment*.yml",
    "environment*.yaml", "conda*.yml", "conda*.yaml", "conda-lock.yml",
    "pixi.toml", "pixi.lock", "tox.ini", "noxfile.py",
]
EXACT_MANIFEST_BASENAMES = {
    "pyproject.toml", "setup.py", "setup.cfg", "uv.lock", "Pipfile", "Pipfile.lock",
    "poetry.lock", "pdm.lock", "conda-lock.yml", "pixi.toml", "pixi.lock",
    "tox.ini", "noxfile.py",
}
PREFIX_MANIFESTS = ("requirements", "constraints", "environment", "conda")

CONFIGURATION_SOURCES = {
    "fixed_wheel_projection": {
        "git_blob_sha1": "ad47128799ef401dd03431ccbf57529a9d7ee4b2",
        "path": "docs/evidence/g0-fixed-wheel-lock-projection.json",
        "required_missing": ["charset_normalizer", "requests", "urllib3"],
        "requires_dist_edges": [],
        "sha256": "861c570fa84bfe2fd6100f8aeb376472ccc391f963c4df2403c629245484bf48",
        "total_size_bytes": 241117600,
        "wheel_candidates": 35,
    },
    "wheelhouse_admission_config": {
        "allowed_only_including_optional_hf_xet": True,
        "git_blob_sha1": "69b39e31e65558a5af7dfb240648673681584811",
        "path": "tools/native_runtime_wheelhouse.py",
        "required_roots": 24,
        "sha256": "33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e",
    },
}
PROFILES = {
    "bekko_embedding": {
        "direct_runtime_roots": ["numpy", "onnxruntime", "psutil", "tokenizers"],
        "onnxruntime_in_fixed_35_candidate_lock": False,
        "selected_by_default": False,
        "selected_transitive_closure": None,
    },
    "lexical_only_default": {
        "embedding_model": None,
        "external_runtime_roots_from_these_sources": [],
        "generation_model": None,
        "selected_by_default": True,
        "sqlite_module": "stdlib sqlite3; linked SQLite implementation remains unknown",
    },
    "qwen_generation": {
        "direct_runtime_roots": ["psutil", "torch", "transformers"],
        "optional_download_accelerator_not_directly_imported": "hf_xet",
        "optional_format_roots": ["lmformatenforcer"],
        "prepare_only_roots": ["huggingface_hub"],
        "selected_by_default": False,
        "selected_transitive_closure": None,
        "wheelhouse_indirect_or_transitive_roots_not_directly_imported_here": ["safetensors", "tokenizers"],
    },
}
BOUNDARIES = {
    "candidate_wheels_are_not_selected_dependencies": True,
    "import_inventory_is_not_requires_dist": True,
    "native_linkage": "unknown",
    "no_build_or_download": True,
    "no_install_or_runtime_import_executed": True,
    "no_model_inference": True,
    "rights_authorized": False,
    "sbom_verified": False,
    "selected_runtime_closure": "unknown",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("non-finite JSON constant: " + value)


def parse_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=reject_constant)


def git_blob_sha1(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def is_manifest_path(path):
    base = path.rsplit("/", 1)[-1]
    if base in EXACT_MANIFEST_BASENAMES:
        return True
    if any(base.startswith(prefix) and base.endswith((".txt", ".yml", ".yaml"))
           for prefix in PREFIX_MANIFESTS):
        return True
    parts = path.split("/")
    return any(part == "requirements" and index < len(parts) - 1
               and "/".join(parts[index + 1:]).endswith(".txt")
               for index, part in enumerate(parts))


def manifest_matches(entries):
    return sorted(entry["path"] for entry in entries
                  if entry["type"] == "blob" and is_manifest_path(entry["path"] or ""))


def reconstruct_git_tree(entries):
    by_path = {entry["path"]: entry for entry in entries}
    require(len(by_path) == len(entries), "duplicate Git tree path")

    def build(prefix=""):
        marker = prefix + "/" if prefix else ""
        children = {}
        for path, entry in by_path.items():
            if not path.startswith(marker):
                continue
            remainder = path[len(marker):]
            if not remainder:
                continue
            name, separator, _ = remainder.partition("/")
            if separator:
                child_path = marker + name
                child = by_path.get(child_path)
                require(child is not None and child["type"] == "tree",
                        "missing explicit Git tree node: " + child_path)
                children[name] = (True, child)
            else:
                children[name] = (False, entry)
        sortable = []
        for name, (is_tree, entry) in children.items():
            if is_tree:
                object_sha = build(marker + name)
                require(object_sha == entry["sha"], "Git subtree SHA mismatch: " + marker + name)
                mode = "40000"
            else:
                object_sha = entry["sha"]
                mode = entry["mode"]
            name_bytes = name.encode("utf-8")
            sort_key = name_bytes + (b"/" if is_tree else b"")
            raw_entry = mode.encode("ascii") + b" " + name_bytes + b"\0" + bytes.fromhex(object_sha)
            sortable.append((sort_key, raw_entry))
        body = b"".join(raw for _, raw in sorted(sortable, key=lambda item: item[0]))
        return hashlib.sha1(b"tree " + str(len(body)).encode("ascii") + b"\0" + body).hexdigest()

    return build()


def load_tree(root=ROOT):
    path = root / TREE_PATH
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == TREE_SHA256
            and git_blob_sha1(raw) == TREE_BLOB,
            "fixed Git tree evidence file pin mismatch")
    tree = parse_json(raw)
    entries = tree["entries"]
    require(tree["schema_version"] == 1 and tree["source_commit"] == MAIN
            and tree["tree_sha"] == TREE_SHA and tree["source"] == "GitHub Git Trees API recursive=true"
            and tree["truncated"] is False and tree["entry_count"] == 229
            and tree["blob_count"] == 221 and len(entries) == 229,
            "fixed Git tree evidence census")
    require([e["path"] for e in entries] == sorted(e["path"] for e in entries),
            "Git tree entries must be path-sorted")
    for entry in entries:
        require(set(entry) in ({"path", "mode", "type", "sha"}, {"path", "mode", "type", "sha", "size"})
                and isinstance(entry["path"], str) and entry["path"]
                and entry["type"] in {"blob", "tree", "commit"}
                and isinstance(entry["mode"], str)
                and len(entry["sha"]) == 40 and all(c in "0123456789abcdef" for c in entry["sha"]),
                "malformed Git tree entry")
        require((entry["type"] == "blob") == ("size" in entry), "Git tree entry size/type mismatch")
    require(sum(e["type"] == "blob" for e in entries) == 221,
            "Git tree blob count mismatch")
    reconstructed = reconstruct_git_tree(entries)
    require(reconstructed == TREE_SHA, "Git tree entries do not reconstruct the pinned root tree SHA")
    matches = manifest_matches(entries)
    require(tree["patterns_checked"] == MANIFEST_PATTERNS
            and tree["matched_manifest_paths"] == matches == [],
            "Python packaging manifest census mismatch")
    return tree, hashlib.sha256(raw).hexdigest(), git_blob_sha1(raw), reconstructed


class ImportCollector(ast.NodeVisitor):
    def __init__(self):
        self.scopes = ["module"]
        self.rows = []
        self.dynamic = []

    def visit_FunctionDef(self, node):
        self.scopes.append(node.name)
        self.generic_visit(node)
        self.scopes.pop()

    def visit_AsyncFunctionDef(self, node):
        self.scopes.append(node.name)
        self.generic_visit(node)
        self.scopes.pop()

    def visit_ClassDef(self, node):
        self.scopes.append(node.name)
        self.generic_visit(node)
        self.scopes.pop()

    def _add(self, line, module):
        root = module.lstrip(".").split(".")[0]
        category = "stdlib" if root in STDLIB_ROOTS else (
            "local_module" if root in LOCAL_ROOTS else "third_party")
        self.rows.append({"category": category, "line": line, "module": module,
                          "root": root, "scope": ".".join(self.scopes)})

    def visit_Import(self, node):
        for alias in node.names:
            self._add(node.lineno, alias.name)

    def visit_ImportFrom(self, node):
        module = "." * node.level + (node.module or "")
        for _ in node.names:
            self._add(node.lineno, module)

    def visit_Call(self, node):
        func = node.func
        if isinstance(func, ast.Name) and func.id == "__import__":
            self.dynamic.append({"line": node.lineno, "call": "__import__"})
        elif isinstance(func, ast.Attribute) and func.attr == "import_module":
            self.dynamic.append({"line": node.lineno, "call": "*.import_module"})
        self.generic_visit(node)


def analyze_source(path, raw, expected):
    blob = git_blob_sha1(raw)
    sha = hashlib.sha256(raw).hexdigest()
    require((blob, sha, len(raw)) == expected, "pinned Python source identity mismatch: " + path)
    tree = ast.parse(raw.decode("utf-8"), filename=path)
    collector = ImportCollector()
    collector.visit(tree)
    rows = sorted(collector.rows, key=lambda row: (row["line"], row["module"], row["scope"]))
    external = sorted({row["root"] for row in rows if row["category"] == "third_party"})
    local = sorted({row["root"] for row in rows if row["category"] == "local_module"})
    return {
        "bytes": len(raw), "dynamic_imports": sorted(collector.dynamic, key=lambda item: (item["line"], item["call"])),
        "external_roots": external, "git_blob_sha1": blob, "imports": rows,
        "local_roots": local, "path": path, "sha256": sha,
    }


def analyze(root=ROOT):
    tree, tree_sha256, tree_blob, reconstructed = load_tree(root)
    source_imports = {}
    source_pins = []
    for path, expected in sorted(SOURCE_PINS.items()):
        raw = (root / path).read_bytes()
        record = analyze_source(path, raw, expected)
        source_imports[path] = record
        source_pins.append({"bytes": len(raw), "git_blob_sha1": record["git_blob_sha1"],
                            "path": path, "sha256": record["sha256"]})
    census = {
        "packaging_manifests_found": manifest_matches(tree["entries"]),
        "patterns_checked": list(MANIFEST_PATTERNS),
        "result": "No matching Python packaging/dependency manifest path was found in the complete pinned public repository tree (229 entries; 221 blobs; recursive response not truncated).",
        "tree_blob_count": tree["blob_count"], "tree_commit": MAIN,
        "tree_entry_count": tree["entry_count"], "tree_sha": tree["tree_sha"],
        "tree_source": tree["source"], "tree_truncated": tree["truncated"],
        "tree_reconstructed_sha": reconstructed,
        "tree_evidence": {"path": TREE_PATH, "sha256": tree_sha256, "git_blob_sha1": tree_blob},
    }
    return {
        "boundaries": copy.deepcopy(BOUNDARIES),
        "configuration_sources": copy.deepcopy(CONFIGURATION_SOURCES),
        "profiles": copy.deepcopy(PROFILES),
        "repository_manifest_census": census,
        "schema_version": 1,
        "scope": "AST import-root inventory only; not a Python package dependency graph, resolved closure, build, link, runtime or SBOM",
        "source_commit": MAIN, "source_imports": source_imports, "source_pins": source_pins,
    }


class Tests(unittest.TestCase):
    def test_exact_pinned_ast_inventory(self):
        result = analyze()
        self.assertEqual([len(result["source_imports"][p]["imports"]) for p in sorted(SOURCE_PINS)], [20, 40, 27])
        self.assertEqual(result["repository_manifest_census"]["packaging_manifests_found"], [])
        self.assertEqual(result["repository_manifest_census"]["tree_reconstructed_sha"], TREE_SHA)
        self.assertEqual(result["source_imports"]["tools/bekko_reference.py"]["external_roots"],
                         ["numpy", "onnxruntime", "psutil", "tokenizers"])

    def test_tree_root_reconstructs(self):
        tree, _, _, reconstructed = load_tree()
        self.assertEqual(reconstructed, tree["tree_sha"])

    def test_tree_mutation_changes_reconstructed_root(self):
        tree, _, _, _ = load_tree()
        changed = copy.deepcopy(tree["entries"])
        changed[0]["sha"] = "0" * 40
        with self.assertRaises(ValueError):
            require(reconstruct_git_tree(changed) == TREE_SHA, "tree mutation")

    def test_manifest_match_is_not_silently_ignored(self):
        entries = [{"path": "nested/pyproject.toml", "type": "blob"}]
        self.assertEqual(manifest_matches(entries), ["nested/pyproject.toml"])

    def test_source_digest_mutation_rejected(self):
        path = "tools/bekko_reference.py"
        raw = (ROOT / path).read_bytes() + b"\n"
        with self.assertRaisesRegex(ValueError, "source identity"):
            analyze_source(path, raw, SOURCE_PINS[path])

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            parse_json(b'{"tree_sha":"a","tree_sha":"b"}')

    def test_nonfinite_json_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-finite JSON"):
            parse_json(b'{"budget":NaN}')

    def test_evidence_matches_reproducible_analysis(self):
        expected = parse_json((ROOT / OUTPUT_PATH).read_bytes())
        self.assertEqual(analyze(), expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--check-evidence", action="store_true")
    parser.add_argument("--write-evidence", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=["self-test"])
    else:
        result = analyze()
        output = ROOT / OUTPUT_PATH
        if args.write_evidence:
            output.write_text(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                              encoding="utf-8", newline="\n")
            print(json.dumps({"written": OUTPUT_PATH, "source_files": len(result["source_imports"]),
                              "import_rows": sum(len(s["imports"]) for s in result["source_imports"].values()),
                              "manifest_matches": len(result["repository_manifest_census"]["packaging_manifests_found"])},
                             sort_keys=True))
        elif args.check_evidence:
            expected = parse_json(output.read_bytes())
            require(result == expected, "committed Python import inventory differs from pinned sources/tree")
            print(json.dumps({"evidence_matches_pinned_sources": True,
                              "source_files": len(result["source_imports"]),
                              "import_rows": sum(len(s["imports"]) for s in result["source_imports"].values()),
                              "manifest_matches": len(result["repository_manifest_census"]["packaging_manifests_found"])},
                             sort_keys=True))
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))

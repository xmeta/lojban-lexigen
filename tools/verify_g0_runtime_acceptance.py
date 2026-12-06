#!/usr/bin/env python3
"""Fail-closed checks for public runtime, dependency, rights and performance evidence.

This validates JSON evidence only. It never opens wheel/model/dictionary payloads,
builds code, downloads dependencies, or treats static analysis as an SBOM.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
MAIN = "e3570bf2991884792cea2e0818e702121c6193b7"
LOCK = "22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab"
RAM = 6120513720
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")

FILES = {
    "rights": "docs/evidence/g0-source-rights-supplement-20261206.json",
    "graph": "docs/evidence/g0-selected-dependency-graph-20261206.json",
    "runtime": "docs/evidence/g0-runtime-configuration-20261206.json",
    "performance": "docs/evidence/g0-performance-acceptance-contract-20261206.json",
    "resources": "docs/evidence/g0-runtime-resource-snapshot-20261206T005209Z.json",
    "residual": "docs/evidence/g0-residual-gates-20261206.json",
    "wheel_ledger": "docs/evidence/g0-wheel-source-rights.json",
    "hf_linkage_delta": "docs/evidence/g0-hf-torch-source-linkage-delta-20261206.json",
    "python_import_inventory": "docs/evidence/g0-python-import-inventory-20261206.json",
    "manifest_tree": "docs/evidence/g0-python-manifest-tree-20261206.json",
}

# Canonical LF UTF-8 SHA-256 pins of the fixed evidence documents and
# the source protocol used to interpret them. These are content pins, not
# independent authentication of the original publishers or legal grants.
EXPECTED_SHA256 = {
    "rights": "db5c4755f4e791353ecb9c8f3dc6bb572096e209c18d13ca6dd74897e5f0eccf",
    "graph": "1f7743e6b55b511ac7abb1087d8a45aab4d3ca3adfbeb52de7dae81500240beb",
    "runtime": "7adb3dc9c5882d1d4283b10d824313b2cb484e79bc561a548643672d7f0c75c8",
    "performance": "023a68d87164e8ccfba0e6d602e7797d9dcf1eed551f122847102b61b9995474",
    "resources": "d31ec3fab70e7f6d742d62acbcbc747f17038e5b07817dc443c0592f3d74f8f6",
    "residual": "76d912649fb09b2234d9b97a0940d211c5c8996aa22e568c019b615d2aca5902",
    "wheel_ledger": "a838da2f235e71b4026cbbf1d4ee1f72ab0a9a1dac6b14df82a84f9459f8bad0",
    "hf_linkage_delta": "b622bc6c73c13480c9caa3774ab5ea732eb69c102ef731d0fe66ca150c028382",
    "python_import_inventory": "6b97103765bd9eb2e3e2d3e82d00ef9cd21ca79cd648e1dd35153a265c6035fe",
    "manifest_tree": "0e0e373767efb6808f67eeb347414978f71be00c0b8b873cadfd83a3c183e07a",
    "protocol": "17d2cd2ba10c8f6571d26e37f94d97598bce95a3a3a070cde05859d32f45b50e",
}

EXPECTED_CANONICAL_SHA256 = {
    "rights": "233eb8f4d0d8e9d40ce579b718f18607091d47955f826c8bd26494ed2cbecc88",
    "graph": "09bf660add2872e112839238be3b7e6552da9ba94ff3b4d7fb0f3ef3f66f2ec6",
    "runtime": "67e2b8cb1b5d46aaedda3da062817d436378b8b6a50a7942ffb15ade9632a4cb",
    "performance": "06c6919ee9bf230045d0901639619c3480fa90357e48f398dcf364b9dfea7e53",
    "resources": "b2f14c193eecae339f16d74ff4cc4fddd5ada6e36d66fa9bfbef75098d9bbb13",
    "residual": "6891905d56b2b3cf17d73c2486e2c55199ecf1b31badffa8915310103f2c4907",
    "wheel_ledger": "6b62212c188be26ad9df1b238ccb96460f89b1821b816f5efa435e89e436b164",
    "hf_linkage_delta": "97be68a71d3bc211a1fabe75a892c9b56a3364087ba7be6544df164f589b146c",
    "python_import_inventory": "fdf103bc293d7a0c8e9e58fa3875f5da84bd112d289709698fb3e0a6ec204a67",
    "manifest_tree": "464fd10f562842c6b8f0e696c9b7dc0abdeeb8f7496431581438b667d851055f",
}

EXTRA_RESIDUAL_REFS = {
    "torch_native_vendor_pins": ("docs/evidence/g0-torch-native-vendor-pins-20261206.json", "5d9fd50da7701c7908b810b19c8a972a4c482310bb0a235476dd3300fc746e70", "6f19555ac19ab047739bee7bd650044e25536911"),
    "model_artifact_metadata": ("docs/evidence/g0-model-artifact-metadata-20261206.json", "eb5a5ff5c605eab2f6366578b582ca3ae7ff6233b7b7fe0531772d849d0bfaee", "dbcbe1f45497cdb7a51d19a4c371434e6aaf407c"),
    "pyyaml_libyaml_source_pins": ("docs/evidence/g0-pyyaml-libyaml-source-pins-20261206.json", "c0d3362a9c19dee27718f95cce2791efb65c5c37c5890cc1bcf0b46db3b9fb7a", "bd9c8e243a3d01c8fd79ec371411a908631382c1"),
    "host_resource_observation": ("docs/evidence/g0-host-resource-observation-20261206T081509Z.json", "26ca90c11fc78c9e3452c296e0dd81bd8ca23617929cd5876fcc096d24acc759", "27b638fd22eb7e0a2d5d53dda7a8cdb3a07dddc7"),
}

EXPECTED_RUNTIME_SOURCE_PINS = {
    "Cargo.toml": ("4bf15c62c23ea84860e426ceee0dcd840c8962bd", "eebe4900a43915fd6d9bc393d5e2549eea89928db54fc38b21e532c2da4dbc61"),
    "Cargo.lock": ("c1ddd32565162b2d52720429fbcf7e47bf6c24e2", "07be4169a10fbdd164830f199e17913786130b7800a7626ca08e9b5bc6c42dde"),
    "tools/local_semantic.py": ("ca02d72960266b93b66e19ab04487259b1b3d87d", "3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1"),
    "tools/bekko_reference.py": ("f2384a27b275efda22cda94be0992b6c4882cdfa", "8b75aec7c32e9a0ea66aa672708f6bcf6b0e773a1b7690efb7765379c492b081"),
    "tools/sqlite_vectors.py": ("0bda9f86692695c64268f93eff9d04e7e10127e8", "49b00bff56ba93b79c55c9bb71ab16ecb19078637d52c2ba0165f8fe42e836c8"),
    "src/model_retrieval.rs": ("d6eceea2271bb82307130c70d90fafb59e600d47", "161ded6d9bf95c73649c84c0ec0489207283891e572cad3a46be68743ae7c0dd"),
    "src/store.rs": ("30c27039c2b355726fb66e9bc4e9cd1e65d55d15", "da12afd6f1787939b396929c0efd426a5a75557e857ce8d7034eae33d7ef1270"),
    "src/main.rs": ("ccb712890825dc85cee9052e051d326dad41300d", "56b4ba887090a1dbd170e27d67382f9385bfcac2b97bfbd1ed55e227bf2b82e0"),
    "tools/normalize_llg.py": ("5f899939a066962ac2631a55672692098382e0b3", "8378f12d48332d42ee8bdda69c6ad811f1454a6c1d066cea68b4d2a0d1d057aa"),
    "tools/normalize_community.py": ("aa739904298e1674a34881b75bc1b76236a2e19e", "17578d1717f0c3aca739a1a2ac987549dacfa4988c0a7e952fc0f5521222ce0f"),
    "docs/SOURCES.md": ("31f0736658a02ee37e4a35f0f3892f9555ad038c", "2b61650fb901159f299dab41a7397cea3ed2c3225f029625bc78e87225151386"),
    "docs/RELEASE_READINESS.md": ("9f948c3009f2ca44a310b0e3ca50c099aba73df6", "9441c89f39237c637c8386d185b04cb8e4a0097c9f9cb0b566f1675cc34304a6"),
    "docs/EVALUATION_PROTOCOL.md": ("ae45e8d7a15e2777f080ec990630d5af355e1236", "17d2cd2ba10c8f6571d26e37f94d97598bce95a3a3a070cde05859d32f45b50e"),
    "docs/adr/0001-private-validation-boundary.md": ("353f644feedece11c0a7bb01af381052a9bd185e", "4e95ec78ddc85552646ed1a233093055e9171a34d5589cf12a633b4bfc803066"),
    "docs/adr/0002-selective-jbotci-reuse.md": ("d7ae609a6526262490a7fed5bcd88aa030eaac17", "c02a57b8d18492984b7feb39e09c3ceb73b1e22e5aa5b20adae70d294caab457"),
    "tools/native_runtime_wheelhouse.py": ("69b39e31e65558a5af7dfb240648673681584811", "33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e"),
    "docs/evidence/g0-fixed-wheel-lock-projection.json": ("ad47128799ef401dd03431ccbf57529a9d7ee4b2", "861c570fa84bfe2fd6100f8aeb376472ccc391f963c4df2403c629245484bf48"),
    "docs/ARCHITECTURE.md": ("cadff1cf391b43ea0f317af8f55d17a7ffb6e2fc", "9d763952b53401a40d016177e7cdd164c81c3d84e0cdc6f01e738f169d882db0"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("non-finite JSON constant: " + value)


def parse_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant)


def git_blob_sha1(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def read_documents(root=ROOT):
    result = {}
    hashes = {}
    canonical_hashes = {}
    blob_hashes = {}
    for key, relative in FILES.items():
        path = root / relative
        raw = path.read_bytes()
        canonical = raw.replace(b"\r\n", b"\n")
        hashes[key] = hashlib.sha256(canonical).hexdigest()
        blob_hashes[key] = git_blob_sha1(raw)
        result[key] = parse_json(canonical)
        normalized = json.dumps(result[key], ensure_ascii=False, sort_keys=True,
                                separators=(",", ":"), allow_nan=False).encode("utf-8")
        canonical_hashes[key] = hashlib.sha256(normalized).hexdigest()
    require(hashes == {k: v for k, v in EXPECTED_SHA256.items() if k != "protocol"},
            "fixed evidence/source SHA-256 pin mismatch")
    result["_sha256"] = hashes
    result["_canonical_sha256"] = canonical_hashes
    result["_git_blob_sha1"] = blob_hashes
    return result


def validate_document_pins(hashes, canonical_hashes, docs):
    require(hashes == {k: v for k, v in EXPECTED_SHA256.items() if k != "protocol"},
            "fixed evidence/source SHA-256 pin mismatch")
    require(canonical_hashes == EXPECTED_CANONICAL_SHA256,
            "fixed canonical evidence SHA-256 pin mismatch")
    for key in FILES:
        normalized = json.dumps(docs[key], ensure_ascii=False, sort_keys=True,
                                separators=(",", ":"), allow_nan=False).encode("utf-8")
        require(hashlib.sha256(normalized).hexdigest() == EXPECTED_CANONICAL_SHA256[key],
                "canonical evidence document mutated or unknown field added: " + key)


def validate_wheel_ledger(d):
    require(d.get("schema_version") == 1 and d.get("lock_sha256") == LOCK,
            "fixed wheel ledger schema/lock")
    require(d["summary"] == {
        "actual_archive_notice_verified": 0,
        "additional_source_file_records_verified": 33,
        "complete_third_party_notice_census": 0,
        "execution_permission": 0,
        "formal_independent_crypto_verified": 0,
        "primary_source_file_verified": 35,
        "redistribution_permission": 0,
    }, "fixed wheel ledger summary")
    require(d["formal_gate_passed"] is False and d["freeze_allowed"] is False
            and d["gold_set_count"] == 0 and len(d["rows"]) == 35,
            "wheel ledger must remain non-admitted")
    identities = set()
    for row in d["rows"]:
        identity = (row["name"], row["version"])
        require(identity not in identities, "duplicate wheel ledger identity")
        identities.add(identity)
        require(HEX64.fullmatch(row["lock_sha256"]) is not None
                and type(row["lock_size_bytes"]) is int and row["lock_size_bytes"] > 0
                and row["actual_archive_notice_verified"] is False
                and row["execution_permission"] is False
                and row["redistribution_permission"] is False
                and row["complete_third_party_notice_census"] is False,
                "wheel ledger row identity/admission")


def validate_rights(d, wheel_ledger):
    require(d.get("schema_version") == 1, "rights schema")
    require(d.get("base_main_commit") == MAIN, "rights base commit")
    baseline = d["baseline"]
    require(baseline["primary_records"] == 35 and baseline["additional_records"] == 33,
            "rights baseline record counts")
    require(baseline["lock_sha256"] == LOCK, "rights lock pin")
    sympy = d["new_public_evidence"]["sympy_authors"]
    require(sympy["revision"] == "16fa855354eb7bcabd3fe10993841e03b1382692"
            and sympy["git_blob_sha1"] == "1062f3bf743c0a37bcde05b1afc1ba5e98a95822"
            and sympy["sha256"] == "82b1038521b0696c63c90b31ed4a0a2c9c4c16871c648b157b07ca44b6f18f8d",
            "SymPy AUTHORS identity")
    cpython = d["new_public_evidence"]["historical_cpython_cnri"]
    grant = cpython["official_final_license"]
    require(grant["persistent_identifier"] == "1895.22/1012"
            and grant["sha256"] == "abc40470f410dbf1c1fced102dcea160d203c21e8d6501e6d83a5dd65b95eff7"
            and grant["source_revision_verified"] is False
            and cpython["git_resolution"]["exact_final_tag_or_branch_resolved"] is False,
            "CPython final grant/source distinction")
    linkage = d["unattested_pypi_source_linkage"]
    rows = linkage["source_rows"]
    require(linkage["count"] == 19 and len(rows) == 19
            and len({(r["name"], r["version"]) for r in rows}) == 19,
            "unattested source row census")
    ledger = {(r["name"], r["version"]): r for r in wheel_ledger["rows"]}
    for row in rows:
        fixed = ledger.get((row["name"], row["version"]))
        require(fixed is not None and row["filename"] == fixed["filename"]
                and row["locked_sha256"] == fixed["lock_sha256"]
                and row["locked_size_bytes"] == fixed["lock_size_bytes"],
                "unattested source row must bind to fixed wheel filename/digest/size")
        require(HEX64.fullmatch(row["locked_sha256"]) is not None
                and HEX40.fullmatch(row["candidate_revision"]) is not None
                and HEX40.fullmatch(row["source_license_blob_sha1"]) is not None
                and isinstance(row["repository"], str) and row["repository"]
                and isinstance(row["source_license_path"], str) and row["source_license_path"]
                and row["actual_build_source_verified"] is False
                and row["actual_archive_notice_verified"] is False
                and row["execution_permission"] is False
                and row["redistribution_permission"] is False
                and row["source_binding_status"] == "public_release_source_candidate_not_build_provenance",
                "unattested source/artifact or rights boundary")
    numpy = d["native_build_boundaries"]["numpy"]
    torch = d["native_build_boundaries"]["torch"]
    require(numpy["openblas_candidate"]["actual_built_dependency_wheel_digest_verified"] is False
            and numpy["openblas_candidate"]["submodule_license_census_verified"] is False
            and numpy["resolved_source_revision_for_artifact_verified"] is False,
            "NumPy native artifact boundary")
    require(torch["external_cpu_index_artifact_source_verified"] is False
            and torch["tracked_bundled_notice"]["actual_generated_list_verified"] is False,
            "Torch native artifact boundary")
    admission = d["unchanged_admission"]
    require(admission == {
        "actual_archive_notice_verified": 0,
        "complete_third_party_notice_census": 0,
        "execution_permission": 0,
        "formal_gate_passed": False,
        "formal_independent_crypto_verified": 0,
        "freeze_allowed": False,
        "gold_set_count": 0,
        "redistribution_permission": 0,
        "rights_promotion": False,
    },
            "rights admission must remain zero")


def validate_hf_linkage_delta(d, rights, wheel_ledger):
    require(d.get("schema_version") == 1 and d["parent"] == {
        "path": "docs/evidence/g0-source-rights-supplement-20261206.json",
        "sha256": EXPECTED_SHA256["rights"],
        "git_blob_sha1": "7737e84e2653cd99af8a53fc10c86bd42aa4b520",
    }, "five-package source linkage parent pin")
    expected = {
        "hf_xet": ("1.5.0", "huggingface/xet-core", "6ed5a00c8a087a2ade0667f08928cd8f72e98ada"),
        "huggingface_hub": ("1.14.0", "huggingface/huggingface_hub", "2ea0c839b8d5ea09a73292e755bf529700a734b9"),
        "safetensors": ("0.7.0", "safetensors/safetensors", "fa27fa835a466cb50d07696ec20b94f46aed0e31"),
        "tokenizers": ("0.22.2", "huggingface/tokenizers", "f383101a26663708484cac0727792aad74f78234"),
        "torch": ("2.11.0+cpu", "pytorch/pytorch", "70d99e998b4955e0049d13a98d77ae1b14db1f45"),
    }
    rows = {r["name"]: r for r in d["rows"]}
    require(set(rows) == set(expected) and len(d["rows"]) == 5,
            "five-package source linkage row census")
    rights_rows = {r["name"]: r for r in rights["unattested_pypi_source_linkage"]["source_rows"]}
    ledger_rows = {(r["name"], r["version"]): r for r in wheel_ledger["rows"]}
    for name, row in rows.items():
        version, repository, revision = expected[name]
        require(row["version"] == version and row["repository"] == repository
                and row["candidate_revision"] == revision
                and HEX40.fullmatch(row["candidate_revision"]) is not None,
                "fixed upstream source revision: " + name)
        license_pin = row["root_license"]
        require(HEX40.fullmatch(license_pin["git_blob_sha1"]) is not None
                and type(license_pin["bytes"]) is int and license_pin["bytes"] > 0,
                "root license source pin: " + name)
        for pin in row["additional_source_pins"]:
            require(HEX40.fullmatch(pin["git_blob_sha1"]) is not None
                    and type(pin["bytes"]) is int and pin["bytes"] > 0,
                    "additional source blob pin: " + name)
        for flag in ("actual_build_source_verified", "actual_archive_notice_verified",
                     "complete_third_party_notice_census", "execution_permission",
                     "redistribution_permission"):
            require(row[flag] is False, "source linkage cannot promote rights/build: " + name)
        if name != "torch":
            meta = row["artifact_metadata"]
            fixed = rights_rows[name]
            ledger = ledger_rows[(name, version)]
            require(meta["exact_lock_metadata_match"] is True
                    and meta["filename"] == fixed["filename"] == ledger["filename"]
                    and meta["sha256"] == fixed["locked_sha256"] == ledger["lock_sha256"]
                    and meta["bytes"] == fixed["locked_size_bytes"] == ledger["lock_size_bytes"],
                    "PyPI artifact metadata must match fixed lock/rights ledger: " + name)
            require(fixed["candidate_revision"] == revision,
                    "upstream source candidate revision cross-link: " + name)
        else:
            parent_torch = rights["native_build_boundaries"]["torch"]
            meta = row["artifact_metadata"]
            miniz = {p["path"]: p for p in row["additional_source_pins"]}.get("third_party/miniz-3.0.2/LICENSE")
            require(meta["exact_lock_metadata_match"] is None
                    and meta["filename"] == parent_torch["filename"]
                    and meta["sha256"] == parent_torch["locked_sha256"]
                    and parent_torch["source_tree"] == "0d76530f7677c77a95e99ffd1d479ec0a09f0ea7"
                    and miniz is not None
                    and miniz["git_blob_sha1"] == parent_torch["retained_miniz"]["git_blob_sha1"],
                    "Torch external CPU index evidence boundary")
    require(d["unchanged_admission"] == {
        "formal_gate_passed": False, "rights_promotion": False, "freeze_allowed": False,
        "gold_set_count": 0, "actual_archive_notice_verified": 0,
        "execution_permission": 0, "redistribution_permission": 0,
    }, "five-package source linkage admission boundary")


PYTHON_MANIFEST_PATTERNS = [
    "pyproject.toml", "setup.py", "setup.cfg", "requirements*.txt",
    "requirements/*.txt", "requirements/**/*.txt", "constraints*.txt", "uv.lock",
    "Pipfile", "Pipfile.lock", "poetry.lock", "pdm.lock", "environment*.yml",
    "environment*.yaml", "conda*.yml", "conda*.yaml", "conda-lock.yml",
    "pixi.toml", "pixi.lock", "tox.ini", "noxfile.py",
]
PYTHON_MANIFEST_EXACT = {
    "pyproject.toml", "setup.py", "setup.cfg", "uv.lock", "Pipfile", "Pipfile.lock",
    "poetry.lock", "pdm.lock", "conda-lock.yml", "pixi.toml", "pixi.lock",
    "tox.ini", "noxfile.py",
}


def python_manifest_matches(entries):
    matches = []
    for entry in entries:
        if entry["type"] != "blob":
            continue
        path = entry["path"]
        base = path.rsplit("/", 1)[-1]
        if base in PYTHON_MANIFEST_EXACT or (
            base.startswith(("requirements", "constraints", "environment", "conda"))
            and base.endswith((".txt", ".yml", ".yaml"))
        ):
            matches.append(path)
            continue
        parts = path.split("/")
        if any(part == "requirements" and index < len(parts) - 1
               and "/".join(parts[index + 1:]).endswith(".txt")
               for index, part in enumerate(parts)):
            matches.append(path)
    return sorted(matches)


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


def validate_manifest_tree(d):
    expected_tree = "0e023ec10b521805838957179a24d9f02b72f4f5"
    entries = d["entries"]
    require(d.get("schema_version") == 1 and d["source_commit"] == MAIN
            and d["tree_sha"] == expected_tree
            and d["source"] == "GitHub Git Trees API recursive=true"
            and d["truncated"] is False and d["entry_count"] == 229
            and d["blob_count"] == 221 and len(entries) == 229,
            "fixed Python manifest Git tree census")
    require([entry["path"] for entry in entries] == sorted(entry["path"] for entry in entries),
            "Python manifest Git tree path ordering")
    for entry in entries:
        require(set(entry) in ({"path", "mode", "type", "sha"}, {"path", "mode", "type", "sha", "size"})
                and isinstance(entry["path"], str) and entry["path"]
                and entry["type"] in {"blob", "tree", "commit"}
                and isinstance(entry["mode"], str)
                and HEX40.fullmatch(entry["sha"]) is not None
                and ((entry["type"] == "blob") == ("size" in entry)),
                "malformed Python manifest Git tree entry")
    require(sum(entry["type"] == "blob" for entry in entries) == 221,
            "Python manifest Git tree blob count")
    reconstructed = reconstruct_git_tree(entries)
    require(reconstructed == expected_tree, "Python manifest Git tree root reconstruction")
    matches = python_manifest_matches(entries)
    require(d["patterns_checked"] == PYTHON_MANIFEST_PATTERNS
            and d["matched_manifest_paths"] == matches == [],
            "Python packaging manifest census")
    return reconstructed


def validate_python_import_inventory(d, tree, docs):
    require(d.get("schema_version") == 1 and d.get("source_commit") == MAIN
            and d["scope"] == "AST import-root inventory only; not a Python package dependency graph, resolved closure, build, link, runtime or SBOM",
            "Python import inventory source/scope")
    expected_pins = {
        "tools/local_semantic.py": ("ca02d72960266b93b66e19ab04487259b1b3d87d", "3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1", 55029),
        "tools/bekko_reference.py": ("f2384a27b275efda22cda94be0992b6c4882cdfa", "8b75aec7c32e9a0ea66aa672708f6bcf6b0e773a1b7690efb7765379c492b081", 14389),
        "tools/sqlite_vectors.py": ("0bda9f86692695c64268f93eff9d04e7e10127e8", "49b00bff56ba93b79c55c9bb71ab16ecb19078637d52c2ba0165f8fe42e836c8", 23491),
    }
    actual_pins = {p["path"]: (p["git_blob_sha1"], p["sha256"], p["bytes"]) for p in d["source_pins"]}
    require(actual_pins == expected_pins, "Python import source pins replaced")
    census = d["repository_manifest_census"]
    tree_sha = validate_manifest_tree(tree)
    require(census["tree_commit"] == MAIN
            and census["tree_sha"] == tree_sha
            and census["tree_source"] == "GitHub Git Trees API recursive=true"
            and census["tree_entry_count"] == 229 and census["tree_blob_count"] == 221
            and census["tree_reconstructed_sha"] == tree_sha
            and census["tree_truncated"] is False
            and census["packaging_manifests_found"] == []
            and census["patterns_checked"] == [
                "pyproject.toml", "setup.py", "setup.cfg", "requirements*.txt",
                "requirements/*.txt", "requirements/**/*.txt", "constraints*.txt", "uv.lock",
                "Pipfile", "Pipfile.lock", "poetry.lock", "pdm.lock", "environment*.yml",
                "environment*.yaml", "conda*.yml", "conda*.yaml", "conda-lock.yml",
                "pixi.toml", "pixi.lock", "tox.ini", "noxfile.py",
            ] and census["tree_evidence"] == {
                "path": FILES["manifest_tree"],
                "sha256": docs["_sha256"]["manifest_tree"],
                "git_blob_sha1": docs["_git_blob_sha1"]["manifest_tree"],
            }, "Python packaging manifest census")
    config = d["configuration_sources"]
    require(config["wheelhouse_admission_config"] == {
        "path": "tools/native_runtime_wheelhouse.py",
        "git_blob_sha1": "69b39e31e65558a5af7dfb240648673681584811",
        "sha256": "33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e",
        "required_roots": 24, "allowed_only_including_optional_hf_xet": True,
    } and config["fixed_wheel_projection"] == {
        "path": "docs/evidence/g0-fixed-wheel-lock-projection.json",
        "git_blob_sha1": "ad47128799ef401dd03431ccbf57529a9d7ee4b2",
        "sha256": "861c570fa84bfe2fd6100f8aeb376472ccc391f963c4df2403c629245484bf48",
        "wheel_candidates": 35, "total_size_bytes": 241117600,
        "requires_dist_edges": [],
        "required_missing": ["charset_normalizer", "requests", "urllib3"],
    }, "Python wheelhouse configuration/projection pins")
    imports = d["source_imports"]
    expected_roots = {
        "tools/local_semantic.py": ({"huggingface_hub", "lmformatenforcer", "psutil", "torch", "transformers"}, {"bekko_reference"}, 40),
        "tools/bekko_reference.py": ({"numpy", "onnxruntime", "psutil", "tokenizers"}, set(), 20),
        "tools/sqlite_vectors.py": ({"numpy", "onnxruntime", "psutil", "tokenizers"}, {"bekko_reference"}, 27),
    }
    require(set(imports) == set(expected_roots), "Python import source census")
    for path, (external, local, count) in expected_roots.items():
        source = imports[path]
        require(source["git_blob_sha1"] == expected_pins[path][0]
                and source["sha256"] == expected_pins[path][1]
                and source["bytes"] == expected_pins[path][2]
                and set(source["external_roots"]) == external
                and set(source["local_roots"]) == local
                and len(source["imports"]) == count
                and source["dynamic_imports"] == [],
                "Python AST import roots/source identity: " + path)
        for item in source["imports"]:
            require(item["category"] in {"stdlib", "local_module", "third_party"}
                    and type(item["line"]) is int and item["line"] > 0
                    and item["root"] and item["module"],
                    "Python AST import edge malformed: " + path)
    require(d["profiles"] == {
        "lexical_only_default": {
            "selected_by_default": True, "generation_model": None, "embedding_model": None,
            "external_runtime_roots_from_these_sources": [],
            "sqlite_module": "stdlib sqlite3; linked SQLite implementation remains unknown",
        },
        "qwen_generation": {
            "selected_by_default": False,
            "direct_runtime_roots": ["psutil", "torch", "transformers"],
            "prepare_only_roots": ["huggingface_hub"],
            "optional_format_roots": ["lmformatenforcer"],
            "wheelhouse_indirect_or_transitive_roots_not_directly_imported_here": ["safetensors", "tokenizers"],
            "optional_download_accelerator_not_directly_imported": "hf_xet",
            "selected_transitive_closure": None,
        },
        "bekko_embedding": {
            "selected_by_default": False,
            "direct_runtime_roots": ["numpy", "onnxruntime", "psutil", "tokenizers"],
            "onnxruntime_in_fixed_35_candidate_lock": False,
            "selected_transitive_closure": None,
        },
    }, "Python selected profile import roots/closure boundary")
    require(d["boundaries"] == {
        "import_inventory_is_not_requires_dist": True,
        "candidate_wheels_are_not_selected_dependencies": True,
        "no_install_or_runtime_import_executed": True,
        "no_build_or_download": True,
        "no_model_inference": True,
        "native_linkage": "unknown",
        "selected_runtime_closure": "unknown",
        "sbom_verified": False,
        "rights_authorized": False,
    }, "Python import inventory cannot promote closure/build/SBOM/rights")


def validate_graph(d):
    require(d.get("schema") == 1 and d.get("source_commit") == MAIN, "dependency graph source")
    require(d["scope"] == "bounded static Rust manifest/lock graph plus Python wheelhouse config and fixed wheel projection; no Python packaging manifest or Requires-Dist edges available",
            "dependency graph scope")
    rust = d["rust"]
    require(len(rust["direct"]) == 4 and len(rust["nodes"]) == 49
            and rust["edge_count"] == 75 and rust["reachable_count"] == 49,
            "Rust lock graph census")
    require(rust["sqlite"]["bundled_feature_requested"] is True
            and rust["resolved_features"] == "unknown"
            and rust["target_selection"] == "unknown"
            and rust["runtime_link_graph"] == "unknown",
            "Rust target/features/link boundary")
    py = d["python"]
    require(py["candidate_count"] == 35
            and set(py["required_missing"]) == {"charset_normalizer", "requests", "urllib3"}
            and py["candidate_edges"] == []
            and py["selected_runtime_closure"] is None
            and py["native_linkage"] == "unknown",
            "Python candidate/closure boundary")
    require(d["actual_selected_dependency_closure_verified"] is False
            and d["actual_build_verified"] is False
            and d["actual_runtime_verified"] is False
            and d["actual_sbom_verified"] is False
            and d["rights_authorized"] is False
            and d["formal_g0_accepted"] is False,
            "static graph cannot promote build/runtime/SBOM/rights")
    pins = d["source_pins"]
    require(len(pins) == 5 and len({p["path"] for p in pins}) == 5,
            "dependency source pin census")
    expected = {
        "Cargo.lock": ("c1ddd32565162b2d52720429fbcf7e47bf6c24e2", "07be4169a10fbdd164830f199e17913786130b7800a7626ca08e9b5bc6c42dde", 11144),
        "Cargo.toml": ("4bf15c62c23ea84860e426ceee0dcd840c8962bd", "eebe4900a43915fd6d9bc393d5e2549eea89928db54fc38b21e532c2da4dbc61", 230),
        "docs/ARCHITECTURE.md": ("cadff1cf391b43ea0f317af8f55d17a7ffb6e2fc", "9d763952b53401a40d016177e7cdd164c81c3d84e0cdc6f01e738f169d882db0", 10496),
        "docs/evidence/g0-fixed-wheel-lock-projection.json": ("ad47128799ef401dd03431ccbf57529a9d7ee4b2", "861c570fa84bfe2fd6100f8aeb376472ccc391f963c4df2403c629245484bf48", 10586),
        "tools/native_runtime_wheelhouse.py": ("69b39e31e65558a5af7dfb240648673681584811", "33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e", 12002),
    }
    actual = {p["path"]: (p["git_blob_sha1"], p["sha256"], p["bytes"]) for p in pins}
    require(actual == expected, "dependency source pins replaced or inconsistent")
    require(rust["direct"] == [
        {"locked": "rusqlite@0.32.1", "name": "rusqlite", "requested": {"features": ["bundled"], "version": "0.32"}},
        {"locked": "serde@1.0.229", "name": "serde", "requested": {"features": ["derive"], "version": "1"}},
        {"locked": "serde_json@1.0.154", "name": "serde_json", "requested": "1"},
        {"locked": "sha2@0.10.9", "name": "sha2", "requested": "0.10"},
    ], "Rust direct dependency/feature roots")
    require(py["historical_admission_required"] == [
        "certifi", "charset_normalizer", "filelock", "fsspec", "huggingface_hub", "idna",
        "jinja2", "markupsafe", "mpmath", "networkx", "numpy", "packaging", "psutil",
        "pyyaml", "regex", "requests", "safetensors", "sympy", "tokenizers", "torch",
        "tqdm", "transformers", "typing_extensions", "urllib3"
    ] and len(py["required_present"]) == 21,
        "Python wheelhouse config roots")
    require(py["manifest_discovery"] == {
        "tree_commit": MAIN, "tree_sha": "0e023ec10b521805838957179a24d9f02b72f4f5",
        "tree_source": "GitHub Git Trees API recursive=true", "tree_entry_count": 229,
        "tree_blob_count": 221, "tree_truncated": False,
        "packaging_manifests_found": [],
        "patterns_checked": ["pyproject.toml", "setup.py", "setup.cfg", "requirements*.txt",
            "requirements/*.txt", "requirements/**/*.txt", "constraints*.txt", "uv.lock", "Pipfile", "Pipfile.lock",
            "poetry.lock", "pdm.lock", "environment*.yml", "environment*.yaml", "conda*.yml", "conda*.yaml",
            "conda-lock.yml", "pixi.toml", "pixi.lock", "tox.ini", "noxfile.py"],
        "tree_evidence": {
            "path": FILES["manifest_tree"],
            "sha256": EXPECTED_SHA256["manifest_tree"],
            "git_blob_sha1": "c0393ef53fb475acc9b90ba596bc23a1e1dc46ec",
        },
        "wheelhouse_config_is_package_manifest": False,
    } and py["import_inventory_evidence"] == {
        "path": FILES["python_import_inventory"],
        "sha256": EXPECTED_SHA256["python_import_inventory"],
        "git_blob_sha1": "9b41a7b2b3fc8259b1f5bc52d79b770be29dd1f7",
    }, "Python manifest absence/import inventory reference")


def validate_runtime(d):
    require(d.get("schema_version") == 1 and d.get("observed_main") == MAIN,
            "runtime config source")
    pins = d["source_pins"]
    require(len(pins) >= 18 and len({p["path"] for p in pins}) == len(pins),
            "runtime source pin census")
    actual_pins = {p["path"]: (p["git_blob_sha1"], p["raw_sha256"]) for p in pins}
    require(actual_pins == EXPECTED_RUNTIME_SOURCE_PINS,
            "runtime source raw/blob pin replaced or inconsistent")
    require(d["dependency_source_linkage"] == {
        "evidence": {
            "path": "docs/evidence/g0-hf-torch-source-linkage-delta-20261206.json",
            "sha256": EXPECTED_SHA256["hf_linkage_delta"],
            "git_blob_sha1": "2a95e866959ebded0ba71b2c937eeefaf2eedbd5",
        },
        "qwen_generation": {
            "runtime_roots": ["torch", "transformers", "safetensors", "tokenizers"],
            "prepare_only": ["huggingface_hub"],
            "optional_transfer_accelerator": ["hf_xet"],
            "source_candidate_revisions_pinned": ["torch", "safetensors", "tokenizers", "huggingface_hub", "hf_xet"],
            "actual_selected_transitive_closure": None,
        },
        "bekko_embedding": {
            "runtime_roots": ["onnxruntime", "numpy", "tokenizers", "psutil"],
            "onnxruntime_in_fixed_35_wheel_lock": False,
            "actual_selected_transitive_closure": None,
        },
        "interpretation": "Pinned upstream source candidates and PyPI/index metadata improve source linkage only; they do not prove the build checkout/run, artifact inclusion, selected target closure, runtime linkage, archive notices, execution permission or redistribution permission.",
    }, "runtime dependency source-linkage boundary")
    project = d["project_license"]
    require(project["root_license_file_http_status"] == 404
            and project["cargo_publish"] is False
            and project["cargo_license_field"] is None
            and project["owner_approved_project_license"] is False
            and project["copyright_notice_inventory_complete"] is False
            and project["distribution_or_publication_authorized"] is False,
            "project license must remain unresolved")
    selection = d["runtime_selection"]
    require(selection["formal_v0_1_profile_selected"] is False
            and "no single release candidate arm is frozen" in selection["release_profile_status"],
            "formal v0.1 model/profile must remain unselected")
    default = selection["default_profile"]
    require(default["default_generation_model"] == "none"
            and default["default_embedding_model"] is None
            and default["network_during_run"] is False,
            "runtime default selection")
    qwen = selection["qwen_generation"]
    require(qwen["runtime"] == {
        "device": "cpu", "dtype": "float32", "quantization": "none; FP32 inference path",
        "threads": 4, "seed": 20261204,
        "offline_environment": ["HF_HUB_OFFLINE=1", "TRANSFORMERS_OFFLINE=1"],
        "local_files_only": True, "trust_remote_code": False,
        "explicit_prepare_is_network_operation": True,
    }, "Qwen runtime settings")
    require(qwen["artifact_classification"] == {
        "weights": "Safetensors model weights; payload not acquired or independently verified",
        "tokenizer": "Separate common tokenizer.json, tokenizer_config.json, vocab.json and merges.txt source pins",
        "embedding_model": "not part of the Qwen generation profile",
        "conversion_artifact": "none identified in the selected runtime path",
        "quantization_artifact": "none; no quantized model is selected by this FP32 path",
        "training_data": "not identified or independently rights-verified by the pinned public runtime source evidence",
    }, "Qwen model/tokenizer/training/quantization boundary")
    models = {m["key"]: m for m in qwen["candidates"]}
    require(set(models) == {"0.6b", "1.7b", "4b"}, "Qwen model census")
    require(models["0.6b"]["revision"] == "c1899de289a04d12100db370d81485cdf75e47ca"
            and models["1.7b"]["revision"] == "70d244cc86ccca08cf5af4e1e306ecf908b1ad5e"
            and models["4b"]["revision"] == "1cfa9a7208912126459214e8b04321603b3df60c",
            "Qwen revisions")
    require(qwen["common_tokenizer_and_license_files"]["LICENSE"]["sha256"]
            == "832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e"
            and models["4b"]["license_source_text_confirmed"] is True,
            "Qwen license source scope")
    require(models["4b"]["model_card"] == {
        "path": "README.md", "bytes": 16857,
        "sha256": "71add1cd091c309b1cb1a6b943f2476eb2b004124b3bd1d32dcd0b24cc1abc47",
        "git_blob_sha1": "2de5ee7eee214bb55ea33ec7505c5838a7adf7f6",
    } and models["4b"]["license_source"] == {
        "path": "LICENSE", "bytes": 11343,
        "sha256": "832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e",
        "git_blob_sha1": "6634c8cc3133b3848ec74b9f275acaaa1ea618ab",
        "declared_license": "Apache-2.0",
    } and models["4b"]["base_model_repository"] == "Qwen/Qwen3-4B-Base"
            and models["4b"]["base_model_relation"] is None,
            "Qwen3-4B model-card/LICENSE/base-model source pins")
    expected_qwen_files = {
        "0.6b": {"config.json": (726, "f5c3703b78ae2a478ae15b247e9f855e0ce2107b"),
                 "model.safetensors": (1503300328, "f47f71177f32bcd101b7573ec9171e6a57f4f4d31148d38e382306f42996874b")},
        "1.7b": {"config.json": (726, "044a86ecf7cb32238f3fae4184e55d354787edec"),
                 "model-00001-of-00002.safetensors": (3441185608, "169ad53ec313c3a34b06c0809216e4fc072cce444a5d4ff2b59690d064130ed5"),
                 "model-00002-of-00002.safetensors": (622329984, "912becff8d60672aa8628ef08c05898d9adf17c2ad4ae3caf99b065622fdeff9"),
                 "model.safetensors.index.json": (25605, "986d7db875b47d21f68530f6baac038f1b297b39")},
        "4b": {"config.json": (726, "e49eccdc32f36da9c09cfa0e737084f9e0105e5e"),
               "model-00001-of-00003.safetensors": (3957900840, "328a91d3122359d5547f9d79521205bc0a46e1f79a792dfe650e99fc2d651223"),
               "model-00002-of-00003.safetensors": (3987450520, "6cd087b316306a68c562436b5492edbcf6e16c6dba3a1308279caa5a58e21ca5"),
               "model-00003-of-00003.safetensors": (99630640, "e4bf436957184f4eeb86a80e9db394503f1f56446b2e6b7edeac5b81470f4ca1"),
               "model.safetensors.index.json": (32819, "95c0a0059df040d75dc6c396b174382cf61d2f91")},
    }
    for key, model in models.items():
        files = model["files"]
        observed = {name: (item["bytes"], item.get("sha256", item.get("git_blob_sha1")))
                    for name, item in files.items()}
        require(observed == expected_qwen_files[key], "Qwen model artifact source pins")
        weights = sum(item["bytes"] for name, item in files.items() if name.endswith(".safetensors"))
        expected_ram = 3 * weights + 1536 * 1024 * 1024
        require(model["estimated_required_ram_bytes"] == expected_ram,
                "Qwen RAM estimate must match pinned weight sizes")
    common = qwen["common_tokenizer_and_license_files"]
    require(common["LICENSE"]["bytes"] == 11343
            and common["LICENSE"]["git_blob_sha1"] == "6634c8cc3133b3848ec74b9f275acaaa1ea618ab"
            and common["LICENSE"]["repository"] == "Qwen/Qwen3-4B"
            and common["LICENSE"]["revision"] == "1cfa9a7208912126459214e8b04321603b3df60c"
            and common["LICENSE"]["path"] == "LICENSE"
            and common["generation_config.json"] == {"bytes": 239, "git_blob_sha1": "20a8a9156fc8c3f25295ca067f61fdf120d517c5"}
            and common["merges.txt"] == {"bytes": 1671853, "git_blob_sha1": "31349551d90c7606f325fe0f11bbb8bd5fa0d7c7"}
            and common["tokenizer.json"] == {"bytes": 11422654, "sha256": "aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4"}
            and common["tokenizer_config.json"] == {"bytes": 9732, "git_blob_sha1": "417d038a63fa3de29cfde265caedae14d1a58d92"}
            and common["vocab.json"] == {"bytes": 2776833, "git_blob_sha1": "4783fe10ac3adce15ac8f358ef5462739852c569"},
            "Qwen common tokenizer/license file pins")
    require(qwen["qwen_0_6b_required_available_ram_bytes"] == RAM
            and qwen["model_weights_acquired"] is False
            and qwen["tokenizer_payload_acquired"] is False
            and qwen["inference_executed"] is False
            and qwen["execution_authorized"] is False
            and qwen["redistribution_authorized"] is False,
            "Qwen payload/rights boundary")
    bekko = selection["bekko_embedding"]
    require(bekko["runtime"] == {
        "provider": "CPUExecutionProvider", "dimensions": 384, "max_length": 512,
        "batch_size": 1, "intra_op_threads": 2, "inter_op_threads": 1,
        "input_template": "identity (no prefix)",
        "pooling": "attention-mask mean then L2 normalization",
    } and bekko["artifact_classification"] == {
        "model": "ONNX embedding model declared by each pinned model card; actual file not acquired or verified",
        "tokenizer": "separate tokenizer.json declared by the public adapter; actual file not acquired or verified",
        "base_model": "repository-level base-model license chain documented; exact consumed checkpoint and rights remain unresolved",
        "conversion": "ONNX conversion lineage not independently attested",
        "quantization": "ONNX internal weight precision/quantization not established; runtime verifies FP32 hidden output only when strict FP32 mode is requested",
        "training_data": "not identified or independently rights-verified by the pinned public model-card evidence",
    }, "Bekko runtime/artifact boundary")
    expected_bekko = {
        "a8m": ("hotchpotch/bekko-embedding-v1-a8m", "c721113d59a1d91b447450324f51c4b3332c924a", "96d8cc6199e96357b21b2fb12f6d7ffd2d4abc7b182fe94b5468fbd6dc819af7", 130099079, "4509853d1e2d544701fc4b22c85fa7128bce5436308cbdfac686788675b12b42", "b31be96b14ed71c9a1ecfbe1bbfecaa3021f1109", "hotchpotch/bekko-embedding-v1-a8m-pt"),
        "a25m": ("hotchpotch/bekko-embedding-v1-a25m", "44f0b8af0f487acd0ccf1a7cb7ae7a29a6dfc09c", "d676a3d4f769e63de4bf6778068761eced1721f29b1b6909e94b3f9544e2edd3", 199300251, "47a91c7acabd4a27c67f4e2a69638087d95301673f80a3276f54fef7e466470b", "2786749ee279b46777c59f39f23ac1c28275a47a", "hotchpotch/bekko-embedding-v1-a25m-pt"),
    }
    for model in bekko["candidates"]:
        expected = expected_bekko[model["key"]]
        require((model["repository"], model["revision"], model["model_sha256"], model["model_bytes"],
                 model["card_readme_sha256"], model["card_readme_blob_sha1"], model["base_model"])
                == expected and model["declared_license"] == "MIT"
                and model["model_file"] == "onnx/model.onnx"
                and model["base_model_relation"] == "finetune",
                "Bekko model/card source pins")
    require({m["key"] for m in bekko["candidates"]} == {"a8m", "a25m"}
            and bekko["onnxruntime_in_fixed_35_wheel_lock"] is False
            and bekko["base_model_rights_verified"] is False
            and bekko["public_base_model_license_chain_documented"] is True
            and bekko["actual_model_files_verified"] is False
            and bekko["model_payload_acquired"] is False
            and bekko["inference_executed"] is False
            and bekko["execution_authorized"] is False
            and bekko["redistribution_authorized"] is False,
            "Bekko backend/rights boundary")
    dictionary = d["dictionary_selection"]
    morphology = {m["source_id"]: m for m in dictionary["morphology_inputs"]}
    require(set(morphology) == {"LLG-G", "LLG-R", "LLG-PD"}
            and morphology["LLG-G"]["raw_sha256"] == "f2fc4cff4f265ad02717d56733b4627ffa78c616db78dcaa44caab694e1dd5b7"
            and morphology["LLG-R"]["raw_sha256"] == "31b90a8551cb3cb9f4d0c6873867af1906e9210c398bf49f20e5c21aa02d0d24"
            and morphology["LLG-PD"]["raw_sha256"] == "9fb2ae1345252ba30999523a0980e1ae69795f5940d2fd9cea8a56c67be18a55"
            and all(m["project_redistribution_admitted"] is False for m in morphology.values()),
            "LLG morphology source and redistribution boundary")
    community = {m["source_id"]: m for m in dictionary["community_dictionary_inputs"]}
    require(set(community) == {"LS-JA", "LL-EN"}
            and community["LS-JA"]["revision"] is None
            and community["LS-JA"]["raw_sha256"] == "9c8d8443c9506752fe6815f0e11f721367069f862df7b0435aa28c7dbbd686b5"
            and community["LL-EN"]["revision"] == "de47055c68141c283841b1035cd7425bb32bf6ca"
            and community["LL-EN"]["raw_sha256"] == "861e71f66173b383298f6b1823e3ee1ed76db4b9c3fb97e7177de1fd7b667d35"
            and all("local-use-only" in m["rights_status"] for m in community.values()),
            "community dictionary source/rights boundary")
    require(dictionary["product_database"]["bundled_product_database"] is False
            and dictionary["product_database"]["actual_database_payload_inspected"] is False
            and dictionary["product_database"]["fixed_product_database_digest"] is None
            and dictionary["raw_dictionary_accessed_in_this_task"] is False
            and dictionary["common_snapshot_comparison"]["actual_comparison"] is None,
            "dictionary payload/common snapshot boundary")
    require(dictionary["cll_reference"]["version"] == "1.1"
            and dictionary["cll_reference"]["use"] == "normative rules reference only; no verbatim book or example text included"
            and dictionary["community_fields_excluded"] == ["user", "notes", "gloss_keywords", "place_keywords", "score", "rafsi", "jargon", "etymology", "selmaho"],
            "dictionary/CLL field boundary")
    require(dictionary["field_usage_boundary"] == {
        "product_row_schema": ["source_id", "sense_id", "word", "language", "kind", "gloss"],
        "llg_gismu": {
            "retained": ["word", "English keyword", "secondary gloss", "definition"],
            "gloss_mapping": "keyword, secondary gloss and definition are combined into one labeled gloss string",
            "place_structures": "xN expressions remain text in gloss; not normalized into structured place roles",
            "omitted": ["rafsi", "classification/frequency", "notes", "original padding"],
            "examples_retained": False,
        },
        "llg_rafsi": {"use": "morphology input", "persisted_as_product_row": False},
        "community_dictionary": {
            "retained_source_fields": ["word", "word_type", "definition_id", "definition"],
            "definition_id_mapping": "source-local sense identity",
            "omitted": ["user", "notes", "gloss_keywords", "place_keywords", "score", "rafsi", "jargon", "etymology", "selmaho"],
            "structured_place_data_retained": False,
            "examples_retained": False,
            "free_text_personal_information_risk": "not proven absent from source definition text",
        },
        "manifest_provenance_fields": ["schema_version", "sha256", "row_count", "source_id", "language", "canonical_url", "revision", "license_status"],
        "examples": "No source examples are imported into the product row schema. Model-produced examples are proposals, not verified corpus facts.",
    }, "dictionary source field/rights boundary")
    private = d["private_rust_assets"]
    require(private["cargo_git_dependencies"] is False
            and private["private_repository_or_payload_accessed"] is False
            and private["reuse_authorized"] is False,
            "private Rust boundary")
    admission = d["unchanged_g0_admission"]
    require(admission["archive_notice_audit"] == "0/35"
            and admission["execution_permission"] == "0/35"
            and admission["redistribution_permission"] == "0/35"
            and admission["formal_independent_crypto_verification"] == 0
            and admission["conditional_sigstore_mathematical_checks"] == "15/15"
            and admission["gold_set_count"] == 0
            and admission["freeze"] is False
            and admission["freeze_allowed"] is False
            and admission["formal_gate"] is False
            and admission["formal_g0_accepted"] is False,
            "runtime config G0 admission boundary")


def validate_source_bytes(path, raw):
    require(path in EXPECTED_RUNTIME_SOURCE_PINS, "unknown runtime source pin path")
    expected_blob, expected_sha = EXPECTED_RUNTIME_SOURCE_PINS[path]
    require(git_blob_sha1(raw) == expected_blob and hashlib.sha256(raw).hexdigest() == expected_sha,
            "runtime source file raw/blob pin mismatch: " + path)


def read_fixed_main_source_bytes(path, root=ROOT):
    result = subprocess.run(
        ["git", "show", f"{MAIN}:{path}"], cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    require(result.returncode == 0, "fixed main source blob unavailable: " + path)
    return result.stdout


def validate_runtime_source_files(root=ROOT):
    require(len(EXPECTED_RUNTIME_SOURCE_PINS) == 18, "runtime source pin census")
    for path in sorted(EXPECTED_RUNTIME_SOURCE_PINS):
        validate_source_bytes(path, read_fixed_main_source_bytes(path, root))
    return {"runtime_source_files_verified": len(EXPECTED_RUNTIME_SOURCE_PINS),
            "source_revision": MAIN,
            "evaluation_protocol_sha256": EXPECTED_SHA256["protocol"]}


def validate_performance(d, protocol_sha256):
    require(d.get("schema_version") == 1 and d.get("observed_main") == MAIN
            and d["status"] == "measurement_contract_pending_dev_baseline_and_independent_preregistration",
            "performance contract status")
    require(d["source_protocol"] == {
        "path": "docs/EVALUATION_PROTOCOL.md",
        "git_blob_sha1": "ae45e8d7a15e2777f080ec990630d5af355e1236",
        "raw_sha256": protocol_sha256,
    } and protocol_sha256 == EXPECTED_SHA256["protocol"],
        "performance source protocol pin")
    q = d["quality_gates"]
    require(q == {
        "invalid_word_forms_max": 0, "unknown_rafsi_max": 0,
        "existing_word_recall_at_5_min": 0.95, "existing_word_false_accept_rate_max": 0.05,
        "new_word_semantic_fit_min": 0.90, "place_structure_fit_min": 0.95,
        "appropriate_answer_rate_min": 0.80, "approved_word_exact_retrieval_min": 1.0,
        "external_llm_cost_usd_max": 0, "fully_offline_required": True
    }, "fixed quality thresholds")
    ev = d["evaluation_design"]
    require((ev["independent_concept_groups"], ev["strata"], ev["groups_per_stratum"],
             ev["dev_groups"], ev["test_groups"], ev["dev_per_stratum"], ev["test_per_stratum"])
            == (240, 6, 40, 96, 144, 16, 24), "fixed evaluation design")
    require(ev["bootstrap"]["method"] == "paired group-level bootstrap"
            and ev["bootstrap"]["resamples"] == 10000
            and ev["bootstrap"]["seed"] == "must be fixed and independently preregistered before test access; numeric seed not assigned by this contract"
            and ev["test144_custodian_held"] is True
            and ev["test144_development_access"] is False
            and ev["test144_opened_or_used_in_this_task"] is False,
            "test isolation/bootstrap contract")
    p = d["performance_measurement_protocol"]
    require(p["query_batch_size"] == 1
            and p["cold"]["minimum_independent_process_starts"] == 20
            and p["cold"]["includes_process_start"] is True
            and p["cold"]["includes_model_load"] is True
            and p["warm"]["passes_over_all_test_queries"] == 3
            and p["warm"]["fixed_query_order"] is True
            and p["warm"]["warmup_policy"] == "must be specified in preregistration; not invented here"
            and "p50" in p["reported_statistics"] and "p95" in p["reported_statistics"],
            "cold/warm measurement protocol")
    require(p["index_build_update_repetitions"] == "must be independently preregistered on dev; no unsupported count assigned here",
            "index build/update repetition contract")
    thresholds = d["performance_thresholds"]
    require(all(thresholds[k] is None for k in (
        "latency_p50_seconds_max", "latency_p95_seconds_max", "index_build_seconds_max",
        "index_update_seconds_max", "peak_ram_bytes_max", "peak_vram_bytes_max",
        "index_capacity_bytes_max")) and thresholds["status"] == "not approved",
        "unapproved performance budgets must remain null")
    current = d["current_execution"]
    require(current["model_inference_executed"] is False
            and current["benchmark_executed"] is False
            and current["formal_performance_measurements"] == 0
            and current["test144_accessed"] is False
            and current["synthetic_tests_counted_as_measurements"] is False,
            "performance evidence must remain unmeasured")
    admission = d["admission"]
    require(admission["gold_set_count"] == 0 and admission["freeze"] is False
            and admission["freeze_allowed"] is False and admission["formal_gate"] is False
            and admission["formal_g0_accepted"] is False,
            "performance admission boundary")


def validate_resources(d):
    require(d.get("schema_version") == 1
            and d.get("captured_at_utc") == "2026-12-06T00:52:09.8519393Z",
            "resource snapshot identity")
    gate = d["runtime_admission"]
    require(gate["qwen_0_6b_cpu_fp32_required_available_ram_bytes"] == RAM
            and d["host"]["ram_available_bytes"] < RAM
            and d["wsl"]["ram_available_bytes"] < RAM
            and gate["host_ram_admitted"] is False
            and gate["wsl_ram_admitted"] is False
            and gate["overall_inference_admitted"] is False,
            "resource gate must fail closed")
    require(gate["host_ram_deficit_bytes"] == RAM - d["host"]["ram_available_bytes"]
            and gate["wsl_ram_deficit_bytes"] == RAM - d["wsl"]["ram_available_bytes"],
            "resource deficit arithmetic")
    require(gate["workspace_disk_minimum_bytes"] == 1073741824
            and gate["host_disk_admitted"] is (d["host"]["workspace_drive_free_bytes"] >= gate["workspace_disk_minimum_bytes"])
            and gate["wsl_disk_admitted"] is (d["wsl"]["root_disk_free_bytes"] >= gate["workspace_disk_minimum_bytes"]),
            "host/WSL disk admission arithmetic")
    gpu = d["gpu"]
    require(gpu["memory_total_mib"] == 8192
            and gpu["memory_total_mib"] - gpu["memory_used_mib"] == gpu["memory_free_mib"]
            and gpu["inference_used"] is False,
            "GPU memory observation consistency")
    require(d["acceptance"] == {
        "formal_g0_accepted": False,
        "formal_performance_measurement": False,
        "freeze_allowed": False,
    }, "resource snapshot cannot promote acceptance")
    require(gate["host_disk_admitted"] is True and gate["wsl_disk_admitted"] is True
            and d["process_safety"]["processes_stopped"] == 0
            and d["process_safety"]["running_processes_left_untouched"] is True
            and d["process_safety"]["downloads_started"] is False
            and d["process_safety"]["builds_started"] is False
            and d["process_safety"]["model_inference_started"] is False,
            "resource/process safety")


def validate_residual(d, docs):
    require(d.get("schema_version") == 1 and d.get("observed_main") == MAIN
            and d.get("status") == "BLOCKED", "residual gate source/status")
    gates = d["gates"]
    require(set(gates) == {
        "wheel_rights_and_provenance", "project_license", "private_rust_assets",
        "dictionary_rights", "model_rights_and_selection", "selected_dependency_and_sbom",
        "common_snapshot_diff", "runtime_resources_and_performance"
    } and all(g["status"] == "blocked" for g in gates.values()), "eight G0 gate census")
    refs = d["evidence_files"]
    require(refs["wheel_source_rights_baseline"] == {
        "path": "docs/evidence/g0-wheel-source-rights.json",
        "git_blob_sha1": "4ae93f762f473cfdb9d91a40a5a763356f73a455",
        "lock_sha256": LOCK,
    }, "wheel source rights baseline reference")
    expected_refs = {
        "source_rights_supplement": ("docs/evidence/g0-source-rights-supplement-20261206.json", docs["_sha256"]["rights"], "7737e84e2653cd99af8a53fc10c86bd42aa4b520"),
        "hf_torch_source_linkage_delta": ("docs/evidence/g0-hf-torch-source-linkage-delta-20261206.json", docs["_sha256"]["hf_linkage_delta"], "2a95e866959ebded0ba71b2c937eeefaf2eedbd5"),
        "python_import_inventory": (FILES["python_import_inventory"], docs["_sha256"]["python_import_inventory"], "9b41a7b2b3fc8259b1f5bc52d79b770be29dd1f7"),
        "python_manifest_tree": (FILES["manifest_tree"], docs["_sha256"]["manifest_tree"], "c0393ef53fb475acc9b90ba596bc23a1e1dc46ec"),
        "selected_dependency_graph": ("docs/evidence/g0-selected-dependency-graph-20261206.json", docs["_sha256"]["graph"], None),
        "runtime_configuration": ("docs/evidence/g0-runtime-configuration-20261206.json", docs["_sha256"]["runtime"], None),
        "model_rights_public_source_delta": ("docs/evidence/g0-model-rights-public-source-delta-20261206.json", "25751593176299fc1b863f912110a4ef4d19187947e0c1501706f2e7a719de9b", "b12997fea339114242b8379f9621c7fe1d53e815"),
        "project_private_boundary": ("docs/evidence/g0-project-private-boundary-20261206.json", "e23e6c7e2afdf90bfb17290fcbadaf32cbf45be7213e1dbc7ac198853c4d14d3", "5f29da0443945051c8e25416bd43c48249378ca8"),
        "pep658_dependency_declarations": ("docs/evidence/g0-pep658-dependency-declarations-20261206.json", "d200e75ed23c019a9a3ec5248949cb839690b6d17fc53afb016e060f39ef50a0", "74162d93dcf4cbe3db7ae5476053849633708e1a"),
        "dictionary_field_rights_boundary": ("docs/evidence/g0-dictionary-field-rights-boundary-20261206.json", "cf46e39f00484a6aa84b93f8d8e7944e6c7d1e7ae88f2f0ca45a4446881caf2b", "cf59bfc1780a5750d58c10de308e37d2bc2426e5"),
        "numpy_native_source_pins": ("docs/evidence/g0-numpy-native-source-pins-20261206.json", "990cf3e0e5cdfcb3b9c825d85380e4ee4e3d848f77a165262f94c9bd5fdeb5cf", "f11c2479983a72f0b333233982c5e8e4fb1062a1"),
        "torch_rc_public_metadata": ("docs/evidence/g0-torch-rc-public-metadata-20261206.json", "19f357b2d69ad18de1b48bcf533dee96394f12b490a750fc917a327336e96425", "60878848cf291db296f3818a1c6ae5dc4b1d2f8d"),
        "performance_contract": ("docs/evidence/g0-performance-acceptance-contract-20261206.json", docs["_sha256"]["performance"], None),
        "resource_snapshot": ("docs/evidence/g0-runtime-resource-snapshot-20261206T005209Z.json", docs["_sha256"]["resources"], None),
    }
    expected_refs.update(EXTRA_RESIDUAL_REFS)
    require(set(refs) == set(expected_refs) | {"wheel_source_rights_baseline"},
            "residual evidence reference census")
    for key, (path, digest, blob) in expected_refs.items():
        ref = refs[key]
        require(ref["path"] == path and ref["sha256"] == digest,
                "residual evidence file path/SHA binding: " + key)
        if blob is not None:
            require(ref["git_blob_sha1"] == blob,
                    "residual evidence Git blob binding: " + key)

    rights = docs["rights"]
    graph = docs["graph"]
    runtime = docs["runtime"]
    resources = docs["resources"]
    performance = docs["performance"]
    wheel_evidence = gates["wheel_rights_and_provenance"]["evidence"]
    require(wheel_evidence == {
        "primary_source_records": 35, "additional_records": 33, "pypi_unattested": 19,
        "source_linkage_delta_packages": 5,
        "external_torch_artifacts": 1, "conditional_sigstore_checks": "15/15",
        "formal_independent_crypto_verified": 0,
    } and wheel_evidence["primary_source_records"] == rights["baseline"]["primary_records"]
            and wheel_evidence["additional_records"] == rights["baseline"]["additional_records"]
            and wheel_evidence["pypi_unattested"] == rights["unattested_pypi_source_linkage"]["count"]
            and wheel_evidence["formal_independent_crypto_verified"] == rights["unchanged_admission"]["formal_independent_crypto_verified"]
            and wheel_evidence["source_linkage_delta_packages"] == len(docs["hf_linkage_delta"]["rows"]),
            "residual wheel evidence must match rights supplement")
    require(gates["wheel_rights_and_provenance"]["acceptance"] == {
        "archive_notice_audit": "0/35", "execution_permission": "0/35",
        "redistribution_permission": "0/35"
    }, "wheel rights counts")
    require(gates["project_license"]["evidence"] == {
        "root_license_http_status": runtime["project_license"]["root_license_file_http_status"],
        "cargo_publish": runtime["project_license"]["cargo_publish"],
        "cargo_license_field": runtime["project_license"]["cargo_license_field"],
        "owner_approved_license": runtime["project_license"]["owner_approved_project_license"],
    }, "residual project license evidence")
    require(gates["private_rust_assets"]["evidence"] == {
        "public_cargo_git_dependencies": runtime["private_rust_assets"]["cargo_git_dependencies"],
        "private_payload_accessed": runtime["private_rust_assets"]["private_repository_or_payload_accessed"],
        "adr": "docs/adr/0001-private-validation-boundary.md",
        "adr_status": "proposal",
    }, "residual private Rust evidence")
    morphology = {m["source_id"]: m for m in runtime["dictionary_selection"]["morphology_inputs"]}
    community = {m["source_id"]: m for m in runtime["dictionary_selection"]["community_dictionary_inputs"]}
    require(gates["dictionary_rights"]["evidence"] == {
        "llg_gismu_sha256": morphology["LLG-G"]["raw_sha256"],
        "llg_rafsi_sha256": morphology["LLG-R"]["raw_sha256"],
        "llg_public_domain_declaration_sha256": morphology["LLG-PD"]["raw_sha256"],
        "ls_ja_sha256": community["LS-JA"]["raw_sha256"],
        "ll_en_sha256": community["LL-EN"]["raw_sha256"],
    }, "residual dictionary evidence")
    require(gates["common_snapshot_diff"]["evidence"]["actual_comparison"] is None,
            "common snapshot must remain unperformed")
    qwen = runtime["runtime_selection"]["qwen_generation"]
    bekko = runtime["runtime_selection"]["bekko_embedding"]
    require(gates["model_rights_and_selection"]["evidence"] == {
        "default_generation_model": runtime["runtime_selection"]["default_profile"]["default_generation_model"],
        "default_embedding_model": runtime["runtime_selection"]["default_profile"]["default_embedding_model"],
        "qwen_profiles": [m["key"] for m in qwen["candidates"]],
        "bekko_profiles": [m["key"] for m in bekko["candidates"]],
        "bekko_model_card_license": "MIT (declared)",
        "bekko_public_base_model_license_chain_documented": bekko["public_base_model_license_chain_documented"],
        "qwen_license_source_confirmed": [m["key"] for m in qwen["candidates"] if m["license_source_text_confirmed"]],
        "qwen_4b_license_source_confirmed": qwen["candidates"][2]["license_source_text_confirmed"],
    }, "residual model selection/rights evidence")
    require(gates["selected_dependency_and_sbom"]["evidence"] == {
        "rust_lock_nodes": len(graph["rust"]["nodes"]),
        "rust_lock_edges": graph["rust"]["edge_count"],
        "rust_direct_dependencies": len(graph["rust"]["direct"]),
        "python_wheel_candidates": graph["python"]["candidate_count"],
        "python_required_candidate_missing": graph["python"]["required_missing"],
        "python_packaging_manifests_found": len(docs["python_import_inventory"]["repository_manifest_census"]["packaging_manifests_found"]),
        "python_manifest_tree_sha": docs["python_import_inventory"]["repository_manifest_census"]["tree_sha"],
        "python_manifest_tree_entry_count": docs["python_import_inventory"]["repository_manifest_census"]["tree_entry_count"],
        "python_manifest_tree_blob_count": docs["python_import_inventory"]["repository_manifest_census"]["tree_blob_count"],
        "python_manifest_tree_reconstructed_sha": docs["python_import_inventory"]["repository_manifest_census"]["tree_reconstructed_sha"],
        "python_manifest_tree_evidence_blob_sha1": docs["python_import_inventory"]["repository_manifest_census"]["tree_evidence"]["git_blob_sha1"],
        "python_import_source_files": len(docs["python_import_inventory"]["source_imports"]),
        "python_external_import_roots": sorted({root for item in docs["python_import_inventory"]["source_imports"].values() for root in item["external_roots"]}),
        "python_selected_runtime_closure": docs["python_import_inventory"]["boundaries"]["selected_runtime_closure"],
        "sqlite_bundled_feature_requested": graph["rust"]["sqlite"]["bundled_feature_requested"],
    }, "residual dependency evidence")
    require(gates["runtime_resources_and_performance"]["evidence"] == {
        "captured_at_utc": resources["captured_at_utc"],
        "windows_available_ram_bytes": resources["host"]["ram_available_bytes"],
        "wsl_available_ram_bytes": resources["wsl"]["ram_available_bytes"],
        "qwen_0_6b_required_ram_bytes": qwen["qwen_0_6b_required_available_ram_bytes"],
        "gpu_free_mib": resources["gpu"]["memory_free_mib"],
        "windows_workspace_disk_free_bytes": resources["host"]["workspace_drive_free_bytes"],
        "wsl_root_disk_free_bytes": resources["wsl"]["root_disk_free_bytes"],
        "formal_performance_measurements": performance["current_execution"]["formal_performance_measurements"],
    }, "residual runtime/performance evidence")
    require(performance["current_execution"]["formal_performance_measurements"] == 0,
            "residual formal performance count")
    require(d["non_contact_and_safety"]["rights_holder_publisher_maintainer_contacted"] is False
            and d["non_contact_and_safety"]["email_or_permission_request_prepared"] is False
            and all(v is False for v in d["non_contact_and_safety"].values()),
            "non-contact and prohibited payload boundary")
    admission = d["unchanged_acceptance"]
    require(admission["issue_1"] == "OPEN/BLOCKED"
            and admission["issue_65"] == "OPEN/BLOCKED"
            and admission["gold0"] is True and admission["gold_set_count"] == 0
            and admission["freeze"] is False and admission["freeze_allowed"] is False
            and admission["formal_gate"] is False and admission["formal_g0_accepted"] is False
            and admission["archive_notice_audit"] == "0/35"
            and admission["execution_permission"] == "0/35"
            and admission["redistribution_permission"] == "0/35"
            and admission["formal_independent_crypto_verified"] == 0,
            "residual acceptance must remain blocked")


def validate_supplemental_files(d, root=ROOT):
    """Verify the four additional fixed text documents, not their external claims."""
    for key, (relative, digest, blob) in EXTRA_RESIDUAL_REFS.items():
        require(d["evidence_files"].get(key) == {
            "path": relative, "sha256": digest, "git_blob_sha1": blob,
        }, "supplemental evidence reference: " + key)
        path = root / relative
        require(path.resolve() == root.resolve() / relative and not path.is_symlink() and path.is_file()
                and path.stat().st_size <= 512 * 1024,
                "supplemental evidence file missing or invalid: " + key)
        raw = path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == digest
                and git_blob_sha1(raw) == blob, "supplemental evidence bytes: " + key)
    return len(EXTRA_RESIDUAL_REFS)


def validate_all(docs):
    validate_document_pins(docs["_sha256"], docs["_canonical_sha256"], docs)
    validate_wheel_ledger(docs["wheel_ledger"])
    validate_rights(docs["rights"], docs["wheel_ledger"])
    validate_hf_linkage_delta(docs["hf_linkage_delta"], docs["rights"], docs["wheel_ledger"])
    validate_manifest_tree(docs["manifest_tree"])
    validate_python_import_inventory(docs["python_import_inventory"], docs["manifest_tree"], docs)
    validate_graph(docs["graph"])
    validate_runtime(docs["runtime"])
    validate_performance(docs["performance"], EXPECTED_SHA256["protocol"])
    validate_resources(docs["resources"])
    validate_residual(docs["residual"], docs)
    return {
        "rights_source_records": 68,
        "unattested_pypi_rows": 19,
        "rust_lock_nodes": 49,
        "rust_lock_edges": 75,
        "python_wheel_candidates": 35,
        "python_required_missing": ["charset_normalizer", "requests", "urllib3"],
        "formal_performance_measurements": 0,
        "archive_execution_redistribution": "0/35",
        "formal_independent_crypto": 0,
        "formal_g0_accepted": False,
    }


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = read_documents()

    def test_positive_current_evidence(self):
        result = validate_all(copy.deepcopy(self.docs))
        self.assertEqual(result["rust_lock_nodes"], 49)
        self.assertEqual(result["unattested_pypi_rows"], 19)
        self.assertFalse(result["formal_g0_accepted"])

    def test_rejects_project_license_promotion(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["project_license"]["owner_approved_project_license"] = True
        with self.assertRaisesRegex(ValueError, "project license"):
            validate_runtime(d["runtime"])

    def test_rejects_model_auto_selection(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["runtime_selection"]["default_profile"]["default_generation_model"] = "0.6b"
        with self.assertRaisesRegex(ValueError, "runtime default"):
            validate_runtime(d["runtime"])

    def test_rejects_private_reuse(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["private_rust_assets"]["reuse_authorized"] = True
        with self.assertRaisesRegex(ValueError, "private Rust"):
            validate_runtime(d["runtime"])

    def test_rejects_rights_promotion(self):
        d = copy.deepcopy(self.docs)
        d["rights"]["unattested_pypi_source_linkage"]["source_rows"][0]["execution_permission"] = True
        with self.assertRaisesRegex(ValueError, "unattested source"):
            validate_rights(d["rights"], d["wheel_ledger"])

    def test_rejects_graph_as_sbom(self):
        d = copy.deepcopy(self.docs)
        d["graph"]["actual_sbom_verified"] = True
        with self.assertRaisesRegex(ValueError, "static graph"):
            validate_graph(d["graph"])

    def test_rejects_missing_python_closure(self):
        d = copy.deepcopy(self.docs)
        d["graph"]["python"]["required_missing"].remove("requests")
        with self.assertRaisesRegex(ValueError, "Python candidate"):
            validate_graph(d["graph"])

    def test_rejects_test144_leakage(self):
        d = copy.deepcopy(self.docs)
        d["performance"]["evaluation_design"]["test144_development_access"] = True
        with self.assertRaisesRegex(ValueError, "test isolation"):
            validate_performance(d["performance"], EXPECTED_SHA256["protocol"])

    def test_rejects_unregistered_bootstrap_seed(self):
        d = copy.deepcopy(self.docs)
        d["performance"]["evaluation_design"]["bootstrap"]["seed"] = 10000
        with self.assertRaisesRegex(ValueError, "test isolation/bootstrap"):
            validate_performance(d["performance"], EXPECTED_SHA256["protocol"])

    def test_rejects_unregistered_warmup_policy(self):
        d = copy.deepcopy(self.docs)
        d["performance"]["performance_measurement_protocol"]["warm"]["warmup_policy"] = {"count": 12}
        with self.assertRaisesRegex(ValueError, "cold/warm measurement"):
            validate_performance(d["performance"], EXPECTED_SHA256["protocol"])

    def test_rejects_unregistered_index_repetitions(self):
        d = copy.deepcopy(self.docs)
        d["performance"]["performance_measurement_protocol"]["index_build_update_repetitions"] = 10
        with self.assertRaisesRegex(ValueError, "index build/update repetition"):
            validate_performance(d["performance"], EXPECTED_SHA256["protocol"])

    def test_rejects_unregistered_latency_target(self):
        d = copy.deepcopy(self.docs)
        d["performance"]["performance_thresholds"]["latency_p95_seconds_max"] = 1.0
        with self.assertRaisesRegex(ValueError, "performance budgets"):
            validate_performance(d["performance"], EXPECTED_SHA256["protocol"])

    def test_rejects_resource_overadmission(self):
        d = copy.deepcopy(self.docs)
        d["resources"]["runtime_admission"]["overall_inference_admitted"] = True
        with self.assertRaisesRegex(ValueError, "resource gate"):
            validate_resources(d["resources"])

    def test_rejects_rightsholder_contact(self):
        d = copy.deepcopy(self.docs)
        d["residual"]["non_contact_and_safety"]["rights_holder_publisher_maintainer_contacted"] = True
        with self.assertRaisesRegex(ValueError, "non-contact"):
            validate_residual(d["residual"], d)

    def test_rejects_g0_promotion(self):
        d = copy.deepcopy(self.docs)
        d["residual"]["unchanged_acceptance"]["formal_g0_accepted"] = True
        with self.assertRaisesRegex(ValueError, "residual acceptance"):
            validate_residual(d["residual"], d)

    def test_rejects_replaced_unattested_artifact_identity(self):
        d = copy.deepcopy(self.docs)
        row = d["rights"]["unattested_pypi_source_linkage"]["source_rows"][0]
        row["filename"] = "fake.whl"
        row["locked_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "fixed wheel filename/digest/size"):
            validate_rights(d["rights"], d["wheel_ledger"])

    def test_rejects_rights_formal_gate_promotion(self):
        d = copy.deepcopy(self.docs)
        d["rights"]["unchanged_admission"]["formal_gate_passed"] = True
        with self.assertRaisesRegex(ValueError, "rights admission"):
            validate_rights(d["rights"], d["wheel_ledger"])

    def test_rejects_replaced_runtime_source_pin(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["source_pins"][0]["git_blob_sha1"] = "0" * 40
        d["runtime"]["source_pins"][0]["raw_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "runtime source raw/blob pin"):
            validate_runtime(d["runtime"])

    def test_rejects_replaced_qwen_weight_pin(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["runtime_selection"]["qwen_generation"]["candidates"][0]["files"]["model.safetensors"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "Qwen model artifact source pins"):
            validate_runtime(d["runtime"])

    def test_rejects_dictionary_redistribution_promotion(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["dictionary_selection"]["morphology_inputs"][0]["project_redistribution_admitted"] = True
        with self.assertRaisesRegex(ValueError, "LLG morphology source"):
            validate_runtime(d["runtime"])

    def test_rejects_bekko_inference_or_payload_promotion(self):
        d = copy.deepcopy(self.docs)
        bekko = d["runtime"]["runtime_selection"]["bekko_embedding"]
        bekko["inference_executed"] = True
        bekko["model_payload_acquired"] = True
        with self.assertRaisesRegex(ValueError, "Bekko backend/rights"):
            validate_runtime(d["runtime"])

    def test_rejects_cold_timing_exclusion(self):
        d = copy.deepcopy(self.docs)
        d["performance"]["performance_measurement_protocol"]["cold"]["includes_model_load"] = False
        with self.assertRaisesRegex(ValueError, "cold/warm measurement"):
            validate_performance(d["performance"], EXPECTED_SHA256["protocol"])

    def test_rejects_disk_overadmission(self):
        d = copy.deepcopy(self.docs)
        d["resources"]["host"]["workspace_drive_free_bytes"] = 0
        with self.assertRaisesRegex(ValueError, "disk admission arithmetic"):
            validate_resources(d["resources"])

    def test_rejects_resource_formal_g0_promotion(self):
        d = copy.deepcopy(self.docs)
        d["resources"]["acceptance"]["formal_g0_accepted"] = True
        with self.assertRaisesRegex(ValueError, "cannot promote acceptance"):
            validate_resources(d["resources"])

    def test_rejects_residual_crypto_promotion(self):
        d = copy.deepcopy(self.docs)
        d["residual"]["gates"]["wheel_rights_and_provenance"]["evidence"]["formal_independent_crypto_verified"] = 15
        with self.assertRaisesRegex(ValueError, "residual wheel evidence"):
            validate_residual(d["residual"], d)

    def test_rejects_replaced_residual_evidence_hash(self):
        d = copy.deepcopy(self.docs)
        d["residual"]["evidence_files"]["source_rights_supplement"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "residual evidence file path/SHA"):
            validate_residual(d["residual"], d)

    def test_rejects_duplicate_json_keys(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            parse_json(b'{"status":"BLOCKED","status":"ACCEPTED"}')

    def test_rejects_nonfinite_json_constants(self):
        with self.assertRaisesRegex(ValueError, "non-finite JSON constant"):
            parse_json(b'{"budget":NaN}')

    def test_rejects_hf_delta_artifact_digest_mismatch(self):
        d = copy.deepcopy(self.docs)
        d["hf_linkage_delta"]["rows"][0]["artifact_metadata"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "PyPI artifact metadata"):
            validate_hf_linkage_delta(d["hf_linkage_delta"], d["rights"], d["wheel_ledger"])

    def test_rejects_hf_delta_build_provenance_promotion(self):
        d = copy.deepcopy(self.docs)
        d["hf_linkage_delta"]["rows"][0]["actual_build_source_verified"] = True
        with self.assertRaisesRegex(ValueError, "cannot promote rights/build"):
            validate_hf_linkage_delta(d["hf_linkage_delta"], d["rights"], d["wheel_ledger"])

    def test_rejects_hf_delta_parent_replacement(self):
        d = copy.deepcopy(self.docs)
        d["hf_linkage_delta"]["parent"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "parent pin"):
            validate_hf_linkage_delta(d["hf_linkage_delta"], d["rights"], d["wheel_ledger"])

    def test_rejects_hf_delta_unattested_source_revision_replacement(self):
        d = copy.deepcopy(self.docs)
        d["hf_linkage_delta"]["rows"][0]["candidate_revision"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "fixed upstream source revision"):
            validate_hf_linkage_delta(d["hf_linkage_delta"], d["rights"], d["wheel_ledger"])

    def test_rejects_python_manifest_census_promotion(self):
        d = copy.deepcopy(self.docs)
        d["python_import_inventory"]["repository_manifest_census"]["packaging_manifests_found"] = ["pyproject.toml"]
        with self.assertRaisesRegex(ValueError, "Python packaging manifest census"):
            validate_python_import_inventory(d["python_import_inventory"], d["manifest_tree"], d)

    def test_rejects_python_manifest_tree_replacement(self):
        d = copy.deepcopy(self.docs)
        d["python_import_inventory"]["repository_manifest_census"]["tree_sha"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "Python packaging manifest census"):
            validate_python_import_inventory(d["python_import_inventory"], d["manifest_tree"], d)

    def test_rejects_python_import_root_replacement(self):
        d = copy.deepcopy(self.docs)
        d["python_import_inventory"]["source_imports"]["tools/local_semantic.py"]["external_roots"].remove("torch")
        with self.assertRaisesRegex(ValueError, "AST import roots/source identity"):
            validate_python_import_inventory(d["python_import_inventory"], d["manifest_tree"], d)

    def test_rejects_python_closure_promotion(self):
        d = copy.deepcopy(self.docs)
        d["python_import_inventory"]["boundaries"]["selected_runtime_closure"] = "verified"
        with self.assertRaisesRegex(ValueError, "cannot promote closure"):
            validate_python_import_inventory(d["python_import_inventory"], d["manifest_tree"], d)

    def test_rejects_python_source_pin_replacement(self):
        d = copy.deepcopy(self.docs)
        d["python_import_inventory"]["source_pins"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "source pins replaced"):
            validate_python_import_inventory(d["python_import_inventory"], d["manifest_tree"], d)

    def test_positive_reconstructed_manifest_tree(self):
        self.assertEqual(validate_manifest_tree(self.docs["manifest_tree"]),
                         "0e023ec10b521805838957179a24d9f02b72f4f5")

    def test_rejects_manifest_tree_entry_replacement(self):
        d = copy.deepcopy(self.docs["manifest_tree"])
        d["entries"][0]["sha"] = "0" * 40
        with self.assertRaisesRegex(ValueError, "Git subtree SHA mismatch|root reconstruction"):
            validate_manifest_tree(d)

    def test_rejects_unknown_field_in_fixed_document(self):
        d = copy.deepcopy(self.docs)
        d["graph"]["unknown_field"] = "silently accepted must not happen"
        with self.assertRaisesRegex(ValueError, "canonical evidence document mutated or unknown field added"):
            validate_all(d)

    def test_rejects_in_memory_document_mutation(self):
        d = copy.deepcopy(self.docs)
        d["runtime"]["runtime_selection"]["bekko_embedding"]["model_payload_acquired"] = True
        with self.assertRaisesRegex(ValueError, "canonical evidence document mutated or unknown field added"):
            validate_all(d)

    def test_rejects_runtime_source_file_mutation(self):
        path = "tools/bekko_reference.py"
        raw = (ROOT / path).read_bytes()
        validate_source_bytes(path, raw)
        with self.assertRaisesRegex(ValueError, "runtime source file raw/blob pin mismatch"):
            validate_source_bytes(path, raw + b"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--evidence", action="store_true")
    mode.add_argument("--check-source-files", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    if args.check_source_files:
        print(json.dumps(validate_runtime_source_files(), sort_keys=True))
        return 0
    docs = read_documents()
    result = validate_all(docs)
    result["supplemental_evidence_files_verified"] = validate_supplemental_files(docs["residual"])
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

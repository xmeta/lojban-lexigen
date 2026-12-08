"""ADR 0003 bounded local LLG dictionary preparation; never changes SQLite.

Only two fixed public-domain LLG lists are in scope. Community exports and
private data are not accepted. The original normalizer remains unchanged.
Rights review, operator action, actual bytes and later import are distinct.
"""
import sys
if __name__ == "__main__" and not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("use python -I -B -S")

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import types

ROOT = Path(__file__).resolve().parents[1]
LICENSE_URL = "https://www.lojban.org/publications/wordlists/public_domain.txt"
INDEX_URL = "https://mw.lojban.org/papri/lojban_Wordlists"
LICENSE_SHA = "9fb2ae1345252ba30999523a0980e1ae69795f5940d2fd9cea8a56c67be18a55"
SOURCES = {
    "gismu.txt": ("LLG-G", 368403, "f2fc4cff4f265ad02717d56733b4627ffa78c616db78dcaa44caab694e1dd5b7"),
    "rafsi.txt": ("LLG-R", 30883, "31b90a8551cb3cb9f4d0c6873867af1906e9210c398bf49f20e5c21aa02d0d24"),
}
PINS = {
    "tools/normalize_llg.py": "8378f12d48332d42ee8bdda69c6ad811f1454a6c1d066cea68b4d2a0d1d057aa",
    "tools/g0_selected_rights_v3.py": "3156176a48abb52c48612f82e22ec17fe6970bd52781d5615e47467601bafae7",
}
OPERATIONS = ("inspect", "prepare")
ATTRIBUTION = ("Derived from preliminary Lojban language definition materials of "
               "The Logical Language Group, Inc.; see the pinned public-domain "
               "declaration for the attribution request and contact information.")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def capture(path, limit, expected, size=None):
    """Read only bounded exact ordinary files, never links or alternate streams."""
    path = Path(os.path.abspath(path))
    for part in (*reversed(path.parents), path):
        st = part.lstat()
        require(not stat.S_ISLNK(st.st_mode) and not (getattr(st, "st_file_attributes", 0) & 0x400),
                "linked input")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and path.resolve(strict=True) == path
            and 0 < before.st_size <= limit and (size is None or before.st_size == size), "input type/size")
    def identity(st):
        return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_nlink)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        a = os.fstat(f.fileno())
        require(identity(a) == identity(before), "input changed")
        raw = f.read(limit + 1)
        b = os.fstat(f.fileno())
    after = path.lstat()
    require(identity(before) == identity(a) == identity(b) == identity(after)
            and a.st_ctime_ns == b.st_ctime_ns and before.st_ctime_ns == after.st_ctime_ns
            and len(raw) == before.st_size and sha(raw) == expected, "input identity")
    return raw


def module(name):
    path = ROOT / name
    raw = capture(path, 100000, PINS[name])
    m = types.ModuleType("_fixed_" + path.stem)
    m.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), m.__dict__)
    return m


def assets():
    return [dict(id=key, kind="dictionary", version="fixed LLG public wordlist",
                 filename=name, source_url="https://www.lojban.org/publications/wordlists/" + name,
                 sha256=digest) for name, (key, _, digest) in SOURCES.items()]


def review(declaration):
    require(sha(declaration) == LICENSE_SHA and len(declaration) == 1023
            and b"placed irrevocably in the public domain" in declaration
            and b"material baseline is preliminary" in declaration, "LLG declaration")
    # Scope is explicitly the official gismu/rafsi wordlists, as listed in
    # the official public-domain index. No inference for Lensisku or CLL.
    m = module("tools/g0_selected_rights_v3.py")
    rows = []
    for item in assets():
        rows.append(dict(identity=item, license="LLG public-domain declaration",
                         applicability="established", basis=[dict(url=LICENSE_URL, sha256=LICENSE_SHA)],
                         decisions={op: dict(status="allow" if op in ("inspect", "modify") else "unknown",
                                             conditions=[ATTRIBUTION, "Local-only; no redistribution."])
                                    for op in m.OPERATIONS}))
    raw = json.dumps(dict(schema=3, evidence_kind="reviewed-public-license", assets=rows),
                     sort_keys=True).encode("utf8")
    return m, raw


def _read_sources(source_dir, action):
    source_dir = Path(os.path.abspath(source_dir))
    declaration = capture(source_dir / "public_domain.txt", 1023, LICENSE_SHA, 1023)
    m, review_bytes = review(declaration)
    required = ["inspect"] + (["modify"] if action == "prepare" else [])
    for op in required:
        result = m.validate_operation(review_bytes=review_bytes, review_sha256=sha(review_bytes),
                                      operation=op, expected_assets=assets())
        require(result["rights_assessment_allows"] and result["evidence_kind"] == "reviewed-public-license",
                "dictionary rights refused")
    data = {name: capture(source_dir / name, size, digest, size)
            for name, (_, size, digest) in SOURCES.items()}
    return data


def execute(source_dir, action, output):
    # The output can only be a fresh direct .local-* directory. No arbitrary
    # DB path, no mutation of the source or any pre-existing file.
    require(action in OPERATIONS, "selected dictionary operation")
    require(type(output) is str and re.fullmatch(r"\.local-llg-practical-[A-Za-z0-9_-]{1,80}", output),
            "output directory")
    folder = ROOT / output
    require(not folder.exists() and not folder.is_symlink(), "output exists")
    # ADR 0004 D0: a fresh local workspace and ordinary operation log,
    # not a per-attempt permission token. The fixed license and bytes
    # still have to pass before normalization.
    source_dir = Path(os.path.abspath(source_dir))
    folder.mkdir(mode=0o700, exist_ok=False)
    operation = dict(operation=action, source_dir=str(source_dir), output_directory=str(folder),
                     source_assets=assets(), license_sha256=LICENSE_SHA,
                     development_scope="ADR 0004 D0", sqlite_mutation_authorized=False,
                     redistribution_authorized=False, formal_g0_accepted=False, freeze_allowed=False)
    with (folder / "operation.json").open("x", encoding="utf8") as f:
        json.dump(operation, f, sort_keys=True)
    data = _read_sources(source_dir, action)
    if action == "inspect":
        result = dict(operation, actual_source_identity_verified=True,
                      byte_counts={k: len(v) for k, v in data.items()})
        with (folder / "audit.json").open("x", encoding="utf8") as f:
            json.dump(result, f, sort_keys=True)
        return result
    normalizer = module("tools/normalize_llg.py")
    rows, counts, rejected = normalizer.parse(data["gismu.txt"])
    require(counts.get("input_lines") == 1437 and counts.get("five_letter_candidates") == 1342
            and len(rows) == 1342 and not rejected.get("malformed_fixed_width"), "LLG fixed census")
    payload = normalizer.json_bytes(rows)
    manifest = dict(schema_version=1, sha256=sha(payload), row_count=len(rows), source_id="LLG-G",
                    language="en", canonical_url=assets()[0]["source_url"],
                    revision="1994-09-26 draft rebaseline", license_status="local_use_permitted")
    result = dict(operation, schema=3, scope_index=INDEX_URL,
                  attribution=ATTRIBUTION, actual_source_identity_verified=True,
                  normalized_sha256=sha(payload), counts=counts, rejected=rejected,
                  latest_version_verified=False, sqlite_import_performed=False,
                  sqlite_mutation_authorized=False, actual_common_snapshot_comparison=None,
                  redistribution_authorized=False, formal_g0_accepted=False, freeze_allowed=False)
    for name, raw in (("rows.json", payload), ("manifest.json", normalizer.json_bytes(manifest)),
                      ("audit.json", normalizer.json_bytes(result))):
        with (folder / name).open("xb") as f:
            f.write(raw)
    return result


def main():
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use python -I -B -S")
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("action", choices=OPERATIONS)
    p.add_argument("--source-dir", required=True, type=Path)
    p.add_argument("--output", required=True)
    a = p.parse_args()
    result = execute(a.source_dir, a.action, a.output)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()

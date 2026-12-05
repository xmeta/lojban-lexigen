#!/usr/bin/env python3
"""Verify fixed upstream license-source bytes without printing their contents."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path
from urllib.request import Request, urlopen

SOURCES = [
    {
        "id": "httpx-0.28.1-license",
        "package": "httpx",
        "version": "0.28.1",
        "revision": "26d48e0634e6ee9cdc0533996db289ce4b430177",
        "upstream_path": "LICENSE.md",
        "url": "https://raw.githubusercontent.com/encode/httpx/26d48e0634e6ee9cdc0533996db289ce4b430177/LICENSE.md",
        "filename": "httpx-0.28.1-LICENSE.md",
        "sha256": "4ec59d544f12b5f539a3a716fd321ac58ccd8030b465221f2c880200cdf28d8d",
        "git_blob_sha1": "ab79d16a3f4c6c894c028d1f7431811e8711b42b",
        "bytes": 1508,
    },
    {
        "id": "numpy-2.3.5-license",
        "package": "numpy",
        "version": "2.3.5",
        "revision": "c3d60fc8393f3ca3306b8ce8b6453d43737e3d90",
        "upstream_path": "LICENSE.txt",
        "url": "https://raw.githubusercontent.com/numpy/numpy/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/LICENSE.txt",
        "filename": "numpy-2.3.5-LICENSE.txt",
        "sha256": "1be1df33863f97a7bc1c4d67980bd6c69c9a6fef0a5ee76e6ad6cb91e56e8491",
        "git_blob_sha1": "f37a12cc4cccf83af4517809791777e71c1df2a9",
        "bytes": 1543,
    },
    {
        "id": "numpy-2.3.5-bundled-notices",
        "package": "numpy",
        "version": "2.3.5",
        "revision": "c3d60fc8393f3ca3306b8ce8b6453d43737e3d90",
        "upstream_path": "LICENSES_bundled.txt",
        "url": "https://raw.githubusercontent.com/numpy/numpy/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/LICENSES_bundled.txt",
        "filename": "LICENSES_bundled.txt",
        "sha256": "7fe52683ce840a3103e9cc82fe92252b2c533061ca4f9b8d6f3d4d835f7c32f9",
        "git_blob_sha1": "b3d8aa8bed06eb259663551a13223bd851771b26",
        "bytes": 974,
    },
    {
        "id": "numpy-2.3.5-linux-wheel-notice-template",
        "package": "numpy",
        "version": "2.3.5",
        "revision": "c3d60fc8393f3ca3306b8ce8b6453d43737e3d90",
        "upstream_path": "tools/wheels/LICENSE_linux.txt",
        "url": "https://raw.githubusercontent.com/numpy/numpy/c3d60fc8393f3ca3306b8ce8b6453d43737e3d90/tools/wheels/LICENSE_linux.txt",
        "filename": "LICENSE_linux.txt",
        "sha256": "a8683fdcd75a8dbd2cf7f638e5b77ada6c61a31f4cb1c8a77e7bfa9f40560442",
        "git_blob_sha1": "db488c6cff47c30c2504069251d554963e27dfbd",
        "bytes": 45244,
    },
]


def git_blob_sha1(raw: bytes) -> str:
    header = b"blob " + str(len(raw)).encode("ascii") + b"\0"
    return hashlib.sha1(header + raw).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, default=Path(".g0-public-license-evidence-691bf54c"))
    parser.add_argument("--only", nargs="*", help="source ids to verify; defaults to all four")
    parser.add_argument("--fetch-missing", action="store_true", help="download only absent fixed public source files; never overwrite")
    args = parser.parse_args()
    selected = [x for x in SOURCES if not args.only or x["id"] in args.only]
    unknown = sorted(set(args.only or []) - {x["id"] for x in SOURCES})
    if unknown:
        parser.error("unknown source id(s): " + ",".join(unknown))
    results = []
    for source in selected:
        path = args.evidence_dir / source["filename"]
        if not path.exists() and args.fetch_missing:
            path.parent.mkdir(parents=True, exist_ok=True)
            request = Request(source["url"], headers={"User-Agent": "lojban-lexigen-license-source-verifier/1.0"})
            with urlopen(request, timeout=30) as response:
                raw_download = response.read()
            path.write_bytes(raw_download)
        if not path.is_file():
            results.append({"id": source["id"], "status": "missing", "path": str(path)})
            continue
        raw = path.read_bytes()
        observed_sha = hashlib.sha256(raw).hexdigest()
        observed_blob = git_blob_sha1(raw)
        results.append({
            "id": source["id"], "status": "verified" if observed_sha == source["sha256"] and observed_blob == source["git_blob_sha1"] and len(raw) == source["bytes"] else "mismatch",
            "path": str(path), "bytes": len(raw), "expected_bytes": source["bytes"],
            "sha256": observed_sha, "expected_sha256": source["sha256"],
            "git_blob_sha1": observed_blob, "expected_git_blob_sha1": source["git_blob_sha1"],
            "source_url": source["url"], "revision": source["revision"], "upstream_path": source["upstream_path"],
        })
    output = {"schema": 1, "verified_count": sum(x["status"] == "verified" for x in results), "selected_count": len(results), "results": results}
    # JSON output is deliberately ASCII-only to remain safe on Windows CP932 consoles.
    sys.stdout.write(json.dumps(output, ensure_ascii=True, sort_keys=True) + "\n")
    return 0 if len(results) == len(selected) and all(x["status"] == "verified" for x in results) else 1

if __name__ == "__main__":
    raise SystemExit(main())
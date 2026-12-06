"""Build a fresh source-only synthetic artifact, not a production distribution.

The only staged executable is our new bootstrap. The transaction source is
an inert .bin member. No legacy script, package, native binary, data, model or
caller-selected source/destination path is accepted. Use python -I -B -S.
"""
import sys

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise RuntimeError('use python -I -B -S')
if __name__ != '__main__':
    _loader = getattr(__spec__, 'loader', None)
    if (type(_loader).__name__ != 'CapturedSources' or _loader not in sys.meta_path
            or not isinstance(getattr(_loader, 'sources', None), dict)
            or 'build_product_synthetic_stage_v2' not in _loader.sources):
        raise ImportError('use the pinned source launcher')

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

ROOT = Path(os.path.abspath(__file__)).parents[1]
BASE = '3458b930a76e57ceedb91f0014adee37045c528e'
TREE = '67d582e9efcbd77367e236ae57b1e47d83954e5d'
SCOPE = 'public synthetic transaction staging v2; no production authority'
LAUNCHER = 'lexigen-synthetic.py'
PAYLOAD = 'transaction.bin'
MANIFEST = 'manifest.json'
FILES = frozenset((LAUNCHER, PAYLOAD, MANIFEST))
ROUTES = ('verify', 'synthetic-smoke')
SOURCES = {
    LAUNCHER: ('tools/product_synthetic_stage_launcher_v2.py', 'a4e24c11a06dbb6748607640c19416ab22c5ca52', '4fa80a0af606f00989019ddfb41b582ae68d4431c6f21171efdcae768119edf2'),
    PAYLOAD: ('tools/product_synthetic_transaction_v2.py', 'cae6d54e822d07426e1c0f2cee98ccdf06263717', '722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856'),
}
LIMIT = 2**20


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def digest(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest(), hashlib.sha256(raw).hexdigest()


def record(raw):
    blob, sha = digest(raw)
    return dict(bytes=len(raw), git_blob=blob, sha256=sha)


def nonlink(info):
    return not stat.S_ISLNK(info.st_mode) and not (getattr(info, 'st_file_attributes', 0) & 0x400)


def directory(path):
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        require(nonlink(info) and stat.S_ISDIR(info.st_mode), 'unsafe source or stage directory')
    return path.lstat()


def normal_file(info):
    return nonlink(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def read(path):
    directory(path.parent)
    link = path.lstat()
    require(normal_file(link) and 0 < link.st_size <= LIMIT, 'unsafe fixed source')
    before = path.stat()
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        require(normal_file(opened) and os.path.samestat(before, opened), 'source changed before read')
        raw = stream.read(LIMIT + 1)
        after = os.fstat(stream.fileno())
    directory(path.parent)
    final_link = path.lstat()
    require(normal_file(final_link), 'source changed to link')
    final = path.stat()
    for item in (link, before, opened, after, final_link, final):
        require(normal_file(item) and os.path.samestat(before, item) and item.st_size == len(raw) == before.st_size
                and item.st_mtime_ns == before.st_mtime_ns, 'source changed')
    require(before.st_ctime_ns == final.st_ctime_ns and link.st_ctime_ns == final_link.st_ctime_ns
            and opened.st_ctime_ns == after.st_ctime_ns, 'source timestamps changed')
    return raw


def stage():
    """Only creates a new directory under this builder's source root."""
    directory(ROOT)
    captured = {}
    for name, (relative, blob, sha) in SOURCES.items():
        raw = read(ROOT / relative)
        require(digest(raw) == (blob, sha), 'fixed source pin: ' + relative)
        captured[name] = raw
    manifest = dict(schema=1, scope=SCOPE, source_revision=BASE, source_tree=TREE,
                    routes=list(ROUTES), files={k: record(captured[k]) for k in (LAUNCHER, PAYLOAD)},
                    production_authorized=False, legacy_entrypoints_included=False)
    captured[MANIFEST] = canonical(manifest)
    root = Path(tempfile.mkdtemp(prefix='lexigen-public-synthetic-stage-', dir=ROOT))
    identity = directory(root)
    created = []
    try:
        for name in sorted(FILES):
            require(os.path.samestat(identity, directory(root)), 'stage directory changed')
            path = root / name
            with path.open('xb') as output:
                created.append(path)
                output.write(captured[name])
        require(os.path.samestat(identity, directory(root)) and {p.name for p in root.iterdir()} == FILES, 'stage census changed')
        for name, raw in captured.items():
            require(read(root / name) == raw, 'stage output changed')
    except BaseException:
        # Remove only files this builder created, and only if the directory
        # identity is unchanged; never recursively delete a caller path.
        if os.path.samestat(identity, directory(root)):
            for path in created:
                path.unlink(missing_ok=True)
            root.rmdir()
        raise
    return dict(stage=str(root), entrypoint=LAUNCHER, manifest_sha256=digest(captured[MANIFEST])[1],
                launcher_sha256=digest(captured[LAUNCHER])[1], files=sorted(FILES),
                public_synthetic_only=True, production_authorized=False,
                formal_g0_accepted=False, global_execution_enforcement=False,
                legacy_entrypoints_included=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.parse_args()
    try:
        print(json.dumps(stage(), sort_keys=True, allow_nan=False))
        return 0
    except (ValueError, OSError, TypeError, KeyError, AttributeError):
        print(json.dumps(dict(error='synthetic_stage_rejected', production_authorized=False), sort_keys=True))
        return 2


if __name__ == '__main__':
    sys.exit(main())

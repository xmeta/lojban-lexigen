"""Build and run a temporary eight-file read-only lexical stage.

No external destination, DB, model, dictionary, dependency or caller-selected
source. The stage is an owned local test artifact, not a distribution.
"""
import sys
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise RuntimeError('use python -I -B -S')

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

ROOT = Path(os.path.abspath(__file__)).parents[1]
LAUNCHER = 'lexigen-readonly.py'
SCOPE = 'public synthetic lexical read-only stage v3; no production authority'
BASE = 'be2141ff1011a3704ff5845e60236447ec6466f9'
LEXICAL_HEAD = '4f618fe08aeaa2923d6e47d0cd6b90073ea8788a'
ROUTES = ('verify', 'review')
SOURCES = {
    LAUNCHER: ('tools/product_synthetic_readonly_stage_launcher_v3.py', 'ceea823dc4a8103842708854da995cc3bf1d961b', '375a56a3ec1e053e416b5cd05ef8a9c0010639bf16de26512579325c92cb7c38'),
    'lexicon.bin': ('tools/product_synthetic_lexicon_v3.py', '4ad14b2fd2b83168fcbbb092e794a6d8bb4a0bee', '486caaea114a73e67fec67accc5a9a62f115085c7107f94c9c3168fefd179799'),
    'dismissal.bin': ('tools/product_user_query_dismissal_v2.py', 'a4278d62097d66b0d3e1285f339f5bd6e0871367', 'a113216f750d905cd6a4d896aef9d0c859c606133d8b294df1b35f73997808a3'),
    'review.bin': ('tools/product_user_review_view_v2.py', '69aed7502baf2c9481e4e8e0a064e1d81e58a696', '54dd2a1953a2e880319c1f97faf540a38a8952ffacd707c8b542197c5c76d321'),
    'morphology.bin': ('src/morph.rs', 'decec385c4c86ccbc52792fda3e3d510ae2af99b', '81d2fdcfbb24d4ff518922a6c396813d86b9ffc21df2cd32fe812da26f6e3bc6'),
    'search.bin': ('tools/product_synthetic_fts_snapshot_v4.py', '5df6a26d611daf9cb3648622ac4b9f460d43b5aa', '860d9a7d205f0d6a431d3c7e7feeb0443f4396e81963ae5dc894996e38b70287'),
    'store.bin': ('src/store.rs', '30c27039c2b355726fb66e9bc4e9cd1e65d55d15', 'da12afd6f1787939b396929c0efd426a5a75557e857ce8d7034eae33d7ef1270'),
}
FILES = frozenset((*SOURCES, 'manifest.json'))
FLAGS = dict(production_authorized=False, execution_authorized=False,
             mutation_authorized=False, adoption_eligible=False,
             identity_authenticated=False, historical_v2_receipt_authenticated=False,
             actual_morphology_verified=False, actual_dictionary_used=False,
             actual_native_search_verified=False, dictionary_rights_verified=False,
             actual_model_used=False, formal_g0_accepted=False,
             formal_gate=False, freeze=False, freeze_allowed=False,
             gold_set_count=0, redistribution_authorized=False,
             global_execution_enforcement=False, official_admission_executed=False)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest(), hashlib.sha256(raw).hexdigest()


def canonical(doc):
    return (json.dumps(doc, sort_keys=True, ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def nonlink(s):
    return not stat.S_ISLNK(s.st_mode) and not (getattr(s, 'st_file_attributes', 0) & 0x400)


def directory(path):
    for part in (*reversed(path.parents), path):
        s = part.lstat()
        require(nonlink(s) and stat.S_ISDIR(s.st_mode), 'unsafe directory')
    return path.lstat()


def read_fixed(relative, blob, sha):
    path = ROOT / relative
    directory(path.parent)
    before = path.lstat()
    def regular(s):
        return nonlink(s) and stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, getattr(s, 'st_file_attributes', 0))
    require(regular(before) and 0 < before.st_size <= 2**20 and path.resolve() == path, 'unsafe source')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as f:
        opened = os.fstat(f.fileno())
        require(regular(opened) and identity(opened) == identity(before), 'source changed')
        raw = f.read(2**20 + 1)
        after = os.fstat(f.fileno())
        require(regular(after) and identity(opened) == identity(after) and opened.st_ctime_ns == after.st_ctime_ns, 'source changed')
    directory(path.parent)
    final = path.lstat()
    require(regular(final) and identity(before) == identity(final) and final.st_ctime_ns == before.st_ctime_ns
            and len(raw) == before.st_size and digest(raw) == (blob, sha), 'source changed or pin mismatch')
    return raw


def manifest_for(raw):
    files = {}
    for name, content in sorted(raw.items()):
        blob, sha = digest(content)
        files[name] = dict(bytes=len(content), git_blob=blob, sha256=sha)
    return dict(schema=1, scope=SCOPE, base=BASE, lexical_head=LEXICAL_HEAD,
                routes=list(ROUTES), files=files, legacy_entrypoints_included=False, **FLAGS)


@contextmanager
def stage():
    # Capture all fixed bytes before creating the owned artifact. No source executes.
    raw = {name: read_fixed(*pin) for name, pin in SOURCES.items()}
    manifest = canonical(manifest_for(raw))
    with tempfile.TemporaryDirectory(prefix='lexigen-public-readonly-stage-v3-') as tmp:
        root = Path(os.path.abspath(tmp))
        identity = directory(root)
        require(not list(root.iterdir()), 'owned empty stage')
        for name, content in dict(raw, **{'manifest.json': manifest}).items():
            with (root / name).open('xb') as f:
                f.write(content)
        require(os.path.samestat(identity, directory(root)) and {p.name for p in root.iterdir()} == FILES, 'stage census')
        yield root, digest(manifest)[1]


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('mode', choices=ROUTES)
    args = p.parse_args()
    try:
        fixed = ROOT / 'tools/run_product_synthetic_readonly_stage_v3.py'
        require(Path(os.path.abspath(__file__)) == Path(os.path.abspath(sys.argv[0])) == fixed, 'fixed builder entrypoint')
        directory(fixed.parent)
        s = fixed.lstat()
        require(nonlink(s) and stat.S_ISREG(s.st_mode) and s.st_nlink == 1, 'unsafe builder')
        with stage() as (root, pin):
            # Child receives a fixed mode and externally computed manifest pin only.
            return subprocess.run([sys.executable, '-I', '-B', '-S', str(root/LAUNCHER),
                                   args.mode, '--manifest-sha256', pin], cwd=root, check=False).returncode
    except (ValueError, OSError, RuntimeError):
        print(json.dumps(dict(state='REJECTED', **FLAGS), sort_keys=True))
        return 2


if __name__ == '__main__':
    sys.exit(main())

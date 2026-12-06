"""Staged PUBLIC SYNTHETIC ONLY launcher; no legacy or production entrypoint.

Use a trusted interpreter and externally pinned launcher/manifest. The staged
directory contains only this bootstrap, a manifest and inert transaction bytes.
This is an artifact boundary, not a Python or OS sandbox.
"""
import sys

if __name__ != '__main__' or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise RuntimeError('use the staged launcher with python -I -B -S')

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import types

BASE = '3458b930a76e57ceedb91f0014adee37045c528e'
TREE = '67d582e9efcbd77367e236ae57b1e47d83954e5d'
SCOPE = 'public synthetic transaction staging v2; no production authority'
LAUNCHER = 'lexigen-synthetic.py'
PAYLOAD = 'transaction.bin'
MANIFEST = 'manifest.json'
FILES = frozenset((LAUNCHER, PAYLOAD, MANIFEST))
ROUTES = ('verify', 'synthetic-smoke')
TX_PIN = ('cae6d54e822d07426e1c0f2cee98ccdf06263717', '722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856')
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


def unique(pairs):
    value = {}
    for key, item in pairs:
        require(key not in value, 'duplicate manifest key')
        value[key] = item
    return value


def nonlink(info):
    return not stat.S_ISLNK(info.st_mode) and not (getattr(info, 'st_file_attributes', 0) & 0x400)


def directory(path):
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        require(nonlink(info) and stat.S_ISDIR(info.st_mode), 'unsafe stage directory')
    return path.lstat()


def normal_file(info):
    return nonlink(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1


def read(path):
    directory(path.parent)
    link = path.lstat()
    require(normal_file(link) and 0 < link.st_size <= LIMIT, 'unsafe staged file')
    before = path.stat()
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        require(normal_file(opened) and os.path.samestat(before, opened), 'staged file changed before read')
        raw = stream.read(LIMIT + 1)
        after = os.fstat(stream.fileno())
    directory(path.parent)
    final_link = path.lstat()
    require(normal_file(final_link), 'staged file changed to link')
    final = path.stat()
    for item in (link, before, opened, after, final_link, final):
        require(normal_file(item) and os.path.samestat(before, item) and item.st_size == len(raw) == before.st_size
                and item.st_mtime_ns == before.st_mtime_ns, 'staged file changed')
    require(before.st_ctime_ns == final.st_ctime_ns and link.st_ctime_ns == final_link.st_ctime_ns
            and opened.st_ctime_ns == after.st_ctime_ns, 'staged file timestamps changed')
    return raw


def capture(expected_manifest):
    path = Path(os.path.abspath(__file__))
    require(path.name == LAUNCHER and path == Path(os.path.abspath(sys.argv[0])), 'not the staged entrypoint')
    root = path.parent
    identity = directory(root)
    require({p.name for p in root.iterdir()} == FILES, 'stage file census')
    raw = {name: read(root / name) for name in sorted(FILES)}
    require(os.path.samestat(identity, directory(root)) and {p.name for p in root.iterdir()} == FILES, 'stage changed during capture')
    require(type(expected_manifest) is str and re.fullmatch('[0-9a-f]{64}', expected_manifest)
            and digest(raw[MANIFEST])[1] == expected_manifest, 'external manifest pin')
    manifest = json.loads(raw[MANIFEST].decode('ascii'), object_pairs_hook=unique)
    expected = dict(schema=1, scope=SCOPE, source_revision=BASE, source_tree=TREE,
                    routes=list(ROUTES), files={k: record(raw[k]) for k in (LAUNCHER, PAYLOAD)},
                    production_authorized=False, legacy_entrypoints_included=False)
    require(canonical(manifest) == raw[MANIFEST] == canonical(expected), 'stage manifest schema or identity')
    require(digest(raw[PAYLOAD]) == TX_PIN, 'fixed transaction source pin')
    return raw[PAYLOAD]


def flags():
    return dict(public_synthetic_only=True, production_authorized=False,
                execution_authorized=False, mutation_authorized=False,
                formal_g0_accepted=False, upstream_authorization_verified=False,
                identity_authenticated=False, global_execution_enforcement=False,
                legacy_entrypoints_included=False)


def smoke(raw):
    # Capture and verify every staged file before executing any project source.
    # No importable .py alias, filesystem path, or caller-provided command.
    tx = types.ModuleType('_captured_public_synthetic_transaction')
    exec(compile(raw, '<captured synthetic transaction>', 'exec', dont_inherit=True), tx.__dict__)
    sense, word = 'stage-fixture-1', 'melbau'
    original, edited = 'public synthetic first definition', 'public synthetic changed definition'
    revisions = []
    with tx.Sandbox() as owner:
        for i, (action, definition, prior) in enumerate((('adopt', original, None), ('edit', edited, original), ('revoke', edited, edited))):
            command = dict(schema=1, scope=tx.COMMAND_SCOPE, evidence_kind='synthetic', sense_id=sense,
                           action=action, expected_revision=i, word=word, definition=definition,
                           expected_current_definition=prior, candidate_sha256=tx.candidate_digest(word, definition),
                           selected_candidate_sha256=tx.sha(b'fixed stage fixture candidate'))
            for key in ('nonce', 'approval_sha256', 'packet_sha256', 'action_sha256', 'runtime_input_binding_sha256'):
                command[key] = tx.sha(('fixed-stage-fixture/' + str(i) + '/' + key).encode('ascii'))
            data = tx.canonical(command)
            pin = tx.sha(data)
            permit, permit_pin = owner.permit(data, pin)
            result = owner.connect().apply(data, pin, permit, permit_pin)
            history = owner.connect().history(sense)
            lookup = owner.connect().lookup(word)
            require(result['synthetic_transaction_committed'] is True and result['revision'] == i + 1
                    and len(history) == i + 1 and history[-1]['action'] == tx.ACTIONS[action], 'synthetic smoke history')
            require((lookup is None) if action == 'revoke' else (lookup is not None and lookup['definition'] == definition and lookup['revision'] == i + 1), 'synthetic smoke lookup')
            revisions.append(dict(operation=action, revision=i + 1, lookup_present=lookup is not None))
    return revisions


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error('duplicate option')
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--verify', action=Once, nargs=0)
    modes.add_argument('--synthetic-smoke', action=Once, nargs=0)
    parser.add_argument('--manifest-sha256', required=True, action=Once)
    args = parser.parse_args()
    try:
        raw = capture(args.manifest_sha256)
        result = dict(scope=SCOPE, manifest_verified=True, fixed_source_verified=True, **flags())
        if args.synthetic_smoke:
            result.update(synthetic_smoke_completed=True, revisions=smoke(raw))
        else:
            result.update(synthetic_smoke_completed=False)
        print(json.dumps(result, sort_keys=True, allow_nan=False))
        return 0
    except (ValueError, OSError, TypeError, KeyError, AttributeError, RuntimeError, RecursionError, OverflowError):
        print(json.dumps(dict(scope=SCOPE, error='staged_entrypoint_or_evidence_rejected', **flags()), sort_keys=True))
        return 2


sys.exit(main())

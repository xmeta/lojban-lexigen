"""Read-only lexical review stage; in-memory synthetic FTS, no persistent DB.

Trusted bootstrap and externally supplied manifest pin are the trust boundary.
The only Python filename is this launcher; captured source members are inert.
This is not an OS sandbox, a distribution permission or a production admission.
"""
import sys
if __name__ != '__main__' or not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise RuntimeError('use the fixed staged launcher with python -I -B -S')

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import types

SCOPE = 'public synthetic lexical read-only stage v3; no production authority'
BASE = 'be2141ff1011a3704ff5845e60236447ec6466f9'
LEXICAL_HEAD = '4f618fe08aeaa2923d6e47d0cd6b90073ea8788a'
LAUNCHER = 'lexigen-readonly.py'
MANIFEST = 'manifest.json'
ROUTES = ('verify', 'review')
PINS = {
    'lexicon.bin': ('4ad14b2fd2b83168fcbbb092e794a6d8bb4a0bee', '486caaea114a73e67fec67accc5a9a62f115085c7107f94c9c3168fefd179799'),
    'dismissal.bin': ('a4278d62097d66b0d3e1285f339f5bd6e0871367', 'a113216f750d905cd6a4d896aef9d0c859c606133d8b294df1b35f73997808a3'),
    'review.bin': ('69aed7502baf2c9481e4e8e0a064e1d81e58a696', '54dd2a1953a2e880319c1f97faf540a38a8952ffacd707c8b542197c5c76d321'),
    'morphology.bin': ('decec385c4c86ccbc52792fda3e3d510ae2af99b', '81d2fdcfbb24d4ff518922a6c396813d86b9ffc21df2cd32fe812da26f6e3bc6'),
    'search.bin': ('93fb7b78f898b92c32a4e97a602e0461fedda252', 'dfabaa1f9d3a14b9b8e4576acc7cd33a85ad86ce551d5033d3cbea1358583fc7'),
    'store.bin': ('53a26e3c0c6725d5ef09c6fe3ccf8c6e227e7237', '29b11cf2585996c270c262d37ce31b7cb076516b62f09131f4392939b86c0850'),
}
FILES = frozenset((LAUNCHER, MANIFEST, *PINS))
LIMIT = 2**20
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


def record(raw):
    blob, sha = digest(raw)
    return dict(bytes=len(raw), git_blob=blob, sha256=sha)


def canonical(doc):
    return (json.dumps(doc, sort_keys=True, ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def unique(items):
    result = {}
    for key, value in items:
        require(key not in result, 'duplicate manifest key')
        result[key] = value
    return result


def nonlink(st):
    return not stat.S_ISLNK(st.st_mode) and not (getattr(st, 'st_file_attributes', 0) & 0x400)


def directory(path):
    for item in (*reversed(path.parents), path):
        st = item.lstat()
        require(nonlink(st) and stat.S_ISDIR(st.st_mode), 'unsafe directory')
    return path.lstat()


def read(path):
    directory(path.parent)
    before = path.lstat()
    def regular(s):
        return nonlink(s) and stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, getattr(s, 'st_file_attributes', 0))
    require(regular(before) and 0 < before.st_size <= LIMIT and path.resolve() == path, 'unsafe staged file')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as f:
        a = os.fstat(f.fileno())
        require(regular(a) and identity(a) == identity(before), 'source changed before read')
        raw = f.read(LIMIT + 1)
        b = os.fstat(f.fileno())
        require(regular(b) and identity(a) == identity(b) and a.st_ctime_ns == b.st_ctime_ns, 'source changed in read')
    directory(path.parent)
    after = path.lstat()
    require(regular(after) and identity(before) == identity(after) and before.st_ctime_ns == after.st_ctime_ns
            and len(raw) == before.st_size, 'source changed after read')
    return raw


def manifest_for(raw):
    return dict(schema=1, scope=SCOPE, base=BASE, lexical_head=LEXICAL_HEAD,
                routes=list(ROUTES), files={k: record(raw[k]) for k in sorted(raw)},
                legacy_entrypoints_included=False, **FLAGS)


def capture(pin):
    path = Path(os.path.abspath(__file__))
    require(path.name == LAUNCHER and path == Path(os.path.abspath(sys.argv[0])), 'fixed entrypoint')
    root = path.parent
    before = directory(root)
    require({p.name for p in root.iterdir()} == FILES, 'stage file census')
    raw = {name: read(root / name) for name in sorted(FILES)}
    require(os.path.samestat(before, directory(root)) and {p.name for p in root.iterdir()} == FILES, 'stage changed')
    require(re.fullmatch('[0-9a-f]{64}', pin) and digest(raw[MANIFEST])[1] == pin, 'external manifest pin')
    doc = json.loads(raw.pop(MANIFEST).decode('ascii'), object_pairs_hook=unique)
    require(canonical(doc) == canonical(manifest_for(raw)) and canonical(doc) == read(root / MANIFEST), 'manifest identity')
    require(all(digest(raw[k]) == p for k, p in PINS.items()), 'fixed source pins')
    return raw


def offline(event, args):
    # Only the fixed in-memory SQLite index is used. No persistent database.
    if event.startswith('sqlite3.'):
        if event=='sqlite3.connect' and args==(':memory:',):
            return
        if event=='sqlite3.connect/handle':
            return
        raise PermissionError('read-only review SQLite boundary')
    if (event.startswith(('socket.', 'subprocess.', 'ctypes.'))
            or event in ('os.system', 'os.exec', 'os.posix_spawn', 'os.fork', 'os.forkpty',
                         'os.remove', 'os.rename', 'os.mkdir', 'os.rmdir', 'os.link', 'os.symlink')):
        raise PermissionError('read-only review boundary')
    if event == 'open':
        flags = args[2]
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise PermissionError('read-only review boundary')


def load(raw, name):
    module = types.ModuleType('_captured_' + name)
    exec(compile(raw, '<captured ' + name + '>', 'exec', dont_inherit=True), module.__dict__)
    return module


def emit(state, **fields):
    print(json.dumps(dict(状態=state, **fields, **FLAGS), ensure_ascii=False, allow_nan=False, sort_keys=True), flush=True)


def line(lex):
    raw = sys.stdin.buffer.readline(4097)
    require(0 < len(raw) <= 4096 and raw.endswith(b'\n'), 'bounded input line')
    return lex.text(raw.decode('utf8').removesuffix('\n').removesuffix('\r'), 512)


def review(raw):
    sys.addaudithook(offline)
    lex = load(raw['lexicon.bin'], 'lexicon')
    policy = load(raw['dismissal.bin'], 'dismissal')
    view = load(raw['review.bin'], 'review')
    search = load(raw['search.bin'], 'search')
    try:
        with search.Snapshot(lex,raw['store.bin']) as index:
            return review_index(lex,policy,view,index)
    except search.sqlite3.Error as exc:
        # An unavailable/broken FTS engine is a denied read, not an
        # invitation to fall back to an unverified search or mutate a DB.
        raise ValueError('synthetic FTS unavailable or inconsistent') from exc


def review_index(lex,policy,view,index):
    emit('検索待ち', 案内='公開合成語彙8語の隔離閲覧。正式admission・永続DB操作なし。',検索方式='合成FTS5/BM25')
    baseline = index.resolve(line(lex))
    rows = [dict(candidate_id='s'+str(i), row=r, definition_evidence=[baseline['provenance'][i]], approval=False, manifests=[])
            for i, r in enumerate(baseline['existing'])]
    shown = view.rows(rows) if rows else []
    if baseline['exact']:
        emit('既存語優先', 候補=shown, 生成=False)
        return 0
    if not baseline['components'] or not rows:
        emit('未対応', 候補=shown, 生成=False)
        return 2
    emit('既存候補レビュー', 候補=shown, 案内='「既存 s番号」または全件「除外 s番号 ...」、中止「拒否」')
    answer = line(lex)
    if answer == '拒否':
        emit('拒否')
        return 2
    if answer.startswith('既存 '):
        selected = [r for r in shown if answer == '既存 '+r['候補ID']]
        require(len(selected) == 1, 'existing choice')
        emit('既存語選択', 候補=selected, 生成=False)
        return 0
    parts = answer.split(' ')
    require(parts[0] == '除外' and index.resolve(baseline['query']) == baseline, 'fresh reviewed baseline')
    roots = [dict(id='r'+str(i), row=lex.row(w)) for i, w in enumerate(baseline['components'])]
    request = dict(query=baseline['query'], existing=[dict(id=x['candidate_id'], row=x['row']) for x in rows], roots=roots)
    rp = lex.sha(lex.canonical(dict(scope=SCOPE, fixture_sha256=lex.fixture_digest(), request=request, baseline=baseline)))
    base = dict(request=request, request_sha256=rp, index_status='validated_index',
                result=dict(outcome='ambiguous', model_status='not_requested', approval_status='unapproved',
                            new_candidates=[], existing_candidates=rows, semantic_status='unknown',
                            place_status='unknown', syntax_status='unknown'))
    reviewed = policy.canonical(base)
    ep = lex.sha(lex.canonical(dict(scope=SCOPE, baseline_sha256=lex.sha(reviewed))))
    selection = policy.canonical(dict(scope=policy.SCOPE, request_sha256=rp, baseline_evidence_sha256=ep,
        baseline_request_sha256=rp, baseline_stdout_sha256=lex.sha(reviewed), mode='compose',
        dismissed_existing_ids=parts[1:], ids=[x['id'] for x in roots],
        relation='構成順のみ、関係未検証', definition=baseline['query']))
    result = policy.prepare(selection, reviewed_baseline_raw=reviewed, fresh_baseline_raw=policy.canonical(base),
                            request_sha256=rp, baseline_evidence_sha256=ep, selection_sha256=lex.sha(selection))
    require(result['adoption_eligible'] is False and result['approval_status']=='unapproved', 'dismissal authority')
    candidates = [c for c in lex.generate(baseline['components']) if c['word'] not in lex.WORDS]
    require(candidates and all(lex.validate_candidate(c, baseline['components']) for c in candidates), 'bounded morphology')
    emit('生成候補閲覧', 候補=[view.candidate(c) for c in candidates],
         構成語義=[lex.row(w) for w in baseline['components']], 意味='未確定', 項構造='未確定',
         構文='未確定', 案内='閲覧のみ。採用・編集・取消・承認・復旧の入口はありません。')
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('mode', choices=ROUTES)
    parser.add_argument('--manifest-sha256', required=True)
    args = parser.parse_args()
    try:
        sys.stdout.reconfigure(encoding='utf8', errors='strict')
        raw = capture(args.manifest_sha256)
        if args.mode == 'verify':
            emit('検証済み', 固定ファイル数=len(FILES), 旧入口同梱=False)
            return 0
        return review(raw)
    except (ValueError, TypeError, KeyError, OSError, RuntimeError, UnicodeError, RecursionError, OverflowError):
        emit('拒否', 案内='隔離stageまたは入力の検証に失敗。操作権限なし。')
        return 2


if __name__ == '__main__':
    sys.exit(main())

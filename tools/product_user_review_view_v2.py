"""Read-only presentation of pinned v2 packets; no operational validation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata

ADOPT = 'current-Q nonexact dismissal local adoption v2; unpublished candidate snapshot'
LIFECYCLE = 'current-Q nonexact dismissal bounded lifecycle v2; unpublished snapshot'
COMMON = set('scope attempt pins sources base_db_sha256 product_elf_sha256 dismissed_existing_ids existing_candidates approval_status semantic_status place_status syntax_status'.split())
ADOPTION = COMMON | set('resolve_receipt request request_sha256 corpus_sha256 provenance_sha256 baseline_sha256 replay_sha256 decision_sha256 query candidates component_evidence grounded_detail_drafts proposed_definition'.split())
CHANGE = COMMON | set('step prior_scope query_scope operation new_definition current history_prefix row_id'.split())


def require(ok):
    if not ok:
        raise ValueError('unsupported review packet')


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result)
        result[k] = v
    return result


def canonical(doc):
    return (json.dumps(doc, sort_keys=True, allow_nan=False) + '\n').encode('ascii')


def string(s):
    require(isinstance(s, str) and bool(s.strip()) and len(s) <= 4096)
    return s


def rows(items):
    require(isinstance(items, list) and 0 < len(items) <= 100)
    result = []
    for item in items:
        require(isinstance(item, dict) and set(item) == {'candidate_id', 'row', 'definition_evidence', 'approval', 'manifests'})
        row = item['row']
        require(isinstance(row, dict) and set(row) == {'source_id', 'sense_id', 'word', 'language', 'kind', 'gloss'})
        result.append({'候補ID': string(item['candidate_id']), '語': string(row['word']), '語義': string(row['gloss']), '出典': string(row['source_id']), '語義ID': string(row['sense_id'])})
    require(len({x['候補ID'] for x in result}) == len(result))
    return result


def candidate(c):
    require(isinstance(c, dict) and set(c) == {'word', 'components', 'rafsi', 'score'})
    components, rafsi = c['components'], c['rafsi']
    require(isinstance(components, list) and isinstance(rafsi, list) and 2 <= len(components) == len(rafsi) <= 6)
    require(type(c['score']) in (int, float))
    return {'語': string(c['word']), '構成語': [string(x) for x in components], 'rafsi': [string(x) for x in rafsi], 'スコア': c['score']}


def view(raw, expected_sha256):
    """Return Japanese display data from bytes, never an approval or command."""
    require(type(raw) is bytes and 0 < len(raw) <= 2**20 and isinstance(expected_sha256, str) and re.fullmatch('[0-9a-f]{64}', expected_sha256) and hashlib.sha256(raw).hexdigest() == expected_sha256)
    try:
        p = json.loads(raw.decode('ascii'), object_pairs_hook=unique)
        require(isinstance(p, dict) and canonical(p) == raw)
        adopt = p.get('scope') == ADOPT
        require((adopt or p.get('scope') == LIFECYCLE) and set(p) == (ADOPTION if adopt else CHANGE))
        require(type(p['attempt']) is int and p['attempt'] > 0)
        require(all(p[k] == 'unknown' for k in ('semantic_status', 'place_status', 'syntax_status')))
        require(p['approval_status'] == ('unapproved' if adopt else 'approved_local_only'))
        existing = rows(p['existing_candidates'])
        ids = p['dismissed_existing_ids']
        require(isinstance(ids, list) and len(ids) == len(existing) and set(ids) == {r['候補ID'] for r in existing})
        out = {'表示範囲': '外部ハッシュ一致・内容と来歴は未検証。閲覧専用。操作権限なし。', '意味': '未確定', '項構造': '未確定', '構文': '未確定', '除外候補': existing, '操作承認': '未確認'}
        if adopt:
            receipt = p['resolve_receipt']
            require(receipt['scope'] == 'current-Q nonexact dismissal resolve v2; non-LLM; no adoption' and receipt['explicit_dismissal'] is True)
            require(all(receipt[k] is False for k in ('approval', 'adoption_eligible', 'auto_published', 'fallback')))
            rr = receipt['result']['result']
            require(rr['outcome'] == 'ambiguous' and rr['approval_status'] == 'unapproved' and rr['model_requested_decision'] == 'compose')
            for a, b in (('candidates', 'new_candidates'), ('existing_candidates', 'existing_candidates'), ('proposed_definition', 'proposed_definition'), ('component_evidence', 'component_evidence'), ('grounded_detail_drafts', 'grounded_detail_drafts')):
                require(p[a] == rr[b])
            require(ids == receipt['dismissal']['dismissed_existing_ids'])
            q = string(p['query'])
            require(isinstance(p['request'], dict) and p['request'].get('query') == q)
            require(receipt['inputs']['v1_inputs']['request'] == p['request'] and receipt['result']['request']['query'] == q)
            require(receipt['result']['request']['hints'] == p['request']['hints'] and receipt['result']['request']['retrieval'] == p['request']['retrieval'])
            require(not any(q in (r['語'], r['語義']) for r in existing))
            require(isinstance(p['candidates'], list) and 0 < len(p['candidates']) <= 100)
            generated = [candidate(c) for c in p['candidates']]
            require(len({c['語'] for c in generated}) == len(generated))
            out.update({'操作案': '採用', '検索語': q, '生成候補': generated, '構成語の語義': rows(p['component_evidence']), '提案語義': string(p['proposed_definition']), '現行': None, '候補の状態': '未承認'})
        else:
            step, op, cur = p['step'], p['operation'], p['current']
            require(type(step) is int and step in (1, 2) and op in ('edit', 'revoke') and (step == 1 or op == 'revoke'))
            prefix = p['history_prefix']
            require(isinstance(prefix, list) and len(prefix) == step and prefix[-1] == cur)
            for i, rev in enumerate(prefix, 1):
                require(isinstance(rev, dict) and set(rev) == {'sense_id', 'revision', 'action', 'word', 'definition', 'evidence'})
                require(type(rev['revision']) is int and rev['revision'] == i and rev['action'] == ('approved' if i == 1 else 'edited'))
                require(all(rev[k] == cur[k] for k in ('sense_id', 'word', 'evidence')))
                string(rev['definition'])
            ev = cur['evidence']
            require(ev['semantic_status'] == ev['place_status'] == 'unknown')
            c = candidate(ev['candidate'])
            require(c['語'] == string(cur['word']))
            new = p['new_definition']
            require((op == 'revoke' and new is None) or (op == 'edit' and string(new) != cur['definition']))
            out.update({'操作案': '編集' if op == 'edit' else '取消', '検索語': None, '語義ID': string(cur['sense_id']), '対象候補': c, '現行': {'版': step, '語義': cur['definition'], '状態': 'ローカル承認済との記載（未検証）'}, '変更案': {'版': step + 1, '語義': new, '状態': '編集予定' if op == 'edit' else '取消予定（履歴語義は現行と同じ）'}})
        return out
    except (KeyError, TypeError, UnicodeError, RecursionError) as exc:
        raise ValueError('unsupported review packet') from exc


def render(raw, expected_sha256):
    """Japanese JSON with terminal controls, format and bidi characters escaped."""
    value = json.dumps(view(raw, expected_sha256), ensure_ascii=False, indent=2, allow_nan=False)
    return ''.join(json.dumps(c, ensure_ascii=True)[1:-1] if unicodedata.category(c) in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp') and c != '\n' else c for c in value)


def read_packet(path):
    path = Path(os.path.abspath(path))
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not (getattr(info, 'st_file_attributes', 0) & 0x400))
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 2**20)
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        require(stat.S_ISREG(opened.st_mode) and os.path.samestat(before, opened))
        data = stream.read(2**20 + 1)
        after = os.fstat(stream.fileno())
    final_link = path.lstat()
    final = path.stat()
    for s in (opened, after, final_link, final):
        require(stat.S_ISREG(s.st_mode) and not (getattr(s, 'st_file_attributes', 0) & 0x400) and os.path.samestat(before, s) and before.st_size == s.st_size == len(data) and before.st_mtime_ns == s.st_mtime_ns)
    # Windows path and descriptor timestamps may differ for the same file.
    require(before.st_ctime_ns == final.st_ctime_ns and opened.st_ctime_ns == after.st_ctime_ns)
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description='v2 レビュー packet の閲覧専用表示（内容・来歴未検証、操作権限なし）', allow_abbrev=False)
    parser.add_argument('--packet', required=True, action='append')
    parser.add_argument('--packet-sha256', required=True, action='append')
    args = parser.parse_args(argv)
    try:
        require(len(args.packet) == len(args.packet_sha256) == 1)
        print(render(read_packet(args.packet[0]), args.packet_sha256[0]))
        return 0
    except (ValueError, OSError):
        print('表示できません：packet の形式、ファイルまたは外部ハッシュを確認してください。', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())

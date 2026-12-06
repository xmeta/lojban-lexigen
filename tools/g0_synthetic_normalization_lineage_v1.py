"""Pure fixed synthetic normalizer lineage; no real dictionary or rights."""
import hashlib
import json
import os
from pathlib import Path
import stat
import types

ROOT = Path(__file__).absolute().parent
NAME = 'normalize_community.py'
PIN = ('aa739904298e1674a34881b75bc1b76236a2e19e',
       '17578d1717f0c3aca739a1a2ac987549dacfa4988c0a7e952fc0f5521222ce0f')
SCOPE = 'fixed constructed community normalization lineage v1; no actual data or authority'
LANG = {'ja': 'LS-JA', 'en': 'LL-EN'}
RETAINED = ('definition_id', 'word', 'word_type', 'definition')
COMPARISON_ONLY = ('notes', 'score', 'gloss_keywords', 'place_keywords',
                   'etymology', 'jargon', 'selmaho', 'rafsi', 'experimental_rafsi')
FLAGS = dict(actual_dictionary_used=False, actual_comparison=None,
             actual_derivation_verified=False, rights_authenticated=False,
             comparison_authorized=False, production_authorized=False,
             execution_authorized=False, redistribution_authorized=False,
             formal_g0_accepted=False, formal_gate=False, freeze=False,
             freeze_allowed=False, gold_set_count=0)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf8')


def fixed():
    path = ROOT / NAME
    for part in (*reversed(path.parents), path):
        s = part.lstat()
        require(not stat.S_ISLNK(s.st_mode) and
                not getattr(s, 'st_file_attributes', 0) & 0x400, 'source link')
    before = path.lstat()
    def identity(s):
        return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, getattr(s, 'st_file_attributes', 0)
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1 and 0 < before.st_size <= 65536, 'source file')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as f:
        a = os.fstat(f.fileno())
        require(a.st_nlink == 1 and identity(a) == identity(before), 'source changed')
        raw = f.read(65537)
        b = os.fstat(f.fileno())
        require(b.st_nlink == 1 and identity(a) == identity(b)
                and a.st_ctime_ns == b.st_ctime_ns, 'source changed')
    after = path.lstat()
    require(after.st_nlink == 1 and identity(after) == identity(before)
            and after.st_ctime_ns == before.st_ctime_ns and len(raw) == before.st_size, 'source changed')
    require((hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
             sha(raw)) == PIN, 'source pin')
    return raw


def normalizer():
    raw = fixed()
    m = types.ModuleType('_fixed_synthetic_community_normalizer')
    m.__file__ = str(ROOT / NAME)
    exec(compile(raw, m.__file__, 'exec', dont_inherit=True), m.__dict__)
    return m


def fixture(language):
    require(type(language) is str and language in LANG, 'fixture language')
    labels = ('合成定義一', '合成定義二', '合成定義三') if language == 'ja' else (
        'constructed definition one', 'constructed definition two', 'constructed definition three')
    def row(i, word, kind, definition):
        return dict(definition_id=i, word=word, word_type=kind, definition=definition,
                    notes='synthetic omitted notes', score=1, gloss_keywords=[],
                    place_keywords=[], etymology=None, jargon=None, selmaho=None,
                    rafsi=[], experimental_rafsi=[], user={'name': 'invented omitted field'})
    return [row(1, 'melbi', 'gismu', '  ' + labels[0] + ' '),
            row(2, 'melbi', 'gismu', labels[1]),
            row(3, 'nanmu', 'gismu', labels[2]),
            row(4, 'coi', 'cmavo', 'synthetic excluded kind'),
            row(5, 'bad word', 'gismu', 'synthetic invalid shape'),
            row(6, 'logji', 'gismu', '  ')]


def expected(language):
    labels = ('合成定義一', '合成定義二', '合成定義三') if language == 'ja' else (
        'constructed definition one', 'constructed definition two', 'constructed definition three')
    # Independent fixture oracle, not a second implementation of normalize().
    rows = [dict(source_id=LANG[language], sense_id=language + ':' + str(i),
                 word=w, language=language, kind='gismu', gloss=g)
            for i,w,g in zip((1,2,3), ('melbi','melbi','nanmu'), labels)]
    counts = dict(input_count=6, unique_definition_ids=6, accepted_count=3,
                  accepted_by_kind={'gismu':3}, rejected_count=3,
                  rejection_reasons={'excluded_word_type':1,'conservative_word_shape':1,'invalid_definition':1})
    return rows, counts


def execute_fixture(language, input_bytes, input_sha256):
    # No untrusted corpus is decoded or passed to the old normalizer.
    require(type(input_bytes) is bytes and input_bytes == canonical(fixture(language))
            and type(input_sha256) is str and sha(input_bytes) == input_sha256, 'fixed synthetic input')
    m = normalizer()
    data = m.read_json(input_bytes)
    rows, audit = m.normalize(data, language)
    erows, ecounts = expected(language)
    require(canonical(rows) == canonical(erows) and canonical(audit) == canonical(ecounts), 'normalizer result')
    output = m.json_bytes(rows)
    independent = (json.dumps(erows, ensure_ascii=False, sort_keys=True, indent=2,
                              allow_nan=False) + '\n').encode('utf8')
    require(output == independent, 'normalized bytes')
    require(fixed() and len(rows) == 3, 'fixed source postcheck')
    status = ('retained','retained','retained','excluded_word_type',
              'conservative_word_shape','invalid_definition')
    dispositions = [dict(definition_id=i, source_row_sha256=sha(canonical(row)),
                         disposition=status[i-1],
                         normalized_row_sha256=sha(canonical(rows[i-1])) if i<=3 else None)
                    for i,row in enumerate(data,1)]
    receipt = canonical(dict(scope=SCOPE, schema=1, language=language,
        synthetic_input_sha256=input_sha256, normalized_output_sha256=sha(output),
        normalizer_git_blob=PIN[0], normalizer_sha256=PIN[1], retained_source_fields=list(RETAINED),
        comparison_only_fields=list(COMPARISON_ONLY), audit=audit, dispositions=dispositions,
        **FLAGS))
    return output, receipt


def validate(*, language, input_bytes, input_sha256, output_bytes, output_sha256,
             receipt_bytes, receipt_sha256):
    out, receipt = execute_fixture(language, input_bytes, input_sha256)
    require(type(output_bytes) is bytes and output_bytes == out
            and type(output_sha256) is str and sha(output_bytes) == output_sha256, 'normalized output binding')
    require(type(receipt_bytes) is bytes and receipt_bytes == receipt
            and type(receipt_sha256) is str and sha(receipt_bytes) == receipt_sha256, 'normalization receipt binding')
    return dict(scope=SCOPE, synthetic_normalization_lineage_verified=True,
                synthetic_normalized_bytes_verified=True, language=language,
                retained_source_fields=4, comparison_only_fields=9,
                input_rows=6, retained_rows=3, excluded_rows=3, **FLAGS)


def bundle(language):
    raw = canonical(fixture(language))
    out, receipt = execute_fixture(language, raw, sha(raw))
    return dict(language=language, input_bytes=raw, input_sha256=sha(raw),
                output_bytes=out, output_sha256=sha(out),
                receipt_bytes=receipt, receipt_sha256=sha(receipt))


def main():
    import argparse
    import sys
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--fixture', choices=tuple(LANG), required=True)
    a = p.parse_args()
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, 'isolated interpreter')
        print(json.dumps(validate(**bundle(a.fixture)), sort_keys=True, allow_nan=False))
        return 0
    except (ValueError, TypeError, OSError, RuntimeError, UnicodeError):
        print(json.dumps(dict(status='REJECTED', **FLAGS), sort_keys=True))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

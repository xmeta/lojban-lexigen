"""Exact public synthetic snapshot, stdlib FTS5 and a bounded port of Store::search.

The pinned Rust source documents the contract; Rust is not run. This is not
the real dictionary, full Unicode tokenizer equivalence, or semantic evidence.
No filesystem DB, arbitrary rows, caller path, native binary or authority.
"""
import hashlib
import json
import sqlite3

SCOPE = 'public synthetic SQLite lexical snapshot v4; no production authority'
STORE_BLOB = '53a26e3c0c6725d5ef09c6fe3ccf8c6e227e7237'
STORE_SHA = '29b11cf2585996c270c262d37ce31b7cb076516b62f09131f4392939b86c0850'
FIXTURE_SHA = '1af0896b9a45119981c6abc97b6abb536557c32f474b6993ab32610000edded1'
ROWS_SHA = '9dd9ea65a50f1895d621f7b1e23f4344f4fee0608c66beda75993f26164d6af5'
WORDS = ('bangu','girzu','logji','lojbaugri','melbi','namcu','nanmu','zbasu')
FIELDS = frozenset(('source_id','sense_id','word','language','kind','gloss'))


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',',':'), allow_nan=False).encode('utf8')


def unique(items):
    d = {}
    for k,v in items:
        require(k not in d, 'duplicate JSON key')
        d[k] = v
    return d


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= 16384, 'bounded JSON')
    doc = json.loads(raw.decode('utf8'), object_pairs_hook=unique,
                     parse_constant=lambda v: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
    require(canonical(doc) == raw, 'canonical JSON')
    return doc


def manifest_for(raw):
    return dict(schema=1, scope=SCOPE, row_count=8, rows_sha256=sha(raw),
                source_id='public-synthetic-v3', language='ja',
                fixture_sha256=FIXTURE_SHA, store_source_git_blob=STORE_BLOB,
                store_source_sha256=STORE_SHA, rights_status='synthetic_only_not_a_rights_decision',
                dictionary_rights_verified=False, actual_dictionary_used=False,
                production_authorized=False, redistribution_authorized=False)


def validate(rows_raw, manifest_raw, manifest_sha256):
    require(type(manifest_sha256) is str and sha(manifest_raw)==manifest_sha256, 'manifest pin')
    rows = decode(rows_raw)
    manifest = decode(manifest_raw)
    require(sha(rows_raw)==ROWS_SHA and canonical(manifest_for(rows_raw))==manifest_raw, 'fixed snapshot')
    require(type(rows) is list and len(rows)==8, 'row census')
    for row,word in zip(rows,WORDS):
        require(type(row) is dict and set(row)==FIELDS and all(type(v) is str and v for v in row.values())
                and row['word']==word and row['source_id']=='public-synthetic-v3'
                and row['sense_id']=='fixture-'+word and row['language']=='ja'
                and row['kind']==('lujvo' if word=='lojbaugri' else 'gismu'), 'row identity')
    return rows,manifest


def fixture(lex, store_source):
    require(type(store_source) is bytes and sha(store_source)==STORE_SHA
            and hashlib.sha1(b'blob '+str(len(store_source)).encode()+b'\0'+store_source).hexdigest()==STORE_BLOB,
            'fixed Rust store contract')
    require(lex.fixture_digest()==FIXTURE_SHA and tuple(sorted(lex.WORDS))==WORDS, 'fixed lexical fixture')
    raw=canonical([lex.row(w) for w in WORDS])
    manifest=canonical(manifest_for(raw))
    validate(raw,manifest,sha(manifest))
    return raw,manifest,sha(manifest)


def tokens(s):
    # Public Rust store.rs tokens(): Japanese ranges split into code points;
    # other alphanumerics coalesce, all other characters are separators.
    out=[];current=[]
    for ch in s.lower():
        cp=ord(ch)
        if 0x3040<=cp<=0x30ff or 0x3400<=cp<=0x9fff or 0xf900<=cp<=0xfaff:
            if current:
                out.append(''.join(current));current=[]
            out.append(ch)
        elif ch.isalnum():
            current.append(ch)
        elif current:
            out.append(''.join(current));current=[]
    if current:
        out.append(''.join(current))
    return out


class Snapshot:
    """Private in-memory fixture index, sealed read-only after initial loading."""
    def __init__(self, lex, store_source):
        self._lex=lex
        raw,m,p=fixture(lex,store_source)
        rows,self._manifest=validate(raw,m,p)
        self._manifest_pin=p
        self._db=sqlite3.connect(':memory:')
        try:
            self._db.executescript('PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF;'
                'CREATE TABLE senses(id INTEGER PRIMARY KEY, source_id TEXT, sense_id TEXT UNIQUE,'
                'word TEXT UNIQUE, language TEXT, kind TEXT, gloss TEXT);'
                'CREATE VIRTUAL TABLE search_fts USING fts5(tokens);')
            for i,r in enumerate(rows,1):
                self._db.execute('INSERT INTO senses VALUES(?,?,?,?,?,?,?)',
                    (i,*(r[k] for k in ('source_id','sense_id','word','language','kind','gloss'))))
                self._db.execute('INSERT INTO search_fts(rowid,tokens) VALUES(?,?)',
                    (i,' '.join(tokens(r['word']+' '+r['gloss']))))
            self._db.commit()
            self._db.execute('PRAGMA query_only=ON')
            self._validate_index()
        except BaseException:
            self._db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self._db.close()

    def _validate_index(self):
        require(self._db.execute('PRAGMA query_only').fetchone()==(1,), 'query-only index')
        require(self._db.execute('PRAGMA database_list').fetchall()==[(0,'main','')], 'no external database')
        require(self._db.execute('SELECT COUNT(*) FROM senses').fetchone()==(8,), 'row census')
        require(self._db.execute('SELECT COUNT(*) FROM search_fts').fetchone()==(8,), 'FTS census')
        records=self._db.execute('SELECT source_id,sense_id,word,language,kind,gloss FROM senses ORDER BY source_id,sense_id').fetchall()
        rows=[dict(zip(('source_id','sense_id','word','language','kind','gloss'),r)) for r in records]
        require(sha(canonical(rows))==ROWS_SHA, 'row content')
        fts=self._db.execute('SELECT s.word,s.gloss,f.tokens FROM senses s JOIN search_fts f ON f.rowid=s.id ORDER BY s.id').fetchall()
        require(len(fts)==8 and all(t==' '.join(tokens(w+' '+g)) for w,g,t in fts), 'FTS content')

    def resolve(self, query):
        self._lex.text(query)
        self._validate_index()
        expr=' OR '.join('"'+t+'"' for t in tokens(query))
        # Generated tokens only enter MATCH, never raw user FTS syntax.
        results=[] if not expr else self._db.execute(
            'SELECT source_id,sense_id,word,language,kind,gloss FROM senses '
            'LEFT JOIN (SELECT rowid,bm25(search_fts) AS score FROM search_fts '
            'WHERE search_fts MATCH ?1 LIMIT -1) f ON f.rowid=senses.id '
            'WHERE (word=?2 OR gloss=?2 OR f.rowid IS NOT NULL) '
            'ORDER BY CASE WHEN word=?2 THEN 0 WHEN gloss=?2 THEN 1 ELSE 2 END,'
            'f.score,source_id,sense_id LIMIT ?3',(expr,query,8)).fetchall()
        rows=[dict(zip(('source_id','sense_id','word','language','kind','gloss'),r)) for r in results]
        require(len({r['sense_id'] for r in rows})==len(rows) and all(r['word'] in WORDS for r in rows),'hit census')
        # Same known-root whole-input parser; no inference from loose FTS hits.
        base=self._lex.search(query)
        exact=[r['word'] for r in rows if query in (r['word'],r['gloss'])]
        require(set(exact)==set(base['exact']), 'exact search parity')
        # Keep the entire returned FTS candidate census. Every known substring
        # candidate must be present; no hidden omission for composition.
        require(set(r['word'] for r in base['existing'])<=set(r['word'] for r in rows), 'candidate census')
        self._validate_index()
        return dict(scope=SCOPE, query=query, fixture_sha256=FIXTURE_SHA, snapshot_sha256=ROWS_SHA,
                    manifest_sha256=self._manifest_pin, exact=exact, existing=rows,
                    components=base['components'],
                    provenance=[dict(source_id=r['source_id'],sense_id=r['sense_id'],
                                     row_sha256=sha(canonical(r)),manifest_sha256=self._manifest_pin) for r in rows],
                    actual_dictionary_used=False, dictionary_rights_verified=False,
                    production_authorized=False)

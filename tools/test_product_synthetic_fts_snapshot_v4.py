"""Tests of the exact fixture FTS index, never a real dictionary benchmark."""
import sys
if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise RuntimeError('use python -I -B -S')

import hashlib
import sqlite3
import types
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
LEX_SHA='486caaea114a73e67fec67accc5a9a62f115085c7107f94c9c3168fefd179799'
SEARCH_SHA='dfabaa1f9d3a14b9b8e4576acc7cd33a85ad86ce551d5033d3cbea1358583fc7'
STORE_SHA='29b11cf2585996c270c262d37ce31b7cb076516b62f09131f4392939b86c0850'


def load(path,expected,name):
    raw=(ROOT/path).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=expected:
        raise ValueError('fixed test source')
    m=types.ModuleType(name)
    exec(compile(raw,'<captured '+name+'>','exec',dont_inherit=True),m.__dict__)
    return m


L=load('tools/product_synthetic_lexicon_v3.py',LEX_SHA,'lexicon')
S=load('tools/product_synthetic_fts_snapshot_v4.py',SEARCH_SHA,'snapshot')
STORE=(ROOT/'src/store.rs').read_bytes()
assert hashlib.sha256(STORE).hexdigest()==STORE_SHA


class Tests(unittest.TestCase):
    def test_source_census_and_exact_pins(self):
        raw,manifest,pin=S.fixture(L,STORE)
        rows,doc=S.validate(raw,manifest,pin)
        self.assertEqual(tuple(r['word'] for r in rows),S.WORDS)
        self.assertEqual(S.sha(raw),S.ROWS_SHA)
        self.assertEqual(doc['row_count'],8)
        for k in ('dictionary_rights_verified','actual_dictionary_used','production_authorized','redistribution_authorized'):
            self.assertIs(doc[k],False)
        with self.assertRaises(ValueError):
            S.fixture(L,STORE+b'\n')

    def test_coherent_repin_cannot_replace_fixture(self):
        raw,manifest,pin=S.fixture(L,STORE)
        rows,doc=S.validate(raw,manifest,pin)
        for changed in (rows[:-1],rows+[rows[0]],rows[::-1],
                        [dict(rows[0],gloss='forged')]+rows[1:],
                        [dict(rows[0],source_id='approved')]+rows[1:]):
            bad=S.canonical(changed);m=S.canonical(S.manifest_for(bad))
            with self.subTest(changed=changed[:1]),self.assertRaises(ValueError):
                S.validate(bad,m,S.sha(m))
        for key in ('dictionary_rights_verified','actual_dictionary_used','production_authorized','redistribution_authorized'):
            m=S.canonical(dict(doc,**{key:True}))
            with self.subTest(key=key),self.assertRaises(ValueError):
                S.validate(raw,m,S.sha(m))
        m=b'{"schema":1,'+manifest[1:]
        with self.assertRaises(ValueError):
            S.validate(raw,m,S.sha(m))
        with self.assertRaises(ValueError):
            S.validate(raw,manifest,'0'*64)

    def test_token_contract(self):
        self.assertEqual(S.tokens('A-BC美しい・男性'),['a','bc','美','し','い','・','男','性'])
        self.assertEqual(S.tokens('melbi OR "nanmu"*'),['melbi','or','nanmu'])
        self.assertEqual(S.tokens("na'u"),['na','u'])
        self.assertEqual(S.tokens('---'),[])

    def test_fts_order_provenance_and_exact_priority(self):
        with S.Snapshot(L,STORE) as index:
            for q,word in (('美しい','melbi'),('melbi','melbi'),('論理言語集団','lojbaugri')):
                r=index.resolve(q)
                self.assertEqual(r['existing'][0]['word'],word)
                self.assertEqual(r['exact'],[word])
                self.assertEqual(len(r['existing']),len(r['provenance']))
                for row,ev in zip(r['existing'],r['provenance']):
                    self.assertEqual(ev,dict(source_id=row['source_id'],sense_id=row['sense_id'],
                        row_sha256=S.sha(S.canonical(row)),manifest_sha256=r['manifest_sha256']))
                self.assertEqual(r,index.resolve(q))
            r=index.resolve('論理の言語の集団')
            self.assertEqual(set(x['word'] for x in r['existing']),{'lojbaugri','logji','bangu','girzu'})
            self.assertEqual(r['components'],['logji','bangu','girzu'])
            self.assertEqual(r['exact'],[])
            self.assertIs(r['actual_dictionary_used'],False)

    def test_unknown_or_fts_syntax_cannot_compose(self):
        with S.Snapshot(L,STORE) as index:
            for q in ('未知','美しい未知の男性','melbi OR "nanmu"*','" OR *','---','美しい AND 男性'):
                with self.subTest(query=q):
                    r=index.resolve(q)
                    self.assertEqual(r['components'],[])
                    self.assertEqual(r['exact'],[])
            # Substring census mismatch is rejected rather than hiding a hit.
            with self.assertRaises(ValueError):
                index.resolve('melbinanmu')

    def test_read_only_and_corruption_detection(self):
        with S.Snapshot(L,STORE) as index:
            self.assertEqual(index._db.execute('PRAGMA query_only').fetchone(),(1,))
            self.assertEqual(index._db.execute('PRAGMA database_list').fetchall(),[(0,'main','')])
            with self.assertRaises(sqlite3.OperationalError):
                index._db.execute("DELETE FROM senses")
            before=index.resolve('美しい')
            self.assertEqual(before,index.resolve('美しい'))
            # Trusted test only: deliberately disable guard on its own memory
            # DB to exercise content validation. No path or SQL from users.
            index._db.execute('PRAGMA query_only=OFF')
            index._db.execute("UPDATE search_fts SET tokens='tampered' WHERE rowid=1")
            index._db.execute('PRAGMA query_only=ON')
            with self.assertRaises(ValueError):
                index.resolve('美しい')


if __name__=='__main__':
    unittest.main(verbosity=2)

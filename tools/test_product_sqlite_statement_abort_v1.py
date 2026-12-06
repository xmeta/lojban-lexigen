"""Real SQLite statement abort after earlier writes, in an owned fixture.

Only the frozen v2 transaction is exercised here. A TEMP trigger belongs to
the test connection, never to the persisted schema or a production service.
No arbitrary DB path, service hook or change to the fixed implementation.
"""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import sqlite3
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).absolute().parents[1]
P=ROOT/'tools/product_synthetic_transaction_v2.py'
raw=P.read_bytes()
assert (hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==(
    'cae6d54e822d07426e1c0f2cee98ccdf06263717','722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856')
T=types.ModuleType('_fixed_statement_abort_tx');T.__file__=str(P)
exec(compile(raw,str(P),'exec',dont_inherit=True),T.__dict__)
def h(s):return T.sha(s.encode('ascii'))
def command(action,revision,definition,old):
    return dict(schema=1,scope=T.COMMAND_SCOPE,evidence_kind='synthetic',sense_id='fixture-abort',
        action=action,expected_revision=revision,word='melnau',definition=definition,
        expected_current_definition=old,nonce=h(action+'nonce'),approval_sha256=h(action+'approval'),
        packet_sha256=h(action+'packet'),candidate_sha256=T.candidate_digest('melnau',definition),
        selected_candidate_sha256=h('selected'),action_sha256=h(action+'action'),
        runtime_input_binding_sha256=h(action+'runtime'))

def snapshot(owner):
    # Capture persistent bytes, all main schema entries and all rows (including
    # FTS shadow tables and sqlite_sequence), not just logical row counts.
    with owner._db() as db:
        db.execute('BEGIN')
        schema=db.execute('SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name').fetchall()
        tables=[x[1] for x in schema if x[0]=='table']
        contents={name:sorted(db.execute('SELECT * FROM "'+name.replace('"','""')+'"').fetchall(),key=repr) for name in tables}
        check=db.execute('PRAGMA integrity_check').fetchall()
        fk=db.execute('PRAGMA foreign_key_check').fetchall()
    assert check==[('ok',)] and fk==[]
    return (owner._path.read_bytes(),schema,contents,sorted(x.name for x in owner._root.iterdir()))

class Tests(unittest.TestCase):
    def test_actual_statement_abort_adopt_edit_revoke(self):
        with T.Sandbox() as owner:
            svc=owner.connect()
            for action,revision,definition,old,stmt in (
                    ('adopt',0,'initial',None,'INSERT'),
                    ('edit',1,'changed','initial','UPDATE'),
                    ('revoke',2,'changed','changed','DELETE')):
                with self.subTest(action=action):
                    c=command(action,revision,definition,old);raw=T.canonical(c);pin=T.sha(raw)
                    args=(raw,pin,*owner.permit(raw,pin));before=snapshot(owner)
                    original=owner._db
                    # This aborts only the targeted SQLite statement. The
                    # trigger checks that nonce/history inserts are already
                    # visible in this transaction and, for edit/revoke, the
                    # old FTS row has already been removed.
                    trigger=f"""CREATE TEMP TRIGGER abort_fixture BEFORE {stmt} ON main.senses
                    BEGIN SELECT CASE WHEN
                        (SELECT count(*) FROM main.synthetic_commands)={revision+1} AND
                        (SELECT count(*) FROM main.approval_history)={revision+1} AND
                        (SELECT count(*) FROM main.search_fts)=0
                    THEN RAISE(ABORT,'fixture_statement_abort_after_writes')
                    ELSE RAISE(ABORT,'fixture_unexpected_transaction_stage') END; END"""
                    @contextmanager
                    def test_connection(*,initial=False):
                        with original(initial=initial) as db:
                            db.execute(trigger)
                            yield db
                    with patch.object(owner,'_db',test_connection):
                        with self.assertRaisesRegex(sqlite3.IntegrityError,'^fixture_statement_abort_after_writes$') as ctx:
                            svc.apply(*args)
                        self.assertEqual(ctx.exception.sqlite_errorcode,sqlite3.SQLITE_CONSTRAINT_TRIGGER)
                    self.assertEqual(snapshot(owner),before)
                    self.assertEqual(len(owner.connect().history(c['sense_id'])),revision)
                    found=owner.connect().lookup('melnau')
                    self.assertEqual(None if found is None else found['definition'],old)
                    # The failed transaction did not consume any durable
                    # idempotency marker. Same exact command can commit once.
                    out=owner.connect().apply(*args)
                    self.assertTrue(out['synthetic_transaction_committed'])
                    self.assertEqual(out['revision'],revision+1)
                    self.assertTrue(all(out[k] is False for k in T.FLAGS))
                    committed=snapshot(owner)
                    with self.assertRaisesRegex(ValueError,'command_replayed'):
                        owner.connect().apply(*args)
                    self.assertEqual(snapshot(owner),committed)
                    print(action+': SQLite CONSTRAINT_TRIGGER after writes; exact bytes/schema/rows unchanged; one retry committed and replay denied',flush=True)
            self.assertIsNone(owner.connect().lookup('melnau'))
            self.assertEqual(len(owner.connect().history('fixture-abort')),3)

if __name__=='__main__':unittest.main(verbosity=2)

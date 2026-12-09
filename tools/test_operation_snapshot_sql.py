"""Source-only SQLite oracle for the new logical snapshot SQL.

No real dictionary/model/database, no Rust build, no performance claim.
Actual Rust API and transaction tests remain mandatory in hosted CI.
"""
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src/store.rs").read_text(encoding="utf-8")
BLOCK = SOURCE.split('const QUERIES: &[(&str, &str)] = &[', 1)[1].split('];', 1)[0]
QUERIES = re.findall(r'\("([a-z-]+)", "([^"\n]+)"\)', BLOCK)


def digest(db):
    h = hashlib.sha256(b"lexigen-operation-snapshot-v1\n")
    for label, sql in QUERIES:
        h.update((json.dumps(label, ensure_ascii=False, separators=(",", ":")) + "\n").encode())
        for row in db.execute(sql):
            assert all(type(x) is str for x in row), (label, row)
            h.update((json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n").encode())
    return h.hexdigest()


def main():
    assert len(QUERIES) == 11
    # Independent fixture schema; the exact query strings above are extracted
    # from the Rust implementation, rather than rewritten to pass the oracle.
    with tempfile.TemporaryDirectory(prefix="lexigen-snapshot-oracle-") as td:
        path = Path(td) / "synthetic.sqlite"
        a = sqlite3.connect(path, isolation_level=None, timeout=0)
        b = sqlite3.connect(path, isolation_level=None, timeout=0)
        try:
            a.executescript("""
                CREATE TABLE senses(id INTEGER PRIMARY KEY,source_id TEXT,sense_id TEXT,
                    word TEXT,language TEXT,kind TEXT,gloss TEXT,approved INTEGER);
                CREATE TABLE snapshots(sha256 TEXT PRIMARY KEY,row_count INTEGER,manifest TEXT);
                CREATE TABLE snapshot_senses(sha256 TEXT,sense_row INTEGER);
                CREATE TABLE approval_evidence(sense_row INTEGER PRIMARY KEY,evidence TEXT);
                CREATE TABLE approval_history(sense_id TEXT,revision INTEGER,action TEXT,
                    word TEXT,definition TEXT,evidence TEXT,PRIMARY KEY(sense_id,revision));
                CREATE VIRTUAL TABLE search_fts USING fts5(tokens);
                PRAGMA user_version=1;
            """)
            for conn in (a, b):
                conn.execute("PRAGMA trusted_schema=OFF")
            initial = digest(a)
            assert initial == digest(b)
            # BEGIN IMMEDIATE holds the write reservation through the snapshot
            # comparison, preventing a second connection from changing state.
            a.execute("BEGIN IMMEDIATE")
            assert digest(a) == initial
            try:
                b.execute("INSERT INTO search_fts(rowid,tokens) VALUES(1,'blocked')")
            except sqlite3.OperationalError as err:
                assert "locked" in str(err).lower(), str(err)
            else:
                raise AssertionError("competing writer was not locked")
            a.execute("ROLLBACK")
            assert digest(a) == initial
            b.execute("INSERT INTO search_fts(rowid,tokens) VALUES(1,'melnau synthetic')")
            after_fts = digest(a)
            assert after_fts != initial and after_fts == digest(b)
            b.execute("INSERT INTO approval_history VALUES('retired',1,'revoked','melnau','synthetic','{}')")
            after_history = digest(a)
            assert after_history != after_fts and after_history == digest(b)
            # A stale expected state must not enter a transaction's mutation
            # body; verify this reference negative without claiming Rust ran.
            a.execute("BEGIN IMMEDIATE")
            assert digest(a) != initial
            a.execute("ROLLBACK")
            assert digest(a) == after_history
        finally:
            a.close()
            b.close()
    print(f"SQLite {sqlite3.sqlite_version}: 11 exact Rust snapshot SQL queries; cross-connection lock, rollback, FTS/history sensitivity PASS (SQL oracle only)")


if __name__ == "__main__":
    main()

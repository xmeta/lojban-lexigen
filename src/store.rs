use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{error::Error, path::Path};

pub type StoreError = Box<dyn Error + Send + Sync>;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub source_id: String,
    pub sense_id: String,
    pub word: String,
    pub language: String,
    pub kind: String,
    pub gloss: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub sha256: String,
    pub row_count: usize,
    pub source_id: String,
    pub language: String,
    pub canonical_url: String,
    pub revision: Option<String>,
    pub license_status: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub word: String,
    pub definition: String,
    pub source_id: String,
    pub sense_id: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalEvidence {
    pub candidate: crate::morph::MultiCandidate,
    pub gismu_sha256: String,
    pub rafsi_sha256: String,
    pub morphology_scope: String,
    pub semantic_status: String,
    pub place_status: String,
}
/// Local history, not a human semantic certification. Revision 1 can be an
/// imported baseline from the previous schema; timestamps are not inferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRevision {
    pub sense_id: String,
    pub revision: u64,
    pub action: String,
    pub word: String,
    pub definition: String,
    pub evidence: ApprovalEvidence,
}
pub struct Store {
    db: Connection,
}
fn invalid(msg: &'static str) -> StoreError {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg).into()
}
fn valid(s: &str) -> bool {
    !s.trim().is_empty() && !s.contains('\0')
}
fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for ch in s.to_lowercase().chars() {
        if matches!(ch as u32, 0x3040..=0x30ff | 0x3400..=0x9fff | 0xf900..=0xfaff) {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            out.push(ch.to_string());
        } else if ch.is_alphanumeric() {
            current.push(ch);
        } else if !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}
impl Store {
    /// Product lookup only: open an existing current-format dictionary without
    /// creating or migrating it. Approved local overlays remain visible.
    pub fn open_lookup_readonly(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )?;
        db.execute_batch(
            "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;",
        )?;
        let store = Self { db };
        store.read_snapshot(|s| s.validate_lookup_store())?;
        Ok(store)
    }
    fn validate_provenance(db: &Connection) -> Result<(), StoreError> {
        if db.query_row("SELECT EXISTS(SELECT 1 FROM senses s WHERE (s.approved=1 AND s.id NOT IN(SELECT sense_row FROM approval_evidence)) OR (s.approved=0 AND s.id NOT IN(SELECT sense_row FROM snapshot_senses)))", [], |r| r.get::<_,bool>(0))? {
            return Err(invalid("legacy store missing provenance; rebuild from authorized sources"));
        }
        Ok(())
    }
    fn validate_approval_history(db: &Connection) -> Result<(), StoreError> {
        if db.query_row("SELECT EXISTS(
          SELECT 1 FROM senses s JOIN approval_evidence e ON e.sense_row=s.id
          WHERE s.approved=1 AND NOT EXISTS(
            SELECT 1 FROM approval_history h WHERE h.sense_id=s.sense_id
            AND h.revision=(SELECT MAX(revision) FROM approval_history WHERE sense_id=s.sense_id)
            AND h.action!='revoked' AND h.word=s.word AND h.definition=s.gloss AND h.evidence=e.evidence)
          UNION ALL
          SELECT 1 FROM approval_history h WHERE h.revision=(SELECT MAX(revision) FROM approval_history WHERE sense_id=h.sense_id)
          AND h.action!='revoked' AND NOT EXISTS(SELECT 1 FROM senses s WHERE s.source_id='approved' AND s.approved=1 AND s.sense_id=h.sense_id)
          )",[],|r|r.get::<_,bool>(0))? {return Err(invalid("approval history inconsistent"));}
        Ok(())
    }
    fn validate_lookup_store(&self) -> Result<(), StoreError> {
        if self
            .db
            .query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))?
            != 1
        {
            return Err(invalid("lookup requires an existing version 1 store"));
        }
        Self::validate_provenance(&self.db)?;
        Self::validate_approval_history(&self.db)
    }
    /// Shared single-request snapshot: candidates and all provenance are from
    /// the same committed state. No result or transaction spans requests.
    pub fn lookup(&self, query: &str) -> Result<serde_json::Value, StoreError> {
        self.read_snapshot(|s| {
            s.validate_lookup_store()?;
            let hits = s.search(query, 20)?;
            let outcome = if hits.is_empty() { "abstain" } else { "ambiguous" };
            let mut provenance = Vec::new();
            for row in &hits {
                provenance.push(serde_json::json!({"source_id":row.source_id,"sense_id":row.sense_id,"manifests":s.sense_manifests(&row.source_id,&row.sense_id)?,"approval":if row.source_id=="approved"{s.approval_evidence(&row.sense_id)?}else{None}}));
            }
            Ok(serde_json::json!({"outcome":outcome,"query":query,"candidates":hits,"provenance":provenance,"sources":s.manifests()?,"retrieval":"lexical_only","semantic_status":"unknown","place_status":"unknown","reason":"retrieval is not semantic equivalence; snapshot absence is not language absence"}))
        })
    }
    /// Evaluation reads must not initialize or migrate the dictionary.
    pub fn open_evaluation_readonly(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )?;
        db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")?;
        if db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))? != 1 {
            return Err(invalid("evaluation requires an existing version 1 store"));
        }
        if db.query_row("SELECT EXISTS(SELECT 1 FROM senses s WHERE s.approved!=0 OR s.source_id='approved' OR s.id NOT IN(SELECT sense_row FROM snapshot_senses))", [], |r|r.get::<_,bool>(0))? {
            return Err(invalid("evaluation corpus has overlay or missing provenance"));
        }
        Ok(Self { db })
    }
    pub(crate) fn read_snapshot<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let tx = self.db.unchecked_transaction()?;
        let result = f(self)?;
        tx.commit()?;
        Ok(result)
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_connection(Connection::open(path)?)
    }

    /// Open an existing store for mutation without creating a missing path.
    /// Existing schema migrations remain centralized in open_connection.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI,
        )?;
        Self::open_connection(db)
    }

    /// Managed mutation entry: never create or migrate a store before the
    /// caller's operation snapshot is checked in the write transaction.
    pub fn open_guarded_existing(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;")?;
        let store = Self { db };
        store.read_snapshot(|s| s.validate_lookup_store())?;
        Ok(store)
    }

    fn open_connection(mut db: Connection) -> Result<Self, StoreError> {
        db.execute_batch("PRAGMA foreign_keys=ON;")?;
        let initial_version: u32 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if initial_version > 1 {
            return Err(invalid("unsupported store schema version"));
        }
        if initial_version == 0 {
            db.execute_batch(
            "PRAGMA foreign_keys=ON;
          CREATE TABLE IF NOT EXISTS senses(
            id INTEGER PRIMARY KEY, source_id TEXT NOT NULL, sense_id TEXT NOT NULL,
            word TEXT NOT NULL, language TEXT NOT NULL, kind TEXT NOT NULL, gloss TEXT NOT NULL,
            approved INTEGER NOT NULL DEFAULT 0 CHECK(approved IN (0,1)),
            UNIQUE(source_id,sense_id));
          CREATE INDEX IF NOT EXISTS senses_word ON senses(word);
          CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(tokens);
          CREATE TABLE IF NOT EXISTS snapshots(
            sha256 TEXT PRIMARY KEY, row_count INTEGER NOT NULL, manifest TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS snapshot_senses(
            sha256 TEXT NOT NULL REFERENCES snapshots(sha256), sense_row INTEGER NOT NULL REFERENCES senses(id),
            PRIMARY KEY(sha256,sense_row));
          CREATE TABLE IF NOT EXISTS approval_evidence(
            sense_row INTEGER PRIMARY KEY REFERENCES senses(id), evidence TEXT NOT NULL);",
        )?;
        }
        Self::validate_provenance(&db)?;
        // Additive migration for slice A/B stores. Never fabricate a historical
        // approval event; existing live rows are explicitly baseline revisions.
        let tx = db.transaction_with_behavior(if initial_version == 0 {
            rusqlite::TransactionBehavior::Immediate
        } else {
            rusqlite::TransactionBehavior::Deferred
        })?;
        let version: u32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > 1 {
            return Err(invalid("unsupported store schema version"));
        }
        if version == 0 {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS approval_history(
            sense_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
            action TEXT NOT NULL CHECK(action IN ('approved','legacy_baseline','edited','revoked')),
            word TEXT NOT NULL, definition TEXT NOT NULL, evidence TEXT NOT NULL,
            PRIMARY KEY(sense_id,revision));
            INSERT INTO approval_history
            SELECT s.sense_id,1,'legacy_baseline',s.word,s.gloss,e.evidence
            FROM senses s JOIN approval_evidence e ON s.id=e.sense_row
            WHERE s.source_id='approved' AND s.approved=1
            AND NOT EXISTS(SELECT 1 FROM approval_history h WHERE h.sense_id=s.sense_id);
            PRAGMA user_version=1;",
            )?;
        }
        Self::validate_approval_history(&tx)?;
        tx.commit()?;
        Ok(Self { db })
    }
    pub fn import(
        &mut self,
        manifest_path: impl AsRef<Path>,
        rows_path: impl AsRef<Path>,
    ) -> Result<usize, StoreError> {
        let manifest: Manifest = serde_json::from_slice(&std::fs::read(manifest_path)?)
            .map_err(|_| invalid("invalid manifest schema"))?;
        let bytes = std::fs::read(rows_path)?;
        let hash = format!("{:x}", Sha256::digest(&bytes));
        if manifest.schema_version != 1
            || manifest.sha256 != hash
            || !valid(&manifest.source_id)
            || !valid(&manifest.language)
            || !manifest.canonical_url.starts_with("https://")
            || manifest.revision.as_ref().is_some_and(|r| !valid(r))
            || manifest.license_status != "local_use_permitted"
        {
            return Err(invalid("manifest version or SHA-256 mismatch"));
        }
        let rows: Vec<Row> =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid normalized row schema"))?;
        if rows.len() != manifest.row_count || rows.is_empty() {
            return Err(invalid("invalid row count"));
        }
        let mut ids = std::collections::HashSet::new();
        for r in &rows {
            if ![&r.source_id, &r.sense_id, &r.word, &r.language, &r.gloss]
                .iter()
                .all(|s| valid(s))
                || r.source_id != manifest.source_id
                || r.language != manifest.language
                || !matches!(r.kind.as_str(), "gismu" | "lujvo" | "fu'ivla")
                || r.source_id == "approved"
                || !ids.insert((&r.source_id, &r.sense_id))
            {
                return Err(invalid("invalid or duplicate normalized row"));
            }
        }
        let tx = self.db.transaction()?;
        if let Some(stored) = tx
            .query_row(
                "SELECT manifest FROM snapshots WHERE sha256=?1",
                [&hash],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            if serde_json::from_str::<Manifest>(&stored)? != manifest {
                return Err(invalid("same snapshot hash with contradictory provenance"));
            }
            return Ok(0);
        }
        tx.execute(
            "INSERT INTO snapshots VALUES(?1,?2,?3)",
            params![hash, rows.len(), serde_json::to_string(&manifest)?],
        )?;
        let mut inserted = 0;
        for r in &rows {
            // An imported sense may not overwrite a previous snapshot or approved proposal.
            // Identical repeated senses are permitted across manifests.
            let existing: Option<(i64, String, String, String, String, i64)> = {
                tx.query_row("SELECT id,word,language,kind,gloss,approved FROM senses WHERE source_id=?1 AND sense_id=?2",
                    params![r.source_id,r.sense_id], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?))).optional()?
            };
            if let Some((id, word, language, kind, gloss, approved)) = existing {
                if approved != 0
                    || word != r.word
                    || language != r.language
                    || kind != r.kind
                    || gloss != r.gloss
                {
                    return Err(invalid("sense collision"));
                }
                tx.execute(
                    "INSERT INTO snapshot_senses VALUES(?1,?2)",
                    params![hash, id],
                )?;
                continue;
            }
            if tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM senses WHERE word=?1 AND approved=1)",
                [&r.word],
                |row| row.get::<_, bool>(0),
            )? {
                return Err(invalid("approved word collision"));
            }
            tx.execute("INSERT INTO senses(source_id,sense_id,word,language,kind,gloss) VALUES(?1,?2,?3,?4,?5,?6)",
                params![r.source_id,r.sense_id,r.word,r.language,r.kind,r.gloss])?;
            let id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO snapshot_senses VALUES(?1,?2)",
                params![hash, id],
            )?;
            inserted += 1;
            tx.execute(
                "INSERT INTO search_fts(rowid,tokens) VALUES(?1,?2)",
                params![id, tokens(&format!("{} {}", r.word, r.gloss)).join(" ")],
            )?;
        }
        tx.commit()?;
        Ok(inserted)
    }
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Row>, StoreError> {
        self.search_scoped(query, limit, None)
    }
    /// Candidate retrieval constrained to gismu; filtering after LIMIT would
    /// lose components when lujvo dominate the existing-word search.
    pub fn search_gismu(&self, query: &str, limit: usize) -> Result<Vec<Row>, StoreError> {
        self.search_scoped(query, limit, Some("gismu"))
    }
    fn search_scoped(
        &self,
        query: &str,
        limit: usize,
        kind: Option<&str>,
    ) -> Result<Vec<Row>, StoreError> {
        if !valid(query) || limit == 0 {
            return Ok(Vec::new());
        }
        let query_tokens = tokens(query);
        // Only generated alphanumeric tokens enter MATCH; user syntax cannot become FTS operators.
        let expression = query_tokens
            .iter()
            .map(|t| format!("\"{}\"", t))
            .collect::<Vec<_>>()
            .join(" OR ");
        if expression.is_empty() {
            return Ok(Vec::new());
        }
        let mut stmt = self.db.prepare("SELECT source_id,sense_id,word,language,kind,gloss FROM senses
          LEFT JOIN (SELECT rowid, bm25(search_fts) AS score FROM search_fts WHERE search_fts MATCH ?1 LIMIT -1) f ON f.rowid=senses.id
          WHERE (word=?2 OR gloss=?2 OR f.rowid IS NOT NULL) AND (?4 IS NULL OR kind=?4)
          ORDER BY CASE WHEN word=?2 THEN 0 WHEN gloss=?2 THEN 1 ELSE 2 END,
          f.score, source_id, sense_id LIMIT ?3")?;
        let results = stmt
            .query_map(
                params![
                    expression,
                    query,
                    i64::try_from(limit).unwrap_or(i64::MAX),
                    kind
                ],
                |r| {
                    Ok(Row {
                        source_id: r.get(0)?,
                        sense_id: r.get(1)?,
                        word: r.get(2)?,
                        language: r.get(3)?,
                        kind: r.get(4)?,
                        gloss: r.get(5)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(results)
    }
    pub fn exact_word_exists(&self, word: &str) -> Result<bool, StoreError> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM senses WHERE word=?1)",
            [word],
            |r| r.get(0),
        )?)
    }
    pub fn manifests(&self) -> Result<Vec<Manifest>, StoreError> {
        let mut stmt = self
            .db
            .prepare("SELECT manifest FROM snapshots ORDER BY sha256")?;
        let json = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json
            .iter()
            .map(|s| serde_json::from_str(s))
            .collect::<Result<Vec<_>, _>>()?)
    }
    /// Stable source-local sense order used by the offline dense index.
    pub fn visit_rows(
        &self,
        mut visit: impl FnMut(Row) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        let mut stmt=self.db.prepare("SELECT source_id,sense_id,word,language,kind,gloss FROM senses ORDER BY source_id,sense_id")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            visit(Row {
                source_id: r.get(0)?,
                sense_id: r.get(1)?,
                word: r.get(2)?,
                language: r.get(3)?,
                kind: r.get(4)?,
                gloss: r.get(5)?,
            })?;
        }
        Ok(())
    }
    pub fn row_by_key(&self, source: &str, sense: &str) -> Result<Option<Row>, StoreError> {
        Ok(self.db.query_row("SELECT source_id,sense_id,word,language,kind,gloss FROM senses WHERE source_id=?1 AND sense_id=?2",params![source,sense],
            |r|Ok(Row{source_id:r.get(0)?,sense_id:r.get(1)?,word:r.get(2)?,language:r.get(3)?,kind:r.get(4)?,gloss:r.get(5)?})).optional()?)
    }
    /// Canonical compact JSON array digest without collecting the corpus.
    pub fn corpus_sha256(&self) -> Result<String, StoreError> {
        let mut h = Sha256::new();
        h.update(b"[");
        let mut first = true;
        self.visit_rows(|r| {
            if !first {
                h.update(b",");
            }
            first = false;
            h.update(serde_json::to_vec(&r)?);
            Ok(())
        })?;
        h.update(b"]");
        Ok(format!("{:x}", h.finalize()))
    }
    /// Binding to exact source manifests, snapshot membership and live approval
    /// revisions, in addition to the corpus digest. Strings are raw DB values.
    pub fn provenance_sha256(&self) -> Result<String, StoreError> {
        let mut h = Sha256::new();
        for sql in [
            "SELECT 'source',sha256,manifest,'','' FROM snapshots ORDER BY sha256",
            "SELECT 'member',s.source_id,s.sense_id,m.sha256,'' FROM snapshot_senses m JOIN senses s ON s.id=m.sense_row ORDER BY s.source_id,s.sense_id,m.sha256",
            "SELECT 'approval',s.sense_id,CAST(MAX(h.revision) AS TEXT),e.evidence,'' FROM senses s JOIN approval_evidence e ON e.sense_row=s.id JOIN approval_history h ON h.sense_id=s.sense_id WHERE s.source_id='approved' GROUP BY s.sense_id,e.evidence ORDER BY s.sense_id",
        ]{
            let mut stmt=self.db.prepare(sql)?;
            let mut rows=stmt.query([])?;
            while let Some(r)=rows.next()?{
                let fields:[String;5]=[r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?];
                h.update(serde_json::to_vec(&fields)?);h.update(b"\n");
            }
        }
        Ok(format!("{:x}", h.finalize()))
    }

    /// Logical database-state fingerprint for an individual operation. Unlike
    /// the retrieval digest, it includes retired history and FTS storage.
    /// It is NOT a file identity, authorization, or proof of FTS integrity.
    pub fn operation_snapshot_sha256(&self) -> Result<String, StoreError> {
        self.read_snapshot(|s| Self::operation_snapshot_on(&s.db))
    }

    fn operation_snapshot_on(db: &Connection) -> Result<String, StoreError> {
        let version: u32 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version != 1 {
            return Err(invalid("operation requires version 1 store"));
        }
        Self::validate_provenance(db)?;
        Self::validate_approval_history(db)?;
        // Explicit column order and deterministic row order. Stream rows to
        // avoid collecting the entire dictionary or FTS index in memory.
        const QUERIES: &[(&str, &str)] = &[
            ("schema", "SELECT type,name,tbl_name,coalesce(sql,'') FROM sqlite_schema ORDER BY type,name"),
            ("senses", "SELECT CAST(id AS TEXT),source_id,sense_id,word,language,kind,gloss,CAST(approved AS TEXT) FROM senses ORDER BY id"),
            ("snapshots", "SELECT sha256,CAST(row_count AS TEXT),manifest FROM snapshots ORDER BY sha256"),
            ("members", "SELECT sha256,CAST(sense_row AS TEXT) FROM snapshot_senses ORDER BY sha256,sense_row"),
            ("evidence", "SELECT CAST(sense_row AS TEXT),evidence FROM approval_evidence ORDER BY sense_row"),
            ("history", "SELECT sense_id,CAST(revision AS TEXT),action,word,definition,evidence FROM approval_history ORDER BY sense_id,revision"),
            ("fts-content", "SELECT CAST(id AS TEXT),c0 FROM search_fts_content ORDER BY id"),
            ("fts-data", "SELECT CAST(id AS TEXT),hex(block) FROM search_fts_data ORDER BY id"),
            ("fts-index", "SELECT CAST(segid AS TEXT),hex(term),CAST(pgno AS TEXT) FROM search_fts_idx ORDER BY segid,term"),
            ("fts-docsize", "SELECT CAST(id AS TEXT),hex(sz) FROM search_fts_docsize ORDER BY id"),
            ("fts-config", "SELECT k,typeof(v),hex(CAST(v AS BLOB)) FROM search_fts_config ORDER BY k"),
        ];
        let mut h = Sha256::new();
        h.update(b"lexigen-operation-snapshot-v1\n");
        for &(label, sql) in QUERIES {
            h.update(serde_json::to_vec(&label)?);
            h.update(b"\n");
            let mut stmt = db.prepare(sql)?;
            let count = stmt.column_count();
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let fields = (0..count)
                    .map(|i| row.get::<_, String>(i))
                    .collect::<Result<Vec<_>, _>>()?;
                h.update(serde_json::to_vec(&fields)?);
                h.update(b"\n");
            }
        }
        Ok(format!("{:x}", h.finalize()))
    }

    fn check_operation_snapshot(db: &Connection, expected: &str) -> Result<(), StoreError> {
        if expected.len() != 64
            || !expected
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || Self::operation_snapshot_on(db)? != expected
        {
            return Err(invalid("operation snapshot mismatch"));
        }
        Ok(())
    }

    pub(crate) fn verify_operation_snapshot(&self, expected: &str) -> Result<(), StoreError> {
        Self::check_operation_snapshot(&self.db, expected)
    }
    pub fn all_rows(&self) -> Result<Vec<Row>, StoreError> {
        let mut stmt = self.db.prepare("SELECT source_id,sense_id,word,language,kind,gloss FROM senses ORDER BY source_id,sense_id")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(Row {
                    source_id: r.get(0)?,
                    sense_id: r.get(1)?,
                    word: r.get(2)?,
                    language: r.get(3)?,
                    kind: r.get(4)?,
                    gloss: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
    pub fn sense_manifests(
        &self,
        source_id: &str,
        sense_id: &str,
    ) -> Result<Vec<Manifest>, StoreError> {
        let mut stmt=self.db.prepare("SELECT p.manifest FROM snapshots p JOIN snapshot_senses m ON m.sha256=p.sha256 JOIN senses s ON s.id=m.sense_row WHERE s.source_id=?1 AND s.sense_id=?2 ORDER BY p.sha256")?;
        let json = stmt
            .query_map(params![source_id, sense_id], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json
            .iter()
            .map(|s| serde_json::from_str(s))
            .collect::<Result<Vec<_>, _>>()?)
    }
    pub fn approval_evidence(
        &self,
        sense_id: &str,
    ) -> Result<Option<ApprovalEvidence>, StoreError> {
        let json=self.db.query_row("SELECT a.evidence FROM approval_evidence a JOIN senses s ON s.id=a.sense_row WHERE s.source_id='approved' AND s.sense_id=?1", [sense_id], |r|r.get::<_,String>(0)).optional()?;
        Ok(json.map(|s| serde_json::from_str(&s)).transpose()?)
    }
    pub fn approval_history(&self, sense_id: &str) -> Result<Vec<ApprovalRevision>, StoreError> {
        let mut stmt = self.db.prepare("SELECT revision,action,word,definition,evidence FROM approval_history WHERE sense_id=?1 ORDER BY revision")?;
        let rows = stmt
            .query_map([sense_id], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(revision, action, word, definition, evidence)| {
                Ok(ApprovalRevision {
                    sense_id: sense_id.into(),
                    revision,
                    action,
                    word,
                    definition,
                    evidence: serde_json::from_str(&evidence)?,
                })
            })
            .collect()
    }
    /// Editing changes only the local gloss; the morphology proof is retained.
    /// Expected revision prevents lost updates and accidental replay.
    pub fn edit_approved(
        &mut self,
        sense_id: &str,
        expected: u64,
        definition: &str,
    ) -> Result<u64, StoreError> {
        if !valid(definition) {
            return Err(invalid("invalid definition"));
        }
        self.change_approved(sense_id, expected, Some(definition), None)
    }
    pub fn revoke_approved(&mut self, sense_id: &str, expected: u64) -> Result<u64, StoreError> {
        self.change_approved(sense_id, expected, None, None)
    }
    /// Snapshot-conditional variants for an already authorized managed
    /// operation. A digest is not an operation authorization or consent.
    pub fn edit_approved_at_snapshot(
        &mut self,
        sense_id: &str,
        expected: u64,
        definition: &str,
        snapshot: &str,
    ) -> Result<u64, StoreError> {
        if !valid(definition) {
            return Err(invalid("invalid definition"));
        }
        self.change_approved(sense_id, expected, Some(definition), Some(snapshot))
    }
    pub fn revoke_approved_at_snapshot(
        &mut self,
        sense_id: &str,
        expected: u64,
        snapshot: &str,
    ) -> Result<u64, StoreError> {
        self.change_approved(sense_id, expected, None, Some(snapshot))
    }
    fn change_approved(
        &mut self,
        sense_id: &str,
        expected: u64,
        definition: Option<&str>,
        snapshot: Option<&str>,
    ) -> Result<u64, StoreError> {
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(snapshot) = snapshot {
            Self::check_operation_snapshot(&tx, snapshot)?;
        }
        let (id,word,old,evidence,revision):(i64,String,String,String,u64)=tx.query_row(
            "SELECT s.id,s.word,s.gloss,e.evidence,(SELECT MAX(revision) FROM approval_history h WHERE h.sense_id=s.sense_id)
             FROM senses s JOIN approval_evidence e ON e.sense_row=s.id WHERE s.source_id='approved' AND s.approved=1 AND s.sense_id=?1",
            [sense_id], |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        if revision != expected {
            return Err(invalid("approval revision mismatch"));
        }
        if definition == Some(old.as_str()) {
            if snapshot.is_some() {
                return Err(invalid("guarded edit must change definition"));
            }
            return Ok(revision);
        }
        let next = revision
            .checked_add(1)
            .ok_or_else(|| invalid("revision overflow"))?;
        // The evidence remains morphology-only, and neither edit nor revoke
        // can modify an imported row or create a new approved word.
        let action = if definition.is_some() {
            "edited"
        } else {
            "revoked"
        };
        tx.execute(
            "INSERT INTO approval_history VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                sense_id,
                next,
                action,
                word,
                definition.unwrap_or(&old),
                evidence
            ],
        )?;
        tx.execute("DELETE FROM search_fts WHERE rowid=?1", [id])?;
        if let Some(new) = definition {
            tx.execute("UPDATE senses SET gloss=?1 WHERE id=?2", params![new, id])?;
            tx.execute(
                "INSERT INTO search_fts(rowid,tokens) VALUES(?1,?2)",
                params![id, tokens(&format!("{word} {new}")).join(" ")],
            )?;
        } else {
            tx.execute("DELETE FROM approval_evidence WHERE sense_row=?1", [id])?;
            tx.execute("DELETE FROM senses WHERE id=?1", [id])?;
        }
        tx.commit()?;
        Ok(next)
    }
    /// Explicit local export, restricted to the latest approved rows.
    pub fn export_approved(&self) -> Result<Vec<ApprovalRevision>, StoreError> {
        self.read_snapshot(|s| {
            let mut out = Vec::new();
            for row in s
                .all_rows()?
                .into_iter()
                .filter(|r| r.source_id == "approved")
            {
                let h = s.approval_history(&row.sense_id)?;
                let last = h
                    .into_iter()
                    .last()
                    .ok_or_else(|| invalid("approval history missing"))?;
                if last.action == "revoked"
                    || last.word != row.word
                    || last.definition != row.gloss
                    || s.approval_evidence(&row.sense_id)?.as_ref() != Some(&last.evidence)
                {
                    return Err(invalid("approval history inconsistent"));
                }
                out.push(last);
            }
            Ok(out)
        })
    }
    // Caller must explicitly approve a dictionary-validated morphological candidate.
    pub fn approve_validated(
        &mut self,
        proposal: &Proposal,
        lexicon: &crate::morph::Lexicon,
        components: [&str; 2],
    ) -> Result<(), StoreError> {
        self.approve_multi_validated(proposal, lexicon, &components)
    }
    pub fn approve_multi_validated(
        &mut self,
        proposal: &Proposal,
        lexicon: &crate::morph::Lexicon,
        components: &[&str],
    ) -> Result<(), StoreError> {
        self.approve_multi_checked(proposal, lexicon, components, None)
    }
    pub fn approve_multi_at_snapshot(
        &mut self,
        proposal: &Proposal,
        lexicon: &crate::morph::Lexicon,
        components: &[&str],
        snapshot: &str,
    ) -> Result<(), StoreError> {
        self.approve_multi_checked(proposal, lexicon, components, Some(snapshot))
    }
    fn approve_multi_checked(
        &mut self,
        proposal: &Proposal,
        lexicon: &crate::morph::Lexicon,
        components: &[&str],
        snapshot: Option<&str>,
    ) -> Result<(), StoreError> {
        let candidates = lexicon.decompose_multi(&proposal.word)?;
        if candidates.len() != 1
            || !candidates[0]
                .components
                .iter()
                .map(String::as_str)
                .eq(components.iter().copied())
        {
            return Err(invalid("proposal morphology or components mismatch"));
        }
        let (g, r) = lexicon.source_hashes();
        let evidence = ApprovalEvidence {
            candidate: candidates[0].clone(),
            gismu_sha256: g.into(),
            rafsi_sha256: r.into(),
            morphology_scope: crate::morph::MULTI_MORPHOLOGY_SCOPE.into(),
            semantic_status: "unknown".into(),
            place_status: "unknown".into(),
        };
        self.approve(proposal, &evidence, snapshot)
    }
    fn approve(
        &mut self,
        proposal: &Proposal,
        evidence: &ApprovalEvidence,
        snapshot: Option<&str>,
    ) -> Result<(), StoreError> {
        if proposal.source_id != "approved"
            || ![
                &proposal.word,
                &proposal.definition,
                &proposal.source_id,
                &proposal.sense_id,
            ]
            .iter()
            .all(|s| valid(s))
        {
            return Err(invalid("invalid proposal"));
        }
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(snapshot) = snapshot {
            Self::check_operation_snapshot(&tx, snapshot)?;
        }
        let existing=tx.query_row("SELECT s.word,s.gloss,a.evidence FROM senses s JOIN approval_evidence a ON s.id=a.sense_row WHERE s.source_id='approved' AND s.sense_id=?1", [&proposal.sense_id], |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).optional()?;
        if let Some((word, gloss, json)) = existing {
            if snapshot.is_none()
                && word == proposal.word
                && gloss == proposal.definition
                && serde_json::from_str::<ApprovalEvidence>(&json)? == *evidence
            {
                return Ok(());
            }
            return Err(invalid("proposal collision"));
        }
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM approval_history WHERE sense_id=?1)",
            [&proposal.sense_id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(invalid("retired approval ID cannot be reused"));
        }
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM senses WHERE word=?1 OR (source_id=?2 AND sense_id=?3))",
            params![proposal.word, proposal.source_id, proposal.sense_id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(invalid("proposal collision"));
        }
        tx.execute("INSERT INTO senses(source_id,sense_id,word,language,kind,gloss,approved) VALUES(?1,?2,?3,'und','lujvo',?4,1)",
            params![proposal.source_id,proposal.sense_id,proposal.word,proposal.definition])?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO approval_evidence VALUES(?1,?2)",
            params![id, serde_json::to_string(evidence)?],
        )?;
        tx.execute(
            "INSERT INTO approval_history VALUES(?1,1,'approved',?2,?3,?4)",
            params![
                proposal.sense_id,
                proposal.word,
                proposal.definition,
                serde_json::to_string(evidence)?
            ],
        )?;
        tx.execute(
            "INSERT INTO search_fts(rowid,tokens) VALUES(?1,?2)",
            params![
                id,
                tokens(&format!("{} {}", proposal.word, proposal.definition)).join(" ")
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_is_atomic_and_reopenable() {
        let dir = std::env::temp_dir().join(format!(
            "lexigen-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let rows_path = dir.join("rows.json");
        let manifest_path = dir.join("manifest.json");
        let db_path = dir.join("store.sqlite");
        let write = |rows: &[Row], allowed: bool| {
            let bytes = serde_json::to_vec(rows).unwrap();
            let manifest = Manifest {
                schema_version: 1,
                sha256: format!("{:x}", Sha256::digest(&bytes)),
                row_count: rows.len(),
                source_id: "fixture".into(),
                language: "ja".into(),
                canonical_url: "https://example.invalid/fixture".into(),
                revision: None,
                license_status: if allowed {
                    "local_use_permitted"
                } else {
                    "unknown"
                }
                .into(),
            };
            std::fs::write(&rows_path, bytes).unwrap();
            std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        };
        let row = Row {
            source_id: "fixture".into(),
            sense_id: "1".into(),
            word: "melbi".into(),
            language: "ja".into(),
            kind: "gismu".into(),
            gloss: "美しい".into(),
        };
        let mut store = Store::open(&db_path).unwrap();
        write(std::slice::from_ref(&row), false);
        assert!(store.import(&manifest_path, &rows_path).is_err());
        write(std::slice::from_ref(&row), true);
        std::fs::write(&rows_path, b"[]").unwrap();
        assert!(store.import(&manifest_path, &rows_path).is_err());
        write(std::slice::from_ref(&row), true);
        assert_eq!(store.import(&manifest_path, &rows_path).unwrap(), 1);
        assert_eq!(store.import(&manifest_path, &rows_path).unwrap(), 0);
        let mut contradictory: Manifest =
            serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
        contradictory.revision = Some("different".into());
        std::fs::write(&manifest_path, serde_json::to_vec(&contradictory).unwrap()).unwrap();
        assert!(store.import(&manifest_path, &rows_path).is_err());
        assert_eq!(store.sense_manifests("fixture", "1").unwrap().len(), 1);
        let mut fresh = row.clone();
        fresh.sense_id = "2".into();
        fresh.word = "nanmu".into();
        let mut conflict = row.clone();
        conflict.gloss = "different".into();
        write(&[fresh, conflict], true);
        assert!(store.import(&manifest_path, &rows_path).is_err());
        drop(store);
        let store = Store::open(&db_path).unwrap();
        assert_eq!(store.search("美しい", 10).unwrap(), vec![row]);
        assert!(store.search("nanmu", 10).unwrap().is_empty());
        assert_eq!(store.manifests().unwrap().len(), 1);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn approval_search_and_collision() {
        let dir = std::env::temp_dir().join(format!(
            "lexigen-approval-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let db_path = dir.join("approved.sqlite");
        let mut store = Store::open(&db_path).unwrap();
        let lexicon = crate::morph::Lexicon::synthetic_fixture();
        let p = Proposal {
            word: "melnau".into(),
            definition: "美男子".into(),
            source_id: "approved".into(),
            sense_id: "1".into(),
        };
        assert!(store.search("melnau", 10).unwrap().is_empty());
        assert!(store
            .approve_validated(&p, &lexicon, ["melbi", "namcu"])
            .is_err());
        assert!(store.approval_evidence("1").unwrap().is_none());
        store
            .approve_validated(&p, &lexicon, ["melbi", "nanmu"])
            .unwrap();
        assert_eq!(store.search("男子", 10).unwrap()[0].word, "melnau");
        assert_eq!(store.search("melnau", 10).unwrap()[0].sense_id, "1");
        store
            .approve_validated(&p, &lexicon, ["melbi", "nanmu"])
            .unwrap();
        let mut conflicting = p.clone();
        conflicting.definition = "different".into();
        assert!(store
            .approve_validated(&conflicting, &lexicon, ["melbi", "nanmu"])
            .is_err());
        drop(store);
        let store = Store::open(&db_path).unwrap();
        let evidence = store.approval_evidence("1").unwrap().unwrap();
        assert_eq!(evidence.candidate.components, ["melbi", "nanmu"]);
        assert_eq!(evidence.candidate.rafsi, ["mel", "nau"]);
        assert_eq!(
            (&*evidence.gismu_sha256, &*evidence.rafsi_sha256),
            lexicon.source_hashes()
        );
        assert_eq!(
            evidence.morphology_scope,
            crate::morph::MULTI_MORPHOLOGY_SCOPE
        );
        assert_eq!(evidence.semantic_status, "unknown");
        assert!(store.search("OR \"* weird", 10).unwrap().is_empty());
        drop(store);
        let mut store = Store::open(&db_path).unwrap();
        assert_eq!(store.approval_history("1").unwrap()[0].action, "approved");
        assert_eq!(store.export_approved().unwrap().len(), 1);
        assert!(store.edit_approved("1", 0, "changed").is_err());
        assert!(store.edit_approved("unknown", 1, "changed").is_err());
        assert!(store.edit_approved("1", 1, " ").is_err());
        assert_eq!(store.edit_approved("1", 1, "changed").unwrap(), 2);
        assert!(store.search("男子", 10).unwrap().is_empty());
        assert_eq!(store.search("changed", 10).unwrap()[0].word, "melnau");
        assert_eq!(store.approval_evidence("1").unwrap().unwrap(), evidence);
        assert_eq!(store.edit_approved("1", 2, "changed").unwrap(), 2);
        assert!(store.revoke_approved("1", 1).is_err());
        assert_eq!(store.revoke_approved("1", 2).unwrap(), 3);
        assert!(store.search("melnau", 10).unwrap().is_empty());
        assert!(store.export_approved().unwrap().is_empty());
        assert!(store
            .approve_validated(&p, &lexicon, ["melbi", "nanmu"])
            .is_err());
        drop(store);
        let store = Store::open(&db_path).unwrap();
        let h = store.approval_history("1").unwrap();
        assert_eq!(
            h.iter().map(|r| r.action.as_str()).collect::<Vec<_>>(),
            vec!["approved", "edited", "revoked"]
        );
        assert_eq!(h[0].definition, "美男子");
        assert_eq!(h[2].definition, "changed");
        assert!(store.search("changed", 10).unwrap().is_empty());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn guarded_operation_snapshot_rejects_stale_cross_connection_changes() {
        let dir = std::env::temp_dir().join(format!(
            "lexigen-guarded-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("db.sqlite");
        assert!(Store::open_guarded_existing(&path).is_err());
        assert!(!path.exists());
        let mut first = Store::open(&path).unwrap();
        let mut other = Store::open_guarded_existing(&path).unwrap();
        let lex = crate::morph::Lexicon::synthetic_fixture();
        let p = Proposal {
            word: "melnau".into(),
            definition: "fixture".into(),
            source_id: "approved".into(),
            sense_id: "guarded".into(),
        };
        let before = first.operation_snapshot_sha256().unwrap();
        assert_eq!(before, other.operation_snapshot_sha256().unwrap());
        assert!(first
            .approve_multi_at_snapshot(&p, &lex, &["melbi", "namcu"], &before)
            .is_err());
        assert!(first
            .approve_multi_at_snapshot(&p, &lex, &["melbi", "nanmu"], &"0".repeat(64))
            .is_err());
        assert_eq!(first.operation_snapshot_sha256().unwrap(), before);
        other
            .approve_multi_at_snapshot(&p, &lex, &["melbi", "nanmu"], &before)
            .unwrap();
        let adopted = first.operation_snapshot_sha256().unwrap();
        assert_ne!(adopted, before);
        assert!(first
            .approve_multi_at_snapshot(&p, &lex, &["melbi", "nanmu"], &before)
            .is_err());
        assert!(first
            .approve_multi_at_snapshot(&p, &lex, &["melbi", "nanmu"], &adopted)
            .is_err());
        assert!(first
            .edit_approved_at_snapshot("guarded", 1, "fixture", &adopted)
            .is_err());
        assert!(first
            .edit_approved_at_snapshot("guarded", 1, "changed", &before)
            .is_err());
        assert_eq!(first.operation_snapshot_sha256().unwrap(), adopted);
        assert_eq!(
            other
                .edit_approved_at_snapshot("guarded", 1, "changed", &adopted)
                .unwrap(),
            2
        );
        let edited = first.operation_snapshot_sha256().unwrap();
        assert_ne!(edited, adopted);
        // Revision alone is insufficient: a stale global snapshot must fail
        // even when the current row revision is supplied.
        assert!(first
            .revoke_approved_at_snapshot("guarded", 2, &adopted)
            .is_err());
        assert_eq!(
            first
                .revoke_approved_at_snapshot("guarded", 2, &edited)
                .unwrap(),
            3
        );
        let revoked = other.operation_snapshot_sha256().unwrap();
        assert_ne!(revoked, before, "retired history must affect snapshot");
        assert!(other
            .approve_multi_at_snapshot(&p, &lex, &["melbi", "nanmu"], &revoked)
            .is_err());
        assert!(other.search("melnau", 20).unwrap().is_empty());
        assert_eq!(other.approval_history("guarded").unwrap().len(), 3);
        // Alter FTS storage only, without touching the senses/history rows.
        other
            .db
            .execute(
                "INSERT INTO search_fts(rowid,tokens) VALUES(12345,'fixture')",
                [],
            )
            .unwrap();
        assert_ne!(other.operation_snapshot_sha256().unwrap(), revoked);
        let mut fresh = p.clone();
        fresh.sense_id = "new-guarded".into();
        assert!(other
            .approve_multi_at_snapshot(&fresh, &lex, &["melbi", "nanmu"], &revoked)
            .is_err());
        assert!(other.approval_history("new-guarded").unwrap().is_empty());
        drop(first);
        drop(other);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn migrate_legacy_approval_without_fabricating_event() {
        let dir = std::env::temp_dir().join(format!(
            "lexigen-history-migrate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut store = Store::open(&path).unwrap();
        let lex = crate::morph::Lexicon::synthetic_fixture();
        let p = Proposal {
            word: "melnau".into(),
            definition: "fixture".into(),
            source_id: "approved".into(),
            sense_id: "old".into(),
        };
        store
            .approve_validated(&p, &lex, ["melbi", "nanmu"])
            .unwrap();
        let mut e = store.approval_evidence("old").unwrap().unwrap();
        e.morphology_scope = "cll-4.11-4.12/two-gismu/v1".into();
        store
            .db
            .execute(
                "UPDATE approval_evidence SET evidence=?1",
                [serde_json::to_string(&e).unwrap()],
            )
            .unwrap();
        store
            .db
            .execute_batch("DROP TABLE approval_history; PRAGMA user_version=0;")
            .unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        let h = store.approval_history("old").unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].action, "legacy_baseline");
        assert_eq!(h[0].evidence, e);
        drop(store);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.approval_history("old").unwrap().len(), 1);
        store
            .db
            .execute("DELETE FROM approval_history", [])
            .unwrap();
        drop(store);
        assert!(Store::open(&path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

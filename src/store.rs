use rusqlite::{params, Connection, OptionalExtension};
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
    pub candidate: crate::morph::Candidate,
    pub gismu_sha256: String,
    pub rafsi_sha256: String,
    pub morphology_scope: String,
    pub semantic_status: String,
    pub place_status: String,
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
        let db = Connection::open(path)?;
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
        if db.query_row("SELECT EXISTS(SELECT 1 FROM senses s WHERE (s.approved=1 AND NOT EXISTS(SELECT 1 FROM approval_evidence a WHERE a.sense_row=s.id)) OR (s.approved=0 AND NOT EXISTS(SELECT 1 FROM snapshot_senses a WHERE a.sense_row=s.id)))", [], |r| r.get::<_,bool>(0))? {
            return Err(invalid("legacy store missing provenance; rebuild from authorized sources"));
        }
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
          WHERE word=?2 OR gloss=?2 OR f.rowid IS NOT NULL
          ORDER BY CASE WHEN word=?2 THEN 0 WHEN gloss=?2 THEN 1 ELSE 2 END,
          f.score, source_id, sense_id LIMIT ?3")?;
        let results = stmt
            .query_map(
                params![expression, query, i64::try_from(limit).unwrap_or(i64::MAX)],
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
    // Caller must explicitly approve a dictionary-validated morphological candidate.
    pub fn approve_validated(
        &mut self,
        proposal: &Proposal,
        lexicon: &crate::morph::Lexicon,
        components: [&str; 2],
    ) -> Result<(), StoreError> {
        let candidates = lexicon.decompose(&proposal.word);
        if candidates.len() != 1 || candidates[0].components != components {
            return Err(invalid("proposal morphology or components mismatch"));
        }
        let (g, r) = lexicon.source_hashes();
        let evidence = ApprovalEvidence {
            candidate: candidates[0].clone(),
            gismu_sha256: g.into(),
            rafsi_sha256: r.into(),
            morphology_scope: crate::morph::MORPHOLOGY_SCOPE.into(),
            semantic_status: "unknown".into(),
            place_status: "unknown".into(),
        };
        self.approve(proposal, &evidence)
    }
    fn approve(
        &mut self,
        proposal: &Proposal,
        evidence: &ApprovalEvidence,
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
        let tx = self.db.transaction()?;
        let existing=tx.query_row("SELECT s.word,s.gloss,a.evidence FROM senses s JOIN approval_evidence a ON s.id=a.sense_row WHERE s.source_id='approved' AND s.sense_id=?1", [&proposal.sense_id], |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).optional()?;
        if let Some((word, gloss, json)) = existing {
            if word == proposal.word
                && gloss == proposal.definition
                && serde_json::from_str::<ApprovalEvidence>(&json)? == *evidence
            {
                return Ok(());
            }
            return Err(invalid("proposal collision"));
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
        assert_eq!(evidence.morphology_scope, crate::morph::MORPHOLOGY_SCOPE);
        assert_eq!(evidence.semantic_status, "unknown");
        assert!(store.search("OR \"* weird", 10).unwrap().is_empty());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

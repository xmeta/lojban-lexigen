// canary
//! Streaming, exact FP32 SQLite vector retrieval. No vector or model code is trusted
//! merely because it is stored locally; hashes bind content, not authenticity.
use crate::{
    model_retrieval,
    retrieval::{self, Key, Ranked},
    store::{Row, Store, StoreError},
};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Instant};

const DIM: usize = 384;
const MAX_ROWS: usize = 1_000_000;
const MAX_FIELD: usize = 262144;
const LIMIT: usize = 20;
const ROOT_LIMIT: usize = 24;
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    schema_version: u32,
    profile: Value,
    row_count: usize,
    corpus_sha256: String,
    provenance_sha256: String,
    index_sha256: String,
}
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c,b'0'..=b'9'|b'a'..=b'f'))
}
fn key(row: &Row) -> Key {
    Key {
        source_id: row.source_id.clone(),
        sense_id: row.sense_id.clone(),
    }
}
fn vector(blob: &[u8]) -> Result<[f32; DIM], StoreError> {
    if blob.len() != DIM * 4 {
        return Err("invalid vector byte length".into());
    }
    let mut vals = [0.; DIM];
    for (v, chunk) in vals.iter_mut().zip(blob.as_chunks::<4>().0) {
        *v = f32::from_le_bytes(*chunk);
    }
    if vals.iter().any(|x| !x.is_finite())
        || (vals.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>() - 1.).abs() > 1e-4
    {
        return Err("nonfinite or nonunit vector".into());
    }
    Ok(vals)
}
fn top_push(ranks: &mut Vec<Ranked>, key: Key, score: f64, limit: usize) {
    ranks.push(Ranked {
        key,
        score,
        lexical_rank: None,
        dense_rank: None,
    });
    ranks.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.key.cmp(&b.key)));
    ranks.truncate(limit);
}
fn ranks(mut r: Vec<Ranked>) -> Vec<Ranked> {
    for (i, x) in r.iter_mut().enumerate() {
        x.dense_rank = Some(i + 1);
    }
    r
}
fn row_evidence(db: &Store, rank: &Ranked) -> Result<Value, StoreError> {
    let row = db
        .row_by_key(&rank.key.source_id, &rank.key.sense_id)?
        .ok_or("rank key missing")?;
    Ok(
        json!({"row":row,"rank":rank,"manifests":db.sense_manifests(&row.source_id,&row.sense_id)?,
        "approval":if row.source_id=="approved"{db.approval_evidence(&row.sense_id)?}else{None}}),
    )
}
pub fn hybrid(db: &Store, query: &str, path: &Path, embedding: &Path) -> Result<Value, StoreError> {
    if query.trim().is_empty() || query.contains('\0') || query.len() > 4096 {
        return Err("invalid query".into());
    }
    let start = Instant::now();
    let (profile, q) = model_retrieval::read_query_embedding(embedding, query)?;
    let query_artifact_s = start.elapsed().as_secs_f64();
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.execute_batch(
        "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cache_size=-8192; BEGIN;",
    )?;
    let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != 1 {
        return Err("unsupported vector store version".into());
    }
    let raw: String = conn.query_row(
        "SELECT value FROM metadata WHERE id=1 AND length(value)<=65536",
        [],
        |r| r.get(0),
    )?;
    let meta: Metadata = serde_json::from_str(&raw)?;
    if meta.schema_version != 1
        || meta.profile != profile
        || meta.row_count == 0
        || meta.row_count > MAX_ROWS
        || [
            &meta.corpus_sha256,
            &meta.provenance_sha256,
            &meta.index_sha256,
        ]
        .iter()
        .any(|h| !digest(h))
    {
        return Err("invalid index identity or incompatible model profile".into());
    }
    db.read_snapshot(|db|{
        let started=Instant::now();
        let provenance=db.provenance_sha256()?;
        if provenance!=meta.provenance_sha256{return Err("stale index provenance; rebuild/update required".into());}
        let provenance_s=started.elapsed().as_secs_f64();
        let start_scan=Instant::now();
        // Check lengths at SQL level before allocating vector/string data.
        let mut stmt=conn.prepare("SELECT source_id,sense_id,row_sha256,gloss_sha256,vector_sha256,vector FROM vectors
          WHERE length(CAST(source_id AS BLOB))<=262144 AND length(CAST(sense_id AS BLOB))<=262144
          AND length(row_sha256)=64 AND length(gloss_sha256)=64 AND length(vector_sha256)=64 AND length(vector)=1536
          ORDER BY source_id,sense_id")?;
        let mut records=stmt.query([])?;
        let mut h=Sha256::new();h.update(b"[");
        let mut index_hash=Sha256::new();
        let mut count=0;
        let mut dense=Vec::new();let mut root_dense=Vec::new();
        db.visit_rows(|row|{
            if [&row.source_id,&row.sense_id,&row.word,&row.language,&row.kind,&row.gloss].iter().any(|s|s.is_empty()||s.len()>MAX_FIELD){
                return Err("invalid or oversized corpus row".into());
            }
            let r=records.next()?.ok_or("missing vector row")?;
            let src:String=r.get(0)?;let sense:String=r.get(1)?;let rh:String=r.get(2)?;
            let gh:String=r.get(3)?;let vh:String=r.get(4)?;let blob:Vec<u8>=r.get(5)?;
            let bytes=serde_json::to_vec(&row)?;
            if src!=row.source_id||sense!=row.sense_id||rh!=sha(&bytes)||gh!=sha(row.gloss.as_bytes())||vh!=sha(&blob){
                return Err("stale or corrupt vector row; update/rebuild required".into());
            }
            let vals=vector(&blob)?;
            let score=vals.iter().zip(&q).map(|(a,b)|f64::from(*a)*f64::from(*b)).sum();
            if count>0{h.update(b",");}h.update(&bytes);count+=1;
            if count>MAX_ROWS{return Err("corpus row budget exceeded".into());}
            index_hash.update(serde_json::to_vec(&[src,sense,rh,gh,vh])?);index_hash.update(b"\n");
            if row.kind=="gismu"{top_push(&mut root_dense,key(&row),score,ROOT_LIMIT);}
            top_push(&mut dense,key(&row),score,LIMIT);
            Ok(())
        })?;
        h.update(b"]");
        // COUNT(*) also catches malformed extra rows filtered before allocation.
        let stored_count:usize=conn.query_row("SELECT COUNT(*) FROM vectors",[],|r|r.get(0))?;
        if records.next()?.is_some()||stored_count!=count||count!=meta.row_count||
            format!("{:x}",h.finalize())!=meta.corpus_sha256||format!("{:x}",index_hash.finalize())!=meta.index_sha256{
            return Err("index coverage or checksum mismatch".into());
        }
        let dense=ranks(dense);let root_dense=ranks(root_dense);
        let scan_s=start_scan.elapsed().as_secs_f64();
        let t=Instant::now();
        let lexical=db.search(query,LIMIT)?;
        let lexical_roots=db.search_gismu(query,ROOT_LIMIT)?;
        let lexical_s=t.elapsed().as_secs_f64();
        let t=Instant::now();
        let lexkeys=lexical.iter().map(key).collect::<Vec<_>>();
        let densekeys=dense.iter().map(|r|r.key.clone()).collect::<Vec<_>>();
        let fused=retrieval::fuse(&lexkeys,&densekeys,LIMIT)?;
        let roots=retrieval::fuse(&lexical_roots.iter().map(key).collect::<Vec<_>>(),
            &root_dense.iter().map(|r|r.key.clone()).collect::<Vec<_>>(),ROOT_LIMIT)?;
        let fusion_s=t.elapsed().as_secs_f64();
        let t=Instant::now();
        let candidates=fused.iter().map(|r|row_evidence(db,r)).collect::<Result<Vec<_>,_>>()?;
        let components=roots.iter().map(|r|row_evidence(db,r)).collect::<Result<Vec<_>,_>>()?;
        Ok(json!({"outcome":if candidates.is_empty(){"abstain"}else{"ambiguous"},"query":query,
            "retrieval":"sqlite_fp32_rrf","candidates":candidates,"components":components,"lexical":lexkeys,
            "dense":dense,"component_dense":root_dense,"metadata":meta,
            "timings":{"query_artifact_s":query_artifact_s,"provenance_s":provenance_s,"validated_dense_scan_s":scan_s,
              "lexical_s":lexical_s,"fusion_s":fusion_s,"evidence_s":t.elapsed().as_secs_f64(),"total_s":start.elapsed().as_secs_f64()},
            "semantic_status":"unknown","place_status":"unknown","reason":"exact ranking, not semantic equivalence; content digests are not inference attestations"}))
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vector_and_rank() {
        let mut b = vec![0u8; DIM * 4];
        b[..4].copy_from_slice(&1f32.to_le_bytes());
        assert_eq!(vector(&b).unwrap()[0], 1.);
        b[..4].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(vector(&b).is_err());
        assert!(vector(&[0; DIM * 4]).is_err());
        let mut out = vec![];
        for s in ["c", "b", "a"] {
            top_push(
                &mut out,
                Key {
                    source_id: "fixture".into(),
                    sense_id: s.into(),
                },
                1.,
                2,
            );
        }
        assert_eq!(
            out.iter()
                .map(|x| x.key.sense_id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
    }
}

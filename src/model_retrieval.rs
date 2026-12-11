// canary
//! Offline adapter: validates reference-model metadata and binds an index to the exact store rows.
use crate::{
    retrieval::{self, Index, IndexIdentity, Key, Vector},
    store::{Row, Store, StoreError},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const TOK: &str = "8bd47075711f75a143d1b78e01a41cc65c1c591b00d3cfeffc23db07adce1392";
const TEMPLATE: &str = "identity (no prefix)";
const POOL: &str = "attention-mask mean then L2 normalization";
const DIM: usize = 384;
const MAX_FILE: u64 = 64 * 1024 * 1024;
fn hash<T: Serialize + ?Sized>(x: &T) -> Result<String, StoreError> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(x)?)))
}
fn key(r: &Row) -> Key {
    Key {
        source_id: r.source_id.clone(),
        sense_id: r.sense_id.clone(),
    }
}
fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T, StoreError> {
    if std::fs::metadata(p)?.len() > MAX_FILE {
        return Err("model artifact too large".into());
    }
    Ok(serde_json::from_slice(&std::fs::read(p)?)?)
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    model: String,
    model_revision: String,
    model_sha256: String,
    tokenizer_sha256: String,
    input_template: String,
    pooling: String,
    dimensions: usize,
    max_length: usize,
    batch_size: usize,
    intra_op_threads: usize,
    inter_op_threads: usize,
    runtime: Value,
}
impl Profile {
    fn check(&self) -> Result<(), StoreError> {
        let (revision, sha) = match self.model.as_str() {
            "a8m" => (
                "c721113d59a1d91b447450324f51c4b3332c924a",
                "96d8cc6199e96357b21b2fb12f6d7ffd2d4abc7b182fe94b5468fbd6dc819af7",
            ),
            "a25m" => (
                "44f0b8af0f487acd0ccf1a7cb7ae7a29a6dfc09c",
                "d676a3d4f769e63de4bf6778068761eced1721f29b1b6909e94b3f9544e2edd3",
            ),
            _ => return Err("unsupported model".into()),
        };
        if self.model_revision != revision
            || self.model_sha256 != sha
            || self.tokenizer_sha256 != TOK
            || self.input_template != TEMPLATE
            || self.pooling != POOL
            || self.dimensions != DIM
            || self.max_length != 512
            || self.batch_size != 1
            || self.intra_op_threads != 2
            || self.inter_op_threads != 1
            || self.runtime["providers"] != json!(["CPUExecutionProvider"])
            || ["onnxruntime", "numpy", "tokenizers", "python"]
                .iter()
                .any(|k| self.runtime[*k].as_str().is_none_or(str::is_empty))
        {
            return Err("incompatible model profile".into());
        }
        Ok(())
    }
    fn identity(&self, rows: &[Row]) -> Result<IndexIdentity, StoreError> {
        Ok(IndexIdentity {
            corpus_sha256: hash(rows)?,
            model_revision: self.model_revision.clone(),
            model_sha256: self.model_sha256.clone(),
            tokenizer_sha256: self.tokenizer_sha256.clone(),
            input_template: self.input_template.clone(),
            pooling: self.pooling.clone(),
            dimensions: self.dimensions,
        })
    }
}
// Reference output contains additional measurement fields not part of ranking.
#[derive(Deserialize)]
struct Embeddings {
    #[serde(flatten)]
    profile: Profile,
    ordered_text_sha256: String,
    sample_count: usize,
    vectors: Vec<Vec<f32>>,
}
fn check_vectors(e: &Embeddings, texts: &[String]) -> Result<(), StoreError> {
    e.profile.check()?;
    if texts.is_empty()
        || e.sample_count != texts.len()
        || e.vectors.len() != texts.len()
        || e.ordered_text_sha256 != hash(texts)?
    {
        return Err("embedding input identity or cardinality mismatch".into());
    }
    Ok(())
}
/// Reuse the pinned reference-profile checks for a bounded single-query artifact.
pub(crate) fn read_query_embedding(
    path: &Path,
    query: &str,
) -> Result<(Value, Vec<f32>), StoreError> {
    let e: Embeddings = read(path)?;
    check_vectors(&e, &[query.into()])?;
    let v = &e.vectors[0];
    if v.len() != DIM
        || v.iter().any(|x| !x.is_finite())
        || (v.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>() - 1.).abs() > 1e-4
    {
        return Err("invalid query vector".into());
    }
    Ok((serde_json::to_value(&e.profile)?, v.clone()))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    profile: Profile,
    index: Index,
    ordered_text_sha256: String,
}
fn texts(rows: &[Row]) -> Vec<String> {
    rows.iter().map(|r| r.gloss.clone()).collect()
}
pub fn index_input(db: &Store) -> Result<Vec<String>, StoreError> {
    Ok(texts(&db.all_rows()?))
}
fn keys(rows: &[Row]) -> BTreeSet<Key> {
    rows.iter().map(key).collect()
}
fn build(rows: &[Row], e: Embeddings) -> Result<Bundle, StoreError> {
    check_vectors(&e, &texts(rows))?;
    let index = Index {
        identity: e.profile.identity(rows)?,
        vectors: rows
            .iter()
            .zip(e.vectors)
            .map(|(r, values)| Vector {
                key: key(r),
                values,
            })
            .collect(),
    };
    // Validate every vector and key before writing a bundle (no fabricated model inference).
    let probe = index.vectors.first().ok_or("empty index")?;
    index.rank(&index.identity, &probe.values, &keys(rows), 1)?;
    Ok(Bundle {
        profile: e.profile,
        index,
        ordered_text_sha256: e.ordered_text_sha256,
    })
}
pub fn build_index(db: &Store, embeddings: &Path) -> Result<Bundle, StoreError> {
    build(&db.all_rows()?, read(embeddings)?)
}
pub fn hybrid(
    db: &Store,
    query: &str,
    bundle_path: &Path,
    embedding_path: &Path,
) -> Result<Value, StoreError> {
    if query.trim().is_empty() || query.contains('\0') {
        return Err("invalid query".into());
    }
    let bundle: Bundle = read(bundle_path)?;
    let e: Embeddings = read(embedding_path)?;
    db.read_snapshot(|db| rank_snapshot(db, query, bundle, e))
}
fn rank_snapshot(
    db: &Store,
    query: &str,
    bundle: Bundle,
    e: Embeddings,
) -> Result<Value, StoreError> {
    let rows = db.all_rows()?;
    let texts = texts(&rows);
    check_vectors(&e, &[query.into()])?;
    if e.profile != bundle.profile || bundle.ordered_text_sha256 != hash(&texts)? {
        return Err("stale index or incompatible query profile".into());
    }
    let expected = bundle.profile.identity(&rows)?;
    let dense = bundle
        .index
        .rank(&expected, &e.vectors[0], &keys(&rows), 20)?;
    let lexical = db.search(query, 20)?;
    let fused = retrieval::fuse(
        &lexical.iter().map(key).collect::<Vec<_>>(),
        &dense.iter().map(|r| r.key.clone()).collect::<Vec<_>>(),
        20,
    )?;
    let by_key: BTreeMap<_, _> = rows.iter().map(|r| (key(r), r)).collect();
    let mut candidates = Vec::new();
    for rank in &fused {
        let row = by_key.get(&rank.key).ok_or("rank key not in store")?;
        candidates.push(json!({"row":row,"rank":rank,"manifests":db.sense_manifests(&row.source_id,&row.sense_id)?,
          "approval":if row.source_id=="approved"{db.approval_evidence(&row.sense_id)?}else{None}}));
    }
    Ok(
        json!({"outcome":if candidates.is_empty(){"abstain"}else{"ambiguous"},"query":query,
      "retrieval":"lexical_dense_rrf","candidates":candidates,"lexical":lexical.iter().map(key).collect::<Vec<_>>(),"dense":dense,
      "index_identity":expected,"semantic_status":"unknown","place_status":"unknown",
      "reason":"ranking is not semantic equivalence; reference embedding metadata is not cryptographic proof of inference"}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> Profile {
        Profile {
            model: "a8m".into(),
            model_revision: "c721113d59a1d91b447450324f51c4b3332c924a".into(),
            model_sha256: "96d8cc6199e96357b21b2fb12f6d7ffd2d4abc7b182fe94b5468fbd6dc819af7".into(),
            tokenizer_sha256: TOK.into(),
            input_template: TEMPLATE.into(),
            pooling: POOL.into(),
            dimensions: DIM,
            max_length: 512,
            batch_size: 1,
            intra_op_threads: 2,
            inter_op_threads: 1,
            runtime: json!({"providers":["CPUExecutionProvider"],"onnxruntime":"test","numpy":"test","tokenizers":"test","python":"test"}),
        }
    }
    fn row() -> Row {
        Row {
            source_id: "fixture".into(),
            sense_id: "a".into(),
            word: "bajra".into(),
            language: "ja".into(),
            kind: "gismu".into(),
            gloss: "走る".into(),
        }
    }
    #[test]
    fn binding() {
        let rows = vec![row()];
        let mut v = vec![0.; DIM];
        v[0] = 1.;
        let make = || Embeddings {
            profile: profile(),
            ordered_text_sha256: hash(&texts(&rows)).unwrap(),
            sample_count: 1,
            vectors: vec![v.clone()],
        };
        let bundle = build(&rows, make()).unwrap();
        let mut altered = rows.clone();
        altered[0].sense_id = "b".into();
        assert!(bundle
            .index
            .rank(
                &profile().identity(&altered).unwrap(),
                &v,
                &keys(&altered),
                1
            )
            .is_err());
        let mut bad = make();
        bad.ordered_text_sha256 = "0".repeat(64);
        assert!(build(&rows, bad).is_err());
        let mut bad = make();
        bad.profile.model_revision = "wrong".into();
        assert!(build(&rows, bad).is_err());
        let mut bad = make();
        bad.vectors[0][0] = 0.;
        assert!(build(&rows, bad).is_err());
        // Reference result contains unrelated measurement fields. They do not alter validated metadata.
        let mut artifact = serde_json::to_value(profile()).unwrap();
        artifact["ordered_text_sha256"] = json!(hash(&texts(&rows)).unwrap());
        artifact["sample_count"] = json!(1);
        artifact["vectors"] = json!([v]);
        artifact["timings"] = json!({});
        let decoded: Embeddings = serde_json::from_value(artifact).unwrap();
        assert!(build(&rows, decoded).is_ok());
    }
}

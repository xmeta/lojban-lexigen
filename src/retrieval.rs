// canary
//! Deterministic exact dense retrieval and reciprocal rank fusion. No model runtime.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub source_id: String,
    pub sense_id: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexIdentity {
    pub corpus_sha256: String,
    pub model_revision: String,
    pub model_sha256: String,
    pub tokenizer_sha256: String,
    pub input_template: String,
    pub pooling: String,
    pub dimensions: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vector {
    pub key: Key,
    pub values: Vec<f32>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    pub identity: IndexIdentity,
    pub vectors: Vec<Vector>,
}
#[derive(Debug, Clone, Serialize)]
pub struct Ranked {
    pub key: Key,
    pub score: f64,
    pub lexical_rank: Option<usize>,
    pub dense_rank: Option<usize>,
}
fn hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|x| x.is_ascii_hexdigit())
}
fn valid_vector(v: &[f32], dim: usize) -> bool {
    v.len() == dim
        && v.iter().all(|x| x.is_finite())
        && (v.iter().map(|x| f64::from(*x).powi(2)).sum::<f64>() - 1.0).abs() <= 1e-4
}
impl Index {
    pub fn rank(
        &self,
        expected: &IndexIdentity,
        query: &[f32],
        expected_keys: &BTreeSet<Key>,
        limit: usize,
    ) -> Result<Vec<Ranked>, String> {
        let i = &self.identity;
        if i != expected
            || i.dimensions == 0
            || i.dimensions > 4096
            || ![&i.corpus_sha256, &i.model_sha256, &i.tokenizer_sha256]
                .iter()
                .all(|s| hash(s))
            || [&i.model_revision, &i.input_template, &i.pooling]
                .iter()
                .any(|s| s.trim().is_empty())
            || !valid_vector(query, i.dimensions)
        {
            return Err("incompatible identity or query".into());
        }
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for row in &self.vectors {
            if !valid_vector(&row.values, i.dimensions) || !seen.insert(row.key.clone()) {
                return Err("invalid vector or duplicate key".into());
            }
            let score = row
                .values
                .iter()
                .zip(query)
                .map(|(a, b)| f64::from(*a) * f64::from(*b))
                .sum();
            out.push(Ranked {
                key: row.key.clone(),
                score,
                lexical_rank: None,
                dense_rank: None,
            });
        }
        if seen != *expected_keys || seen.is_empty() {
            return Err("index key coverage mismatch".into());
        }
        out.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.key.cmp(&b.key)));
        out.truncate(limit);
        for (i, r) in out.iter_mut().enumerate() {
            r.dense_rank = Some(i + 1)
        }
        Ok(out)
    }
}
pub fn fuse(lexical: &[Key], dense: &[Key], limit: usize) -> Result<Vec<Ranked>, String> {
    let mut rows = BTreeMap::<Key, Ranked>::new();
    for (keys, is_dense) in [(lexical, false), (dense, true)] {
        let mut seen = BTreeSet::new();
        for (i, key) in keys.iter().enumerate() {
            if !seen.insert(key) {
                return Err("duplicate ranked key".into());
            }
            let r = rows.entry(key.clone()).or_insert(Ranked {
                key: key.clone(),
                score: 0.,
                lexical_rank: None,
                dense_rank: None,
            });
            let rank = i + 1;
            r.score += 1. / (60. + rank as f64);
            if is_dense {
                r.dense_rank = Some(rank)
            } else {
                r.lexical_rank = Some(rank)
            }
        }
    }
    let mut out: Vec<_> = rows.into_values().collect();
    out.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.key.cmp(&b.key)));
    out.truncate(limit);
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn key(s: &str) -> Key {
        Key {
            source_id: "fixture".into(),
            sense_id: s.into(),
        }
    }
    #[test]
    fn rank_fuse_and_invalid() {
        let a = key("a");
        let b = key("b");
        let i = IndexIdentity {
            corpus_sha256: "a".repeat(64),
            model_sha256: "b".repeat(64),
            tokenizer_sha256: "c".repeat(64),
            model_revision: "synthetic".into(),
            input_template: "fixture".into(),
            pooling: "fixture".into(),
            dimensions: 2,
        };
        let mut index = Index {
            identity: i.clone(),
            vectors: vec![
                Vector {
                    key: a.clone(),
                    values: vec![1., 0.],
                },
                Vector {
                    key: b.clone(),
                    values: vec![0., 1.],
                },
            ],
        };
        let keys = BTreeSet::from([a.clone(), b.clone()]);
        assert_eq!(index.rank(&i, &[0., 1.], &keys, 2).unwrap()[0].key, b);
        assert_eq!(
            fuse(&[a.clone(), b.clone()], std::slice::from_ref(&b), 2).unwrap()[0].key,
            b
        );
        assert!(fuse(&[a.clone(), a], &[], 2).is_err());
        index.vectors[0].values[0] = f32::NAN;
        assert!(index.rank(&i, &[0., 1.], &keys, 2).is_err());
    }
}

// canary
//! Explicit context reranking of existing lexical candidates. No sense is
//! selected automatically and context-only hits are not added as synonyms.
use crate::store::{Row, Store, StoreError};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn valid(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 4096 && !s.contains('\0')
}

fn key(r: &Row) -> (&str, &str) {
    (&r.source_id, &r.sense_id)
}

#[derive(Debug)]
struct Entry<'a> {
    row: &'a Row,
    query_rank: usize,
    context_rank: Option<usize>,
    exact: bool,
    score: f64,
}

fn rank<'a>(query: &str, rows: &'a [Row], context: &'a [Row]) -> Vec<Entry<'a>> {
    let ranks: BTreeMap<_, _> = context
        .iter()
        .enumerate()
        .map(|(i, r)| (key(r), i + 1))
        .collect();
    let mut entries = rows
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let query_rank = i + 1;
            let context_rank = ranks.get(&key(row)).copied();
            Entry {
                row,
                query_rank,
                context_rank,
                exact: row.word == query || row.gloss == query,
                score: 1. / (60. + query_rank as f64)
                    + context_rank.map_or(0., |r| 1. / (60. + r as f64)),
            }
        })
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| {
        b.exact
            .cmp(&a.exact)
            .then(b.score.total_cmp(&a.score))
            .then(key(a.row).cmp(&key(b.row)))
    });
    entries
}

/// Return only sense identities in the same order as the interactive CLI.
pub fn ranked_keys(query: &str, rows: &[Row], context: &[Row]) -> Vec<[String; 2]> {
    rank(query, rows, context)
        .into_iter()
        .map(|e| [e.row.source_id.clone(), e.row.sense_id.clone()])
        .collect()
}

pub fn compare(db: &Store, query: &str, context: &str) -> Result<Value, StoreError> {
    if !valid(query) || !valid(context) {
        return Err("invalid query or explicit context".into());
    }
    db.read_snapshot(|db| {
        let q = db.search(query, 20)?;
        let c = db.search(context, 100)?;
        let ranked = rank(query, &q, &c);
        let mut groups = BTreeMap::<&str, Vec<Value>>::new();
        let mut candidates = Vec::new();
        for (i, r) in ranked.iter().enumerate() {
            groups.entry(&r.row.word).or_default().push(json!({
                "source_id":r.row.source_id,"sense_id":r.row.sense_id,"rank":i+1
            }));
            candidates.push(json!({
                "row":r.row,"rank":i+1,"query_rank":r.query_rank,
                "context_rank":r.context_rank,"exact_query":r.exact,
                "rrf_score":r.score,
                "manifests":db.sense_manifests(&r.row.source_id,&r.row.sense_id)?,
                "definition_evidence":crate::semantic_detail::evidence(r.row),
                "approval":if r.row.source_id=="approved"{db.approval_evidence(&r.row.sense_id)?}else{None}
            }));
        }
        Ok(json!({
            "query":query,"explicit_context":context,
            "corpus_sha256":db.corpus_sha256()?,"provenance_sha256":db.provenance_sha256()?,
            "outcome":if candidates.is_empty(){"abstain"}else{"ambiguous"},
            "candidates":candidates,"word_groups":groups,
            "query_candidate_count":q.len(),"context_candidate_count":c.len(),
            "ranking_scope":"query top20 reranked by context top100 exact sense key overlap; exact query first",
            "semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown",
            "approval_status":"unapproved","selected_existing":[],"new_candidates":[],
            "reason":"context lexical overlap is not equivalence; review distinct senses; no automatic selection"
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(id: &str, word: &str, gloss: &str) -> Row {
        Row {
            source_id: "fixture".into(),
            sense_id: id.into(),
            word: word.into(),
            language: "ja".into(),
            kind: "gismu".into(),
            gloss: gloss.into(),
        }
    }
    #[test]
    fn sense_overlap_not_word_alias() {
        let a = row("a", "melbi", "one");
        let b = row("b", "melbi", "two");
        let outside = row("z", "klama", "context");
        let q = [a.clone(), b.clone()];
        let c = [outside, b];
        let ranked = rank("query", &q, &c);
        assert_eq!(ranked[0].row.sense_id, "b");
        assert_eq!(ranked[1].context_rank, None);
        assert_eq!(ranked.len(), 2);
        assert_eq!(rank("one", &q, &c)[0].row.sense_id, "a");
        assert!(rank("query", &[], &c).is_empty());
    }
}

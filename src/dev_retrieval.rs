// canary
//! Development-only retrieval observations, never gold or approval.
use crate::store::{Store, StoreError};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    time::Instant,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    scope: String,
    corpus_sha256: String,
    provenance_sha256: String,
    cases: Vec<Case>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    case_id: String,
    group_id: String,
    primary_stratum: u8,
    split: String,
    query: String,
    context: Option<String>,
}
fn valid(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 4096 && !s.contains('\0')
}
fn validate(input: &Input) -> Result<(), StoreError> {
    let mut ids = BTreeSet::new();
    let mut groups = BTreeSet::new();
    let mut strata = BTreeMap::new();
    if input.scope != "exposed_development_retrieval_v1" || input.cases.len() != 96 {
        return Err("only 96 exposed development groups supported".into());
    }
    for c in &input.cases {
        if c.split != "dev"
            || !(1..=6).contains(&c.primary_stratum)
            || !valid(&c.case_id)
            || !valid(&c.group_id)
            || !valid(&c.query)
            || c.context.as_ref().is_some_and(|x| !valid(x))
            || !ids.insert(&c.case_id)
            || !groups.insert(&c.group_id)
        {
            return Err("invalid development case".into());
        }
        *strata.entry(c.primary_stratum).or_insert(0) += 1;
    }
    if (1..=6).any(|s| strata.get(&s) != Some(&16)) {
        return Err("development strata mismatch".into());
    }
    Ok(())
}
const MAX_INPUT: u64 = 2 * 1024 * 1024;

fn read_input(path: &Path) -> Result<Input, StoreError> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() || meta.len() > MAX_INPUT {
        return Err("input too large".into());
    }
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_INPUT {
        return Err("invalid development input file".into());
    }
    let mut raw = Vec::new();
    file.take(MAX_INPUT + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_INPUT {
        return Err("input too large".into());
    }
    Ok(serde_json::from_slice(&raw)?)
}
pub fn run(db: &Store, path: &Path) -> Result<Value, StoreError> {
    let input = read_input(path)?;
    validate(&input)?;
    db.read_snapshot(|db| {
        if db.corpus_sha256()? != input.corpus_sha256
            || db.provenance_sha256()? != input.provenance_sha256
        {
            return Err("stale development corpus".into());
        }
        db.visit_rows(|r| {
            if r.source_id == "approved" {
                Err("approved overlay prohibited".into())
            } else {
                Ok(())
            }
        })?;
        let mut observations = Vec::new();
        for c in input.cases {
            let t = Instant::now();
            let q = db.search(&c.query, 20)?;
            let lexical_s = t.elapsed().as_secs_f64();
            let lexical: Vec<_> = q.iter().map(|r| [&r.source_id, &r.sense_id]).collect();
            let t = Instant::now();
            let contextual = if let Some(context) = c.context {
                Some(crate::context_search::ranked_keys(
                    &c.query,
                    &q,
                    &db.search(&context, 100)?,
                ))
            } else {
                None
            };
            observations.push(json!({"case_id":c.case_id,"lexical":lexical,
                "contextual":contextual,"lexical_s":lexical_s,
                "contextual_s":contextual.as_ref().map(|_|t.elapsed().as_secs_f64()),
                "outcome":if q.is_empty(){"abstain"}else{"ambiguous"},
                "adopted_sense_id":null,"semantic_status":"unknown"}));
        }
        Ok(
            json!({"scope":"exposed_development_retrieval_v1","corpus_sha256":input.corpus_sha256,
            "provenance_sha256":input.provenance_sha256,"observations":observations,
            "human_gate":false,"gates_pass":false}),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_input_file() {
        let dir = std::env::temp_dir().join(format!("lexigen-dev-input-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        assert!(read_input(&dir).is_err());
        let p = dir.join("input.json");
        std::fs::write(&p, vec![b' '; MAX_INPUT as usize + 1]).unwrap();
        assert!(read_input(&p).is_err());
        std::fs::write(&p, b"{}").unwrap();
        assert!(read_input(&p).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn reject_nondev_and_incomplete_groups() {
        let mut i = Input {
            scope: "exposed_development_retrieval_v1".into(),
            corpus_sha256: "a".repeat(64),
            provenance_sha256: "b".repeat(64),
            cases: (1..=6)
                .flat_map(|s| {
                    (0..16).map(move |n| Case {
                        case_id: format!("c{s}-{n}"),
                        group_id: format!("g{s}-{n}"),
                        primary_stratum: s,
                        split: "dev".into(),
                        query: format!("synthetic{s}-{n}"),
                        context: None,
                    })
                })
                .collect(),
        };
        assert!(validate(&i).is_ok());
        i.cases[0].split = "test".into();
        assert!(validate(&i).is_err());
        i.cases[0].split = "dev".into();
        i.cases.pop();
        assert!(validate(&i).is_err());
    }
}

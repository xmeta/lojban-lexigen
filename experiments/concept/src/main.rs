//! Offline single-request concept proposal (isolated candidate, not the product CLI).
//!
//! The pinned product sources are compiled unmodified into this crate; the
//! only addition to `Store` is the whole-query substring lookup below. This
//! keeps src/lib.rs, src/main.rs and src/store.rs byte-identical to the frozen
//! product source capsule.
#![allow(dead_code)]

#[path = "../../../src/morph.rs"]
mod morph;
#[path = "../../../src/semantic_detail.rs"]
mod semantic_detail;

mod store {
    impl Store {
        /// Whole-query substring match, used for CJK concept queries where FTS
        /// tokenization is per character. A contiguous query phrase in a word or
        /// gloss is a candidate; a single shared character is not.
        pub fn search_substring(&self, query: &str, limit: usize) -> Result<Vec<Row>, StoreError> {
            if !valid(query) || limit == 0 {
                return Ok(Vec::new());
            }
            let mut stmt = self.db.prepare(
                "SELECT source_id,sense_id,word,language,kind,gloss FROM senses
          WHERE instr(gloss,?1)>0 OR instr(word,?1)>0
          ORDER BY CASE WHEN word=?1 THEN 0 WHEN gloss=?1 THEN 1 ELSE 2 END,
          source_id, sense_id LIMIT ?2",
            )?;
            let results = stmt
                .query_map(
                    params![query, i64::try_from(limit).unwrap_or(i64::MAX)],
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
    }

    include!("../../../src/store.rs");
}
mod concept;

use serde_json::json;
use std::path::Path;

fn run(a: &[String]) -> Result<serde_json::Value, store::StoreError> {
    if a.len() < 4 {
        return Err("usage: concept DB GISMU RAFSI QUERY [ROOT...]".into());
    }
    let db = store::Store::open_lookup_readonly(&a[0])?;
    let lex = morph::Lexicon::open(Path::new(&a[1]), Path::new(&a[2]))?;
    let roots = a[4..].iter().map(String::as_str).collect::<Vec<_>>();
    concept::propose(&db, &lex, &a[3], &roots)
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(v) => println!("{}", serde_json::to_string_pretty(&v).expect("JSON")),
        Err(e) => {
            eprintln!("{}", json!({"error": e.to_string()}));
            std::process::exit(1)
        }
    }
}

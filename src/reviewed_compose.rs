//! Shared native read-only composition for legacy and managed callers.
//! Reviewed rows are supplied only by a trusted full-census ranking/session
//! adapter after its own explicit one-use dismissal. This module checks the
//! actual SQLite state, not that adapter's authority or semantic quality.
use crate::{
    morph::{Lexicon, MultiCandidate},
    store::{Row, Store, StoreError},
};
use std::collections::BTreeSet;

pub enum Composition {
    Existing(Vec<Row>),
    Proposed(Vec<MultiCandidate>),
}

fn validate_query(query: &str) -> Result<(), StoreError> {
    if query.chars().count() > 256
        || !query.chars().any(char::is_alphanumeric)
        || query.chars().any(|c| c.is_control() || c == '\u{fffd}')
    {
        return Err("invalid composition query".into());
    }
    Ok(())
}

fn generate(db: &Store, lex: &Lexicon, roots: &[&str]) -> Result<Vec<MultiCandidate>, StoreError> {
    let mut choices = Vec::new();
    for candidate in lex.generate_multi(roots)? {
        if !db.exact_word_exists(&candidate.word)? {
            if lex.decompose_multi(&candidate.word)?.as_slice() != std::slice::from_ref(&candidate)
            {
                return Err("morphology round trip mismatch".into());
            }
            choices.push(candidate);
        }
    }
    Ok(choices)
}

/// The existing product CLI retains existing-word priority, without a
/// caller-supplied review override. Search and generation share one snapshot.
pub fn without_review(
    db: &Store,
    lex: &Lexicon,
    query: &str,
    roots: &[&str],
) -> Result<Composition, StoreError> {
    validate_query(query)?;
    db.read_snapshot(|s| {
        let hits = s.search(query, 20)?;
        if !hits.is_empty() {
            return Ok(Composition::Existing(hits));
        }
        Ok(Composition::Proposed(generate(s, lex, roots)?))
    })
}

/// Native half of the managed reviewed path. No untrusted JSON/CLI entry
/// exposes this override. The trusted caller checks normalized exact matches,
/// complete Japanese ranking, token freshness, and separate admission.
pub fn after_review(
    db: &Store,
    lex: &Lexicon,
    query: &str,
    roots: &[&str],
    reviewed: &[Row],
    snapshot: &str,
) -> Result<Vec<MultiCandidate>, StoreError> {
    validate_query(query)?;
    if reviewed.len() > 20 {
        return Err("reviewed census exceeds limit".into());
    }
    db.read_snapshot(|s| {
        s.verify_operation_snapshot(snapshot)?;
        let mut seen = BTreeSet::new();
        for row in reviewed {
            if !seen.insert((&row.source_id, &row.sense_id))
                || row.word == query
                || row.gloss == query
                || s.row_by_key(&row.source_id, &row.sense_id)?.as_ref() != Some(row)
            {
                return Err("invalid reviewed row".into());
            }
        }
        // Direct full-row exact check is independent of the FTS index.
        s.visit_rows(|row| {
            if row.word == query || row.gloss == query {
                return Err("exact existing row".into());
            }
            Ok(())
        })?;
        let existing = s.search(query, 21)?;
        if existing.len() > 20 || existing.iter().any(|r| !reviewed.contains(r)) {
            return Err("incomplete native lexical review".into());
        }
        generate(s, lex, roots)
    })
}

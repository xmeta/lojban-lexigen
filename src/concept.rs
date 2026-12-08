//! Single-request offline concept proposal.
//!
//! The lexical snapshot is searched first. A lujvo is proposed only when that
//! snapshot yields no candidate, and only through the pinned deterministic
//! morphology lexicon. Every verification axis is reported separately and no
//! axis is promoted without evidence: morphology and unique round-trip come
//! from the pinned word lists, while syntax, semantics and place structure are
//! unknown, and user approval is always separate.
use crate::{
    morph::Lexicon,
    semantic_detail,
    store::{Row, Store, StoreError},
};
use serde_json::{json, Value};

pub const SCOPE: &str = "local-offline-concept-proposal/v1";
const MAX_EXISTING: usize = 20;
const MAX_PROPOSED: usize = 12;
const MAX_COMPONENT_SENSES: usize = 8;

struct Component {
    root: String,
    rows: Vec<Row>,
}

fn valid_query(query: &str) -> bool {
    !query.trim().is_empty() && query.len() <= 1024 && !query.contains('\0')
}

fn is_cjk(query: &str) -> bool {
    query
        .chars()
        .any(|c| matches!(c as u32, 0x3040..=0x30ff | 0x3400..=0x9fff | 0xf900..=0xfaff))
}

/// Identity here is surface or gloss equality in the local snapshot. It is not
/// semantic equivalence, and a missing snapshot row is not language absence.
fn exact(row: &Row, query: &str) -> bool {
    row.word == query || row.gloss == query
}

/// Base morphology is the pinned word list; imported snapshots are the existing
/// dictionary; `approved` rows are the user's local dictionary; a generated
/// lujvo is a candidate until separately approved. Official and community
/// imports stay one layer because the snapshot manifest, not a guessed label,
/// records their provenance.
fn layer(row: &Row) -> &'static str {
    if row.source_id == "approved" {
        "local_approved"
    } else {
        "imported_snapshot"
    }
}

fn row_evidence(db: &Store, row: &Row) -> Result<Value, StoreError> {
    Ok(json!({
        "source_id": row.source_id,
        "sense_id": row.sense_id,
        "word": row.word,
        "kind": row.kind,
        "gloss": row.gloss,
        "layer": layer(row),
        "manifests": db.sense_manifests(&row.source_id, &row.sense_id)?,
        "approval": if row.source_id == "approved" {
            db.approval_evidence(&row.sense_id)?
        } else {
            None
        },
    }))
}

fn component(db: &Store, root: &str) -> Result<Component, StoreError> {
    let rows = db
        .search_gismu(root, MAX_COMPONENT_SENSES)?
        .into_iter()
        .filter(|row| row.word == root)
        .collect();
    Ok(Component {
        root: root.to_string(),
        rows,
    })
}

fn component_evidence(db: &Store, component: &Component) -> Result<Value, StoreError> {
    let resolution = match component.rows.len() {
        0 => "unresolved_in_snapshot",
        1 => "unique_in_snapshot",
        _ => "ambiguous_across_sources",
    };
    Ok(json!({
        "root": &component.root,
        "resolution": resolution,
        "senses": component
            .rows
            .iter()
            .map(|row| row_evidence(db, row))
            .collect::<Result<Vec<_>, _>>()?,
    }))
}

fn dictionary_layers(db: &Store, lex: &Lexicon) -> Result<Value, StoreError> {
    let rows = db.all_rows()?;
    let local_approved = rows
        .iter()
        .filter(|row| row.source_id == "approved")
        .count();
    let mut sources = db.manifests()?;
    sources.sort_by(|a, b| a.source_id.cmp(&b.source_id).then(a.sha256.cmp(&b.sha256)));
    let (gismu_sha256, rafsi_sha256) = lex.source_hashes();
    Ok(json!({
        "base_morphology": {
            "gismu_sha256": gismu_sha256,
            "rafsi_sha256": rafsi_sha256,
            "scope": crate::morph::MULTI_MORPHOLOGY_SCOPE,
            "status": "pinned",
        },
        "imported_snapshot": {
            "sense_count": rows.len() - local_approved,
            "sources": sources
                .iter()
                .map(|m| json!({
                    "source_id": &m.source_id,
                    "canonical_url": &m.canonical_url,
                    "revision": &m.revision,
                    "license_status": &m.license_status,
                    "snapshot_sha256": &m.sha256,
                    "row_count": m.row_count,
                }))
                .collect::<Vec<_>>(),
        },
        "local_approved": {"sense_count": local_approved},
        "generated_candidate": {"stored": false},
    }))
}

pub fn propose(
    db: &Store,
    lex: &Lexicon,
    query: &str,
    roots: &[&str],
) -> Result<Value, StoreError> {
    if !valid_query(query) {
        return Err(
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid concept query").into(),
        );
    }
    // Candidates, provenance and layer counts come from one committed state.
    db.read_snapshot(|db| {
        let token_hits = db.search(query, MAX_EXISTING)?;
        // CJK text is tokenized per character, so one shared character is not
        // candidate evidence. Require the contiguous query phrase instead and
        // keep the token-only rows as a reported count, not as candidates.
        let cjk = is_cjk(query);
        let phrase_hits = if cjk {
            db.search_substring(query, MAX_EXISTING)?
        } else {
            Vec::new()
        };
        let weak_character_matches = if cjk {
            token_hits
                .iter()
                .filter(|token| {
                    !phrase_hits
                        .iter()
                        .any(|p| p.source_id == token.source_id && p.sense_id == token.sense_id)
                })
                .count()
        } else {
            0
        };
        let existing = if cjk { phrase_hits } else { token_hits };
        let exact_hits = existing.iter().filter(|row| exact(row, query)).count();
        let mut components = Vec::new();
        let mut proposed = Vec::new();
        let mut generated_total = 0usize;
        let mut collisions = 0usize;
        let mut round_trip_rejected = 0usize;
        let mut morphology = "not_applicable";
        let mut round_trip = "not_applicable";
        let (outcome, reason): (&str, String) = if !existing.is_empty() {
            if exact_hits == 1 {
                (
                    "existing",
                    "one exact word or gloss match in the local snapshot; review the sense before use".into(),
                )
            } else {
                (
                    "ambiguous",
                    "lexical candidates require explicit review; no single exact sense was identified".into(),
                )
            }
        } else if roots.is_empty() {
            (
                "abstain",
                "no lexical candidate and no component roots supplied; snapshot absence is not language absence".into(),
            )
        } else {
            morphology = "pass";
            for root in roots {
                components.push(component(db, root)?);
            }
            match lex.generate_multi(roots) {
                Err(error) => {
                    morphology = "rejected";
                    ("abstain", format!("morphology rejected the request: {error}"))
                }
                Ok(candidates) => {
                    generated_total = candidates.len();
                    for candidate in candidates {
                        if db.exact_word_exists(&candidate.word)? {
                            collisions += 1;
                            continue;
                        }
                        // Generation already requires this internally; the
                        // check is repeated so a proposal never rests on an
                        // unverified round-trip.
                        let decomposition = lex.decompose_multi(&candidate.word)?;
                        if decomposition.len() != 1 || decomposition[0] != candidate {
                            round_trip_rejected += 1;
                            continue;
                        }
                        if proposed.len() < MAX_PROPOSED {
                            proposed.push(candidate);
                        }
                    }
                    if proposed.is_empty() {
                        round_trip = if round_trip_rejected > 0 {
                            "round_trip_failed"
                        } else {
                            "not_applicable"
                        };
                        if collisions > 0 {
                            (
                                "abstain",
                                format!(
                                    "all {collisions} morphology-valid candidates collide with existing dictionary words"
                                ),
                            )
                        } else {
                            (
                                "abstain",
                                "no morphology-valid candidate was produced for these components".into(),
                            )
                        }
                    } else {
                        round_trip = if round_trip_rejected > 0 {
                            "partial_unique_verified"
                        } else {
                            "unique_verified"
                        };
                        (
                            "proposed",
                            "unverified proposal; existing candidates were absent from this snapshot and human meaning, place and syntax review is required".into(),
                        )
                    }
                }
            }
        };

        let selected: Option<Row> = if outcome == "existing" {
            existing.iter().find(|row| exact(row, query)).cloned()
        } else {
            None
        };
        // The head component is the last supplied root, a hypothesis only.
        // Several dictionaries may define that root, so every distinct head
        // sense per candidate is retained and labelled unverified rather than
        // silently choosing one.
        let heads: Vec<Row> = components
            .last()
            .map(|component| component.rows.iter().take(3).cloned().collect())
            .unwrap_or_default();
        let mut details = Vec::new();
        if let Some(row) = &selected {
            details.push(semantic_detail::draft(row, &row.word, false));
        }
        for candidate in &proposed {
            for head in &heads {
                details.push(semantic_detail::draft(head, &candidate.word, true));
            }
        }

        let new_candidates = proposed
            .iter()
            .map(|candidate| {
                json!({
                    "word": &candidate.word,
                    "components": &candidate.components,
                    "rafsi": &candidate.rafsi,
                    "score": candidate.score,
                    "round_trip": "unique_verified",
                    "layer": "generated_candidate",
                })
            })
            .collect::<Vec<_>>();
        let existing_evidence = existing
            .iter()
            .map(|row| row_evidence(db, row))
            .collect::<Result<Vec<_>, _>>()?;
        let component_evidence = components
            .iter()
            .map(|component| component_evidence(db, component))
            .collect::<Result<Vec<_>, _>>()?;
        let layers = dictionary_layers(db, lex)?;
        let (gismu_sha256, rafsi_sha256) = lex.source_hashes();

        Ok(json!({
            "scope": SCOPE,
            "query": query,
            "outcome": outcome,
            "reason": reason,
            "retrieval": {
                "mode": if cjk {"cjk_contiguous_phrase"} else {"lexical_tokens"},
                "weak_character_match_count": weak_character_matches,
                "note": "A character-only CJK match, and an absent snapshot row, are not candidate evidence.",
            },
            "existing_candidates": existing,
            "existing_evidence": existing_evidence,
            "selected_existing": selected,
            "new_candidates": new_candidates,
            "new_candidate_count": proposed.len(),
            "generated_candidate_total": generated_total,
            "candidate_collisions_with_existing": collisions,
            "component_evidence": component_evidence,
            "definition_hypotheses": details,
            "dictionary_layers": layers,
            "validation": {
                "morphology": morphology,
                "round_trip": round_trip,
                "syntax": "unknown",
                "semantic": "unknown",
                "place": "unknown",
                "approval": "unapproved",
                "quality": "unmeasured",
            },
            "morphology_scope": crate::morph::MULTI_MORPHOLOGY_SCOPE,
            "gismu_sha256": gismu_sha256,
            "rafsi_sha256": rafsi_sha256,
            "uncertainty": "Exact matches are surface or gloss identity in one snapshot, not semantic equivalence. Generated words are morphology-only candidates; the head hypothesis, place excerpts and example templates are unverified, and an approval is a separate local dictionary action.",
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Manifest, Proposal};
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "lexigen-concept-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn import(db_path: &std::path::Path, dir: &std::path::Path, rows: &[Row]) {
        let rows_path = dir.join("rows.json");
        let manifest_path = dir.join("manifest.json");
        let bytes = serde_json::to_vec(rows).unwrap();
        let manifest = Manifest {
            schema_version: 1,
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            row_count: rows.len(),
            source_id: "fixture".into(),
            language: "ja".into(),
            canonical_url: "https://example.invalid/fixture".into(),
            revision: Some("synthetic-concept".into()),
            license_status: "local_use_permitted".into(),
        };
        std::fs::write(&rows_path, bytes).unwrap();
        std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mut db = Store::open(db_path).unwrap();
        db.import(&manifest_path, &rows_path).unwrap();
    }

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
    fn existing_priority_ambiguity_and_abstention() {
        let dir = temp_dir("existing");
        let db_path = dir.join("store.sqlite");
        import(
            &db_path,
            &dir,
            &[row("1", "melbi", "$x_1$ は美しい"), row("2", "nanmu", "男")],
        );
        let db = Store::open(&db_path).unwrap();
        let lex = Lexicon::synthetic_fixture();

        let exact = propose(&db, &lex, "melbi", &[]).unwrap();
        assert_eq!(exact["outcome"], "existing");
        assert_eq!(exact["selected_existing"]["sense_id"], "1");
        assert_eq!(exact["validation"]["morphology"], "not_applicable");
        assert_eq!(exact["validation"]["semantic"], "unknown");
        assert_eq!(exact["validation"]["approval"], "unapproved");
        assert_eq!(
            exact["definition_hypotheses"][0]["example_templates"][0],
            "da melbi"
        );
        assert_eq!(exact["definition_hypotheses"][0]["place_status"], "unknown");

        // A weak lexical hit is held for review, never turned into `existing`.
        let weak = propose(&db, &lex, "美し", &[]).unwrap();
        assert_eq!(weak["outcome"], "ambiguous");
        assert!(weak["selected_existing"].is_null());
        assert!(weak["definition_hypotheses"].as_array().unwrap().is_empty());

        // A shared character alone is not candidate evidence.
        let noise = propose(&db, &lex, "美男子", &[]).unwrap();
        assert_eq!(noise["outcome"], "abstain");
        assert_eq!(noise["retrieval"]["mode"], "cjk_contiguous_phrase");
        assert!(
            noise["retrieval"]["weak_character_match_count"]
                .as_u64()
                .unwrap()
                >= 1
        );
        assert!(noise["existing_candidates"].as_array().unwrap().is_empty());

        // A contiguous phrase inside a definition is a candidate to review.
        let phrase = propose(&db, &lex, "は美し", &[]).unwrap();
        assert_eq!(phrase["outcome"], "ambiguous");
        assert_eq!(phrase["existing_candidates"][0]["word"], "melbi");

        let missing = propose(&db, &lex, "未知概念", &[]).unwrap();
        assert_eq!(missing["outcome"], "abstain");
        assert_eq!(
            missing["dictionary_layers"]["imported_snapshot"]["sense_count"],
            2
        );
        assert_eq!(
            missing["dictionary_layers"]["imported_snapshot"]["sources"][0]["source_id"],
            "fixture"
        );
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn proposal_is_deterministic_round_tripped_and_fails_closed() {
        let dir = temp_dir("proposal");
        let db_path = dir.join("store.sqlite");
        import(
            &db_path,
            &dir,
            &[
                row("9", "bajra", "走る"),
                row("10", "melbi", "$x_1$ は美しい"),
                row("11", "nanmu", "男"),
            ],
        );
        let db = Store::open(&db_path).unwrap();
        let lex = Lexicon::synthetic_fixture();

        let first = propose(&db, &lex, "イケメン", &["melbi", "nanmu"]).unwrap();
        let second = propose(&db, &lex, "イケメン", &["melbi", "nanmu"]).unwrap();
        assert_eq!(first, second);
        assert_eq!(first["outcome"], "proposed");
        let melnau = first["new_candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["word"] == "melnau")
            .expect("melnau candidate");
        assert_eq!(melnau["round_trip"], "unique_verified");
        assert_eq!(melnau["components"], json!(["melbi", "nanmu"]));
        assert_eq!(melnau["rafsi"], json!(["mel", "nau"]));
        assert_eq!(first["validation"]["morphology"], "pass");
        assert_eq!(first["validation"]["round_trip"], "unique_verified");
        assert_eq!(first["validation"]["syntax"], "unknown");
        assert_eq!(first["validation"]["place"], "unknown");
        assert_eq!(
            first["component_evidence"][1]["resolution"],
            "unique_in_snapshot"
        );
        assert_eq!(first["component_evidence"][1]["senses"][0]["gloss"], "男");
        assert_eq!(first["definition_hypotheses"][0]["word"], "melnau");
        assert_eq!(
            first["definition_hypotheses"][0]["basis"],
            "last_component_head_hypothesis"
        );
        assert_eq!(
            first["dictionary_layers"]["generated_candidate"]["stored"],
            false
        );
        assert_eq!(
            first["dictionary_layers"]["base_morphology"]["status"],
            "pinned"
        );

        // Unknown roots are rejected before any candidate is produced.
        let unknown = propose(&db, &lex, "未知", &["melbi", "bogus"]).unwrap();
        assert_eq!(unknown["outcome"], "abstain");
        assert_eq!(unknown["validation"]["morphology"], "rejected");
        assert!(unknown["new_candidates"].as_array().unwrap().is_empty());

        // A word already in the dictionary is never proposed again.
        import(&db_path, &dir, &[row("12", "melnau", "既存確認用")]);
        let db = Store::open(&db_path).unwrap();
        let collision = propose(&db, &lex, "イケメン", &["melbi", "nanmu"]).unwrap();
        assert!(
            collision["candidate_collisions_with_existing"]
                .as_u64()
                .unwrap()
                >= 1
        );
        assert!(!collision["new_candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|candidate| candidate["word"] == "melnau"));
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn proposal_is_read_only_and_requires_a_query() {
        let dir = temp_dir("readonly");
        let db_path = dir.join("store.sqlite");
        import(
            &db_path,
            &dir,
            &[row("1", "melbi", "美しい"), row("2", "nanmu", "男")],
        );
        let lex = Lexicon::synthetic_fixture();
        let before = std::fs::read(&db_path).unwrap();
        {
            let db = Store::open(&db_path).unwrap();
            propose(&db, &lex, "美しい", &[]).unwrap();
            propose(&db, &lex, "イケメン", &["melbi", "nanmu"]).unwrap();
            assert!(propose(&db, &lex, "  ", &[]).is_err());
            assert!(propose(&db, &lex, "nul\0query", &[]).is_err());
        }
        assert_eq!(std::fs::read(&db_path).unwrap(), before);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn approved_layer_is_reported_separately() {
        let dir = temp_dir("approved");
        let db_path = dir.join("store.sqlite");
        import(&db_path, &dir, &[row("1", "melbi", "美しい")]);
        let lex = Lexicon::synthetic_fixture();
        let mut db = Store::open(&db_path).unwrap();
        db.approve_validated(
            &Proposal {
                word: "melnau".into(),
                definition: "美男子".into(),
                source_id: "approved".into(),
                sense_id: "local-1".into(),
            },
            &lex,
            ["melbi", "nanmu"],
        )
        .unwrap();
        let result = propose(&db, &lex, "美男子", &[]).unwrap();
        assert_eq!(result["outcome"], "existing");
        assert_eq!(result["existing_evidence"][0]["layer"], "local_approved");
        assert!(result["existing_evidence"][0]["approval"].is_object());
        assert_eq!(
            result["dictionary_layers"]["local_approved"]["sense_count"],
            1
        );
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }
}

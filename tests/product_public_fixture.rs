//! Test-only bridge to the unmodified production modules.
//! This is not the product executable and never accepts real morphology data.
#![allow(dead_code)]
#[path = "../src/model_retrieval.rs"]
mod model_retrieval;
#[path = "../src/morph.rs"]
mod morph;
#[path = "../src/retrieval.rs"]
mod retrieval;
#[path = "../src/reviewed_compose.rs"]
mod reviewed_compose;
#[path = "../src/semantic.rs"]
mod semantic;
#[path = "../src/semantic_detail.rs"]
mod semantic_detail;
#[path = "../src/sqlite_vectors.rs"]
mod sqlite_vectors;
#[path = "../src/store.rs"]
mod store;
use serde_json::{json, Value};
use std::path::Path;
use store::{Proposal, Row, Store};
type Error = Box<dyn std::error::Error + Send + Sync>;

fn execute(args: &[String]) -> Result<Value, Error> {
    let lex = morph::Lexicon::synthetic_fixture();
    match args.first().map(String::as_str) {
        Some("analyze") if args.len() >= 6 => {
            let db = Store::open(&args[1])?;
            let req = semantic::prepare(&db, &args[4], &args[6..])?;
            let path = (args[5] != "--baseline").then(|| Path::new(&args[5]));
            semantic::analyze(&db, &lex, req, path)
        }
        Some("analyze-index") if args.len() >= 8 => {
            let db = Store::open(&args[1])?;
            let (req, status) = match sqlite_vectors::hybrid(
                &db,
                &args[4],
                Path::new(&args[5]),
                Path::new(&args[6]),
            ) {
                Ok(rank) => {
                    let rows = |key: &str| -> Result<Vec<Row>, Error> {
                        Ok(rank[key]
                            .as_array()
                            .ok_or("rank array")?
                            .iter()
                            .map(|v| serde_json::from_value(v["row"].clone()))
                            .collect::<Result<Vec<_>, _>>()?)
                    };
                    let existing = rows("candidates")?;
                    let components = rows("components")?;
                    let req = semantic::prepare_with_ranked(
                        &db,
                        &args[4],
                        &args[8..],
                        Some(semantic::RankedInput {
                            corpus_sha256: rank["metadata"]["corpus_sha256"]
                                .as_str()
                                .ok_or("corpus")?,
                            provenance_sha256: rank["metadata"]["provenance_sha256"]
                                .as_str()
                                .ok_or("provenance")?,
                            existing: &existing,
                            components: &components,
                        }),
                    )?;
                    (req, "validated_index")
                }
                Err(_) => (
                    semantic::prepare(&db, &args[4], &args[8..])?,
                    "index_unavailable_invalid_or_stale_lexical_fallback",
                ),
            };
            let path = (args[7] != "--baseline").then(|| Path::new(&args[7]));
            let mut result = semantic::analyze(&db, &lex, req, path)?;
            result["index_status"] = json!(status);
            Ok(result)
        }
        Some("compose-multi") if (7..=11).contains(&args.len()) => {
            let db = Store::open_lookup_readonly(&args[1])?;
            let roots = args[5..].iter().map(String::as_str).collect::<Vec<_>>();
            let choices = match reviewed_compose::without_review(&db, &lex, &args[4], &roots)? {
                reviewed_compose::Composition::Existing(existing) => {
                    return Ok(
                        json!({"outcome":"ambiguous","candidates":existing,"approval_status":"unapproved"}),
                    )
                }
                reviewed_compose::Composition::Proposed(choices) => choices,
            };
            Ok(
                json!({"outcome":if choices.is_empty() {"abstain"} else {"proposed"},
                      "candidates":choices,"approval_status":"unapproved"}),
            )
        }
        // Explicitly separate from the historical no-hit-only command.
        // The reviewed session must have validated a complete lexical census
        // and explicit nonexact dismissal before calling this test-only arm.
        Some("compose-reviewed-multi") if (9..=13).contains(&args.len()) => {
            let db = Store::open_lookup_readonly(&args[1])?;
            let reviewed: Vec<Row> = serde_json::from_str(&args[5])?;
            let roots = args[7..].iter().map(String::as_str).collect::<Vec<_>>();
            let choices =
                reviewed_compose::after_review(&db, &lex, &args[4], &roots, &reviewed, &args[6])?;
            Ok(
                json!({"outcome":if choices.is_empty() {"abstain"} else {"proposed"},
                      "candidates":choices,"approval_status":"unapproved"}),
            )
        }
        Some("decompose-multi") if args.len() == 4 => {
            let choices = lex.decompose_multi(&args[3])?;
            Ok(
                json!({"candidates":choices,"scope":morph::MULTI_MORPHOLOGY_SCOPE,
                "status":if choices.len()==1 {"unique_in_supported_scope"} else {"unknown_or_ambiguous"}}),
            )
        }
        Some("approve-multi")
            if (10..=14).contains(&args.len()) && args.last().is_some_and(|x| x == "--approve") =>
        {
            let mut db = Store::open(&args[1])?;
            let p = Proposal {
                word: args[4].clone(),
                definition: args[5].clone(),
                source_id: "approved".into(),
                sense_id: args[6].clone(),
            };
            let roots = args[7..args.len() - 1]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            db.approve_multi_validated(&p, &lex, &roots)?;
            Ok(
                json!({"approval_status":"approved_local_only","semantic_status":"unknown","place_status":"unknown",
                      "word":p.word,"sense_id":p.sense_id,"evidence":db.approval_evidence(&p.sense_id)?}),
            )
        }
        Some("approve-multi-at-snapshot")
            if (11..=15).contains(&args.len()) && args.last().is_some_and(|x| x == "--approve") =>
        {
            let mut db = Store::open_guarded_existing(&args[1])?;
            let p = Proposal {
                word: args[4].clone(),
                definition: args[5].clone(),
                source_id: "approved".into(),
                sense_id: args[6].clone(),
            };
            let roots = args[8..args.len() - 1]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            db.approve_multi_at_snapshot(&p, &lex, &roots, &args[7])?;
            Ok(
                json!({"approval_status":"approved_local_only","semantic_status":"unknown","place_status":"unknown","word":p.word,"sense_id":p.sense_id,"evidence":db.approval_evidence(&p.sense_id)?}),
            )
        }
        Some("edit-approved-at-snapshot") if args.len() == 7 && args[6] == "--approve" => {
            let mut db = Store::open_guarded_existing(&args[1])?;
            let revision =
                db.edit_approved_at_snapshot(&args[2], args[3].parse()?, &args[4], &args[5])?;
            Ok(
                json!({"revision":revision,"sense_id":args[2],"semantic_status":"unknown","place_status":"unknown"}),
            )
        }
        Some("revoke-approved-at-snapshot") if args.len() == 6 && args[5] == "--revoke" => {
            let mut db = Store::open_guarded_existing(&args[1])?;
            let revision = db.revoke_approved_at_snapshot(&args[2], args[3].parse()?, &args[4])?;
            Ok(json!({"revision":revision,"sense_id":args[2],"approval_status":"revoked"}))
        }
        _ => Err("unsupported test-only fixture operation".into()),
    }
}

/// Private protocol: the Python fixture supplies one command in a temp dir.
/// Ordinary cargo test checks the test lexicon itself; explicit CI must also
/// run the Python fixture with --fixture-harness for the subprocess workflow.
#[test]
fn public_fixture_bridge() {
    let Ok(input) = std::env::var("LEXIGEN_PUBLIC_FIXTURE_ARGS") else {
        let lex = morph::Lexicon::synthetic_fixture();
        let candidates = lex.generate_multi(&["melbi", "nanmu"]).unwrap();
        let expected = candidates.iter().find(|c| c.word == "melnau").unwrap();
        assert_eq!(
            lex.decompose_multi("melnau").unwrap(),
            vec![expected.clone()]
        );
        return;
    };
    assert!(input.len() < 32768);
    let args: Vec<String> = serde_json::from_str(&input).unwrap();
    let result = match execute(&args) {
        Ok(v) => json!({"ok":true,"value":v}),
        Err(e) => json!({"ok":false,"value":{"error":e.to_string()}}),
    };
    println!(
        "PUBLIC_FIXTURE_RESPONSE {}",
        serde_json::to_string(&result).unwrap()
    );
}

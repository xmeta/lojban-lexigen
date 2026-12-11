// canary
//! Untrusted model decisions constrained to an exact local retrieval request.
//! No model response can approve a word or certify meaning, places or syntax.
use crate::{
    morph::{Lexicon, MULTI_MORPHOLOGY_SCOPE},
    store::{Row, Store, StoreError},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

const MAX_TEXT: usize = 4096;
const MAX_DECISION: u64 = 32768;
const MAX_EXISTING: usize = 12;
const MAX_ROOTS: usize = 24;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    pub id: String,
    pub row: Row,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Request {
    schema_version: u32,
    query: String,
    hints: Vec<String>,
    corpus_sha256: String,
    provenance_sha256: String,
    retrieval: String,
    existing: Vec<Allowed>,
    roots: Vec<Allowed>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    request_sha256: String,
    selection: Selection,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    decision: String,
    existing_ids: Vec<String>,
    component_ids: Vec<String>,
    relation: String,
    definition: String,
    places: Vec<Place>,
    examples: Vec<String>,
    uncertainty: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    index: u8,
    role: String,
    component_id: String,
    component_place: u8,
}
fn hash<T: Serialize + ?Sized>(value: &T) -> Result<String, StoreError> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value)?)))
}
fn valid_text(s: &str, max: usize, allow_empty: bool) -> bool {
    s.len() <= max && !s.contains('\0') && (allow_empty || !s.trim().is_empty())
}
fn keys_unique(rows: &[Row]) -> Vec<Row> {
    let mut seen = BTreeSet::new();
    rows.iter()
        .filter(|r| seen.insert((r.source_id.clone(), r.sense_id.clone())))
        .cloned()
        .collect()
}
fn allow(rows: Vec<Row>, prefix: &str, max: usize) -> Vec<Allowed> {
    keys_unique(&rows)
        .into_iter()
        .take(max)
        .enumerate()
        .map(|(i, row)| Allowed {
            id: format!("{prefix}{i}"),
            row,
        })
        .collect()
}
pub fn prepare(db: &Store, query: &str, hints: &[String]) -> Result<Request, StoreError> {
    prepare_with_ranked(db, query, hints, None)
}
pub struct RankedInput<'a> {
    pub corpus_sha256: &'a str,
    pub provenance_sha256: &'a str,
    pub existing: &'a [Row],
    pub components: &'a [Row],
}
/// Dense inputs must come from a validated internal index query, not model text.
pub fn prepare_with_ranked(
    db: &Store,
    query: &str,
    hints: &[String],
    ranked: Option<RankedInput<'_>>,
) -> Result<Request, StoreError> {
    if !valid_text(query, MAX_TEXT, false)
        || hints.len() > 6
        || hints.iter().any(|h| !valid_text(h, MAX_TEXT, false))
    {
        return Err("invalid concept or hints".into());
    }
    db.read_snapshot(|db| {
        let corpus = db.corpus_sha256()?;
        let provenance = db.provenance_sha256()?;
        let (existing, mut roots, mode) = if let Some(ranked) = ranked {
            if ranked.corpus_sha256 != corpus || ranked.provenance_sha256 != provenance {
                return Err("stale ranked candidates".into());
            }
            for r in ranked.existing.iter().chain(ranked.components) {
                if db.row_by_key(&r.source_id, &r.sense_id)?.as_ref() != Some(r) {
                    return Err("stale ranked candidate".into());
                }
            }
            let mut exact = db
                .search(query, MAX_EXISTING)?
                .into_iter()
                .filter(|r| r.word == query || r.gloss == query)
                .collect::<Vec<_>>();
            exact.extend_from_slice(ranked.existing);
            (
                exact,
                ranked
                    .components
                    .iter()
                    .filter(|r| r.kind == "gismu")
                    .cloned()
                    .collect::<Vec<_>>(),
                "hybrid",
            )
        } else {
            (
                db.search(query, MAX_EXISTING)?,
                db.search_gismu(query, MAX_ROOTS)?,
                "lexical",
            )
        };
        // Prioritize explicit hints, then broad query. The model can only select
        // sense IDs from this allowlist; it never supplies raw roots or rafsi.
        let mut hinted = Vec::new();
        for hint in hints {
            hinted.extend(db.search_gismu(hint, 4)?);
        }
        hinted.append(&mut roots);
        Ok(Request {
            schema_version: 1,
            query: query.into(),
            hints: hints.to_vec(),
            corpus_sha256: corpus,
            provenance_sha256: provenance,
            retrieval: mode.into(),
            existing: allow(existing, "s", MAX_EXISTING),
            roots: allow(hinted, "g", MAX_ROOTS),
        })
    })
}
fn validate_selection<'a>(
    request: &'a Request,
    selection: &Selection,
) -> Result<(Vec<&'a Allowed>, Vec<&'a Allowed>), &'static str> {
    if !matches!(
        selection.decision.as_str(),
        "existing" | "compose" | "ambiguous" | "abstain"
    ) || !valid_text(&selection.relation, MAX_TEXT, true)
        || !valid_text(&selection.definition, MAX_TEXT, true)
        || !valid_text(&selection.uncertainty, MAX_TEXT, false)
        || selection.places.len() > 5
        || selection.examples.len() > 3
        || selection
            .examples
            .iter()
            .any(|e| !valid_text(e, MAX_TEXT, false))
    {
        return Err("invalid decision fields");
    }
    let select =
        |ids: &[String], allowed: &'a [Allowed]| -> Result<Vec<&'a Allowed>, &'static str> {
            if ids.len() > 6 {
                return Err("too many selected IDs");
            }
            ids.iter()
                .map(|id| {
                    allowed
                        .iter()
                        .find(|x| &x.id == id)
                        .ok_or("unknown candidate ID")
                })
                .collect()
        };
    let existing = select(&selection.existing_ids, &request.existing)?;
    let roots = select(&selection.component_ids, &request.roots)?;
    if selection.existing_ids.iter().collect::<BTreeSet<_>>().len() != existing.len() {
        return Err("duplicate existing ID");
    }
    match selection.decision.as_str() {
        "existing" if existing.len() == 1 && roots.is_empty() => {}
        "compose"
            if existing.is_empty()
                && (2..=6).contains(&roots.len())
                && valid_text(&selection.definition, MAX_TEXT, false)
                && valid_text(&selection.relation, MAX_TEXT, false) => {}
        "ambiguous" if !existing.is_empty() && roots.is_empty() => {}
        "abstain" if existing.is_empty() && roots.is_empty() => {}
        _ => return Err("decision/ID cardinality mismatch"),
    }
    let mut seen = BTreeSet::new();
    for (i, place) in selection.places.iter().enumerate() {
        if !(1..=5).contains(&place.index)
            || usize::from(place.index) != i + 1
            || !seen.insert(place.index)
            || !(1..=5).contains(&place.component_place)
            || !valid_text(&place.role, MAX_TEXT, false)
            || !existing
                .iter()
                .chain(roots.iter())
                .any(|a| a.id == place.component_id)
        {
            return Err("unbound or invalid proposed place");
        }
    }
    if selection.decision == "abstain"
        && (!selection.places.is_empty() || !selection.examples.is_empty())
    {
        return Err("abstention cannot assert places/examples");
    }
    Ok((existing, roots))
}
fn source(db: &Store, a: &Allowed) -> Result<Value, StoreError> {
    Ok(
        json!({"candidate_id":a.id,"row":a.row,"definition_evidence":crate::semantic_detail::evidence(&a.row),"manifests":db.sense_manifests(&a.row.source_id,&a.row.sense_id)?,
      "approval":if a.row.source_id=="approved"{db.approval_evidence(&a.row.sense_id)?}else{None}}),
    )
}
fn baseline(db: &Store, req: &Request, why: &str) -> Result<Value, StoreError> {
    let existing = req
        .existing
        .iter()
        .map(|a| source(db, a))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(
        json!({"outcome":if existing.is_empty(){"abstain"}else{"ambiguous"},"existing_candidates":existing,"new_candidates":[],
        "model_status":why,"semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown",
        "approval_status":"unapproved","reason":"retrieval is not semantic equivalence; snapshot absence is not language absence"}),
    )
}
fn read_decision(path: &Path) -> Result<Decision, StoreError> {
    let initial = std::fs::metadata(path)?;
    if !initial.is_file() || initial.len() > MAX_DECISION {
        return Err("decision exceeds size limit".into());
    }
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_DECISION {
        return Err("decision exceeds size limit".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_DECISION + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_DECISION {
        return Err("decision exceeds size limit".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}
fn validate_request(db: &Store, req: &Request) -> Result<(), StoreError> {
    if req.schema_version != 1
        || !matches!(req.retrieval.as_str(), "lexical" | "hybrid")
        || !valid_text(&req.query, MAX_TEXT, false)
        || req.hints.len() > 6
        || req.hints.iter().any(|h| !valid_text(h, MAX_TEXT, false))
        || req.existing.len() > MAX_EXISTING
        || req.roots.len() > MAX_ROOTS
    {
        return Err("invalid semantic request".into());
    }
    if req.corpus_sha256 != db.corpus_sha256()?
        || req.provenance_sha256 != db.provenance_sha256()?
    {
        return Err("stale semantic request".into());
    }
    for (prefix, entries) in [("s", &req.existing), ("g", &req.roots)] {
        let mut seen = BTreeSet::new();
        for (i, a) in entries.iter().enumerate() {
            if a.id != format!("{prefix}{i}")
                || !seen.insert((&a.row.source_id, &a.row.sense_id))
                || (prefix == "g" && a.row.kind != "gismu")
                || db.row_by_key(&a.row.source_id, &a.row.sense_id)?.as_ref() != Some(&a.row)
            {
                return Err("invalid or fabricated request candidate".into());
            }
        }
    }
    Ok(())
}
pub fn analyze(
    db: &Store,
    lex: &Lexicon,
    req: Request,
    decision_path: Option<&Path>,
) -> Result<Value, StoreError> {
    db.read_snapshot(|db| {
        validate_request(db, &req)?;
        let request_sha256 = hash(&req)?;
        let result = match decision_path {
            None => baseline(db, &req, "not_requested")?,
            Some(path) => match read_decision(path) {
                Ok(d) if d.request_sha256 == request_sha256 => {
                    match validate_selection(&req, &d.selection) {
                        Ok((selected, roots)) => {
                            resolve(db, lex, &req, &d.selection, &selected, &roots)?
                        }
                        Err(_) => baseline(db, &req, "invalid_decision")?,
                    }
                }
                _ => baseline(db, &req, "missing_invalid_or_stale_decision")?,
            },
        };
        Ok(json!({"request":req,"request_sha256":request_sha256,"result":result}))
    })
}
fn resolve(
    db: &Store,
    lex: &Lexicon,
    req: &Request,
    s: &Selection,
    selected: &[&Allowed],
    roots: &[&Allowed],
) -> Result<Value, StoreError> {
    // An exact dictionary hit is not proof of semantic equivalence, but a
    // model must not silently prefer a non-exact sense over that hit. Hold
    // the full candidate list for explicit review instead.
    let exact = |a: &Allowed| a.row.word == req.query || a.row.gloss == req.query;
    if s.decision == "existing"
        && req.existing.iter().any(exact)
        && !selected.iter().any(|a| exact(a))
    {
        return baseline(db, req, "exact_existing_candidate_requires_review");
    }
    let selected_evidence = selected
        .iter()
        .map(|a| source(db, a))
        .collect::<Result<Vec<_>, _>>()?;
    let root_evidence = roots
        .iter()
        .map(|a| source(db, a))
        .collect::<Result<Vec<_>, _>>()?;
    let existing = req
        .existing
        .iter()
        .map(|a| source(db, a))
        .collect::<Result<Vec<_>, _>>()?;
    let mut new = Vec::new();
    let mut reason = "model proposal only; independent human meaning/place review required";
    if s.decision == "compose" {
        if req
            .existing
            .iter()
            .any(|a| a.row.word == req.query || a.row.gloss == req.query)
        {
            return baseline(db, req, "exact_existing_candidate_requires_review");
        }
        let words = roots
            .iter()
            .map(|a| a.row.word.as_str())
            .collect::<Vec<_>>();
        let candidates = match lex.generate_multi(&words) {
            Ok(c) => c,
            Err(_) => return baseline(db, req, "morphology_rejected"),
        };
        for c in candidates {
            if !db.exact_word_exists(&c.word)? {
                new.push(c);
            }
            if new.len() == 12 {
                break;
            }
        }
        reason="unverified proposal; existing candidates must be reviewed first; snapshot coverage incomplete";
    }
    let outcome = match s.decision.as_str() {
        "existing" => "existing_candidate",
        "compose" if !new.is_empty() && existing.is_empty() => "proposed",
        "compose" if !new.is_empty() => "ambiguous",
        "ambiguous" => "ambiguous",
        _ => {
            if existing.is_empty() {
                "abstain"
            } else {
                "ambiguous"
            }
        }
    };
    let (g, r) = lex.source_hashes();
    let place_evidence = s
        .places
        .iter()
        .map(|p| {
            let a = selected
                .iter()
                .chain(roots.iter())
                .find(|a| a.id == p.component_id)
                .expect("selection validated");
            let evidence = crate::semantic_detail::evidence(&a.row);
            let mentioned = evidence["marker_mentions"].as_array().is_some_and(|items| {
                items
                    .iter()
                    .any(|m| m["index"].as_u64() == Some(u64::from(p.component_place)))
            });
            json!({"index":p.index,"component_id":p.component_id,
            "source_id":a.row.source_id,"sense_id":a.row.sense_id,
            "component_place":p.component_place,"marker_mentioned":mentioned,
            "definition_evidence":evidence,"status":"unverified_role_mapping"})
        })
        .collect::<Vec<_>>();
    let mut details = Vec::new();
    if matches!(s.decision.as_str(), "existing" | "ambiguous") {
        for id in &s.existing_ids {
            let a = req
                .existing
                .iter()
                .find(|a| &a.id == id)
                .ok_or("missing selected sense")?;
            details.push(crate::semantic_detail::draft(&a.row, &a.row.word, false));
        }
    } else if s.decision == "compose" {
        if let Some(head) = roots.last() {
            for c in &new {
                details.push(crate::semantic_detail::draft(&head.row, &c.word, true));
            }
        }
    }
    Ok(
        json!({"outcome":outcome,"model_status":"untrusted_decision_validated","existing_candidates":existing,
      "selected_existing":selected_evidence,"new_candidates":new,"component_evidence":root_evidence,
      "model_requested_decision":s.decision,"proposed_relation":s.relation,"proposed_definition":s.definition,"proposed_places":s.places,"proposed_place_evidence":place_evidence,"proposed_examples":s.examples,"uncertainty":s.uncertainty,"grounded_detail_drafts":details,
      "gismu_sha256":g,"rafsi_sha256":r,"morphology_scope":MULTI_MORPHOLOGY_SCOPE,
      "semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown","approval_status":"unapproved","reason":reason}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    fn allowed(id: &str, word: &str) -> Allowed {
        Allowed {
            id: id.into(),
            row: Row {
                source_id: "fixture".into(),
                sense_id: id.into(),
                word: word.into(),
                language: "ja".into(),
                kind: "gismu".into(),
                gloss: "fixture".into(),
            },
        }
    }
    fn req() -> Request {
        Request {
            schema_version: 1,
            query: "fixture".into(),
            hints: vec![],
            corpus_sha256: "a".repeat(64),
            provenance_sha256: "b".repeat(64),
            retrieval: "lexical".into(),
            existing: vec![allowed("s0", "melbi")],
            roots: vec![allowed("g0", "melbi"), allowed("g1", "nanmu")],
        }
    }
    fn selection() -> Selection {
        serde_json::from_value(json!({"decision":"compose","existing_ids":[],"component_ids":["g0","g1"],"relation":"modifier","definition":"fixture","places":[{"index":1,"role":"entity","component_id":"g1","component_place":1}],"examples":[],"uncertainty":"unknown"})).unwrap()
    }
    #[test]
    fn rejects_forged_request_with_real_digests() {
        let db = Store::open(":memory:").unwrap();
        let request = prepare(&db, "fixture", &[]).unwrap();
        assert!(validate_request(&db, &request).is_ok());
        let mut forged = request.clone();
        forged.existing.push(allowed("s0", "melbi"));
        assert!(validate_request(&db, &forged).is_err());
        let mut forged = request.clone();
        forged.roots.push(allowed("g0", "nanmu"));
        assert!(validate_request(&db, &forged).is_err());
        let mut forged = request;
        forged.query.clear();
        assert!(validate_request(&db, &forged).is_err());
    }
    #[test]
    fn integrated_selection_detail_and_explicit_approval() {
        let dir = std::env::temp_dir().join(format!(
            "lexigen-semantic-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let mut db = Store::open(dir.join("store.sqlite")).unwrap();
        let lex = Lexicon::synthetic_fixture();
        let mut rows = vec![allowed("m", "melbi").row, allowed("n", "nanmu").row];
        rows[0].gloss = "x1 beautiful to x2".into();
        rows[1].gloss = "x1 man".into();
        let bytes = serde_json::to_vec(&rows).unwrap();
        let manifest = json!({"schema_version":1,"sha256":format!("{:x}",Sha256::digest(&bytes)),"row_count":2,"source_id":"fixture","language":"ja","canonical_url":"https://example.invalid/fixture","revision":"1","license_status":"local_use_permitted"});
        let (mp, rp, dp) = (
            dir.join("manifest.json"),
            dir.join("rows.json"),
            dir.join("decision.json"),
        );
        std::fs::write(&mp, serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(&rp, bytes).unwrap();
        db.import(&mp, &rp).unwrap();
        let request = prepare(&db, "beautiful", &[]).unwrap();
        let chosen = request
            .existing
            .iter()
            .find(|a| a.row.word == "melbi")
            .unwrap()
            .id
            .clone();
        let existing = json!({"decision":"existing","existing_ids":[chosen],"component_ids":[],"relation":"","definition":"","places":[],"examples":[],"uncertainty":"unknown"});
        std::fs::write(
            &dp,
            serde_json::to_vec(
                &json!({"request_sha256":hash(&request).unwrap(),"selection":existing}),
            )
            .unwrap(),
        )
        .unwrap();
        let output = analyze(&db, &lex, request, Some(&dp)).unwrap();
        assert_eq!(output["result"]["outcome"], "existing_candidate");
        assert_eq!(
            output["result"]["grounded_detail_drafts"][0]["place_hypotheses"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        // A hybrid ranker can supply a non-exact candidate alongside an exact
        // word. The model's choice of that candidate is not user approval.
        let exact_request = prepare_with_ranked(
            &db,
            "melbi",
            &[],
            Some(RankedInput {
                corpus_sha256: &db.corpus_sha256().unwrap(),
                provenance_sha256: &db.provenance_sha256().unwrap(),
                existing: &rows,
                components: &[],
            }),
        )
        .unwrap();
        let nonexact = exact_request
            .existing
            .iter()
            .find(|a| a.row.word == "nanmu")
            .unwrap();
        let decision = json!({"decision":"existing","existing_ids":[nonexact.id],"component_ids":[],"relation":"","definition":"","places":[],"examples":[],"uncertainty":"unknown"});
        std::fs::write(
            &dp,
            serde_json::to_vec(
                &json!({"request_sha256":hash(&exact_request).unwrap(),"selection":decision}),
            )
            .unwrap(),
        )
        .unwrap();
        let result = analyze(&db, &lex, exact_request, Some(&dp)).unwrap();
        assert_eq!(result["result"]["outcome"], "ambiguous");
        assert_eq!(
            result["result"]["model_status"],
            "exact_existing_candidate_requires_review"
        );
        assert_eq!(result["result"]["approval_status"], "unapproved");
        let request = prepare(
            &db,
            "unmatched synthetic concept",
            &["beautiful".into(), "man".into()],
        )
        .unwrap();
        let roots = ["melbi", "nanmu"].map(|w| {
            request
                .roots
                .iter()
                .find(|a| a.row.word == w)
                .unwrap()
                .id
                .clone()
        });
        let compose = json!({"decision":"compose","existing_ids":[],"component_ids":roots,"relation":"modifier_of_head","definition":"synthetic meaning","places":[],"examples":[],"uncertainty":"unknown"});
        std::fs::write(
            &dp,
            serde_json::to_vec(
                &json!({"request_sha256":hash(&request).unwrap(),"selection":compose}),
            )
            .unwrap(),
        )
        .unwrap();
        let output = analyze(&db, &lex, request.clone(), Some(&dp)).unwrap();
        let result = &output["result"];
        assert_eq!(result["outcome"], "proposed");
        let word = result["new_candidates"][0]["word"].as_str().unwrap();
        assert_eq!(
            result["grounded_detail_drafts"][0]["basis"],
            "last_component_head_hypothesis"
        );
        assert_eq!(
            result["grounded_detail_drafts"][0]["place_hypotheses"][0]["sense_id"],
            "n"
        );
        assert_eq!(result["semantic_status"], "unknown");
        assert!(db.export_approved().unwrap().is_empty());
        assert_eq!(lex.decompose_multi(word).unwrap().len(), 1);
        let p = crate::store::Proposal {
            word: word.into(),
            definition: "explicit user definition".into(),
            source_id: "approved".into(),
            sense_id: "test".into(),
        };
        db.approve_multi_validated(&p, &lex, &["melbi", "nanmu"])
            .unwrap();
        assert!(analyze(&db, &lex, request, Some(&dp)).is_err());
        assert_eq!(db.search(word, 20).unwrap()[0].source_id, "approved");
        assert_eq!(db.edit_approved("test", 1, "edited").unwrap(), 2);
        assert_eq!(db.revoke_approved("test", 2).unwrap(), 3);
        assert!(!db.exact_word_exists(word).unwrap());
        assert_eq!(db.approval_history("test").unwrap().len(), 3);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn strict_selection() {
        let r = req();
        let mut s = selection();
        assert!(validate_selection(&r, &s).is_ok());
        s.component_ids[1] = "nau".into();
        assert!(validate_selection(&r, &s).is_err());
        s = selection();
        s.places[0].component_id = "s0".into();
        assert!(validate_selection(&r, &s).is_err());
        s = selection();
        s.places[0].index = 2;
        assert!(validate_selection(&r, &s).is_err());
        s = selection();
        s.existing_ids.push("s0".into());
        assert!(validate_selection(&r, &s).is_err());
        let mut raw=serde_json::to_value(json!({"decision":"abstain","existing_ids":[],"component_ids":[],"relation":"","definition":"","places":[],"examples":[],"uncertainty":"unknown","rafsi":"fake"})).unwrap();
        assert!(serde_json::from_value::<Selection>(raw.take()).is_err());
    }
    #[test]
    fn decision_file_rejects_directory_and_oversize() {
        let dir =
            std::env::temp_dir().join(format!("lexigen-bounded-decision-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        assert!(read_decision(&dir).is_err());
        let path = dir.join("oversize.json");
        std::fs::write(&path, vec![b' '; MAX_DECISION as usize + 1]).unwrap();
        assert!(read_decision(&path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

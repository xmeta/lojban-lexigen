// canary
//! Structural evaluation checks. Synthetic fixtures are not empirical evidence.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Split {
    Dev,
    Test,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub case_id: String,
    pub group_id: String,
    pub split: Split,
    pub primary_stratum: u8,
    pub query: String,
    pub language: String,
    pub corpus_snapshot_id: String,
    pub gold_sense_ids: Vec<String>,
    pub hard_negative_sense_ids: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalManifest {
    pub schema_version: u32,
    pub cases_sha256: String,
    pub corpus_sha256: String,
    pub case_count: usize,
}
fn nonempty(s: &str) -> bool {
    !s.trim().is_empty() && !s.contains('\0')
}
fn normalized(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            let c = match c as u32 {
                0xff01..=0xff5e => char::from_u32(c as u32 - 0xfee0).unwrap(),
                _ => c,
            };
            c.to_lowercase()
        })
        .filter(|c| !c.is_whitespace() && !c.is_ascii_punctuation())
        .collect()
}
fn unique_ids(xs: &[String]) -> bool {
    xs.iter().all(|s| nonempty(s)) && xs.iter().collect::<BTreeSet<_>>().len() == xs.len()
}
pub fn validate(cases: &[Case]) -> Result<(), String> {
    let mut ids = BTreeSet::new();
    let mut groups = BTreeMap::new();
    let mut queries = BTreeMap::new();
    let mut senses = BTreeMap::new();
    let mut snapshot = None;
    for c in cases {
        if ![
            &c.case_id,
            &c.group_id,
            &c.query,
            &c.language,
            &c.corpus_snapshot_id,
        ]
        .iter()
        .all(|s| nonempty(s))
            || !ids.insert(&c.case_id)
            || !(1..=6).contains(&c.primary_stratum)
        {
            return Err("invalid or duplicate case".into());
        }
        if snapshot
            .replace(&c.corpus_snapshot_id)
            .is_some_and(|s| s != &c.corpus_snapshot_id)
        {
            return Err("mixed corpus snapshots".into());
        }
        let assignment = (c.split, c.primary_stratum);
        if groups
            .insert(&c.group_id, assignment)
            .is_some_and(|v| v != assignment)
        {
            return Err("group crosses split or stratum".into());
        }
        let q = normalized(&c.query);
        if q.is_empty()
            || queries
                .insert(q, &c.group_id)
                .is_some_and(|v| v != &c.group_id)
        {
            return Err("empty normalized query or cross-group leakage".into());
        }
        if !unique_ids(&c.gold_sense_ids)
            || !unique_ids(&c.hard_negative_sense_ids)
            || c.gold_sense_ids
                .iter()
                .any(|g| c.hard_negative_sense_ids.contains(g))
            || (c.primary_stratum <= 4 && c.gold_sense_ids.is_empty())
            || (c.primary_stratum >= 5 && !c.gold_sense_ids.is_empty())
            || (c.primary_stratum == 4 && c.hard_negative_sense_ids.is_empty())
        {
            return Err("invalid gold or negative sets".into());
        }
        for id in c.gold_sense_ids.iter().chain(&c.hard_negative_sense_ids) {
            if senses
                .insert(id, &c.group_id)
                .is_some_and(|v| v != &c.group_id)
            {
                return Err("sense crosses independent groups".into());
            }
        }
    }
    let mut counts = BTreeMap::<(Split, u8), usize>::new();
    for assignment in groups.values() {
        *counts.entry(*assignment).or_default() += 1;
    }
    for stratum in 1..=6 {
        for (split, n) in [(Split::Dev, 16), (Split::Test, 24)] {
            if counts.get(&(split, stratum)) != Some(&n) {
                return Err("incorrect stratum group count".into());
            }
        }
    }
    Ok(())
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn load(manifest: &Path, cases: &Path, corpus: &Path) -> Result<Vec<Case>, String> {
    let read = |p: &Path| std::fs::read(p).map_err(|_| "cannot read evaluation input".to_string());
    let m: EvalManifest =
        serde_json::from_slice(&read(manifest)?).map_err(|_| "invalid evaluation manifest")?;
    let bytes = read(cases)?;
    let corpus_hash = hash(&read(corpus)?);
    if m.schema_version != 1 || m.cases_sha256 != hash(&bytes) || m.corpus_sha256 != corpus_hash {
        return Err("evaluation manifest mismatch".into());
    }
    let cases: Vec<Case> = serde_json::from_slice(&bytes).map_err(|_| "invalid cases schema")?;
    if cases.len() != m.case_count || cases.iter().any(|c| c.corpus_snapshot_id != corpus_hash) {
        return Err("case count or corpus reference mismatch".into());
    }
    validate(&cases)?;
    Ok(cases)
}
/// Live evaluation intake: labels use canonical JSON [source_id,sense_id]
/// strings so two sources cannot silently alias. Do not use approved words
/// as fixed-corpus gold or negatives. This validates structure, not meaning.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveEvalManifest {
    pub schema_version: u32,
    pub cases_sha256: String,
    pub corpus_sha256: String,
    pub provenance_sha256: String,
    pub exposures_sha256: String,
    pub case_count: usize,
}
pub fn validate_live(
    db: &crate::store::Store,
    manifest: &Path,
    cases: &Path,
    exposures: &Path,
) -> Result<usize, crate::store::StoreError> {
    let m: LiveEvalManifest = serde_json::from_slice(&std::fs::read(manifest)?)?;
    let bytes = std::fs::read(cases)?;
    let exposed_bytes = std::fs::read(exposures)?;
    let exposed: Vec<String> = serde_json::from_slice(&exposed_bytes)?;
    let exposed = exposed
        .iter()
        .map(|q| normalized(q))
        .collect::<BTreeSet<_>>();
    if exposed.is_empty() || exposed.contains("") || m.exposures_sha256 != hash(&exposed_bytes) {
        return Err("invalid development exposure registry".into());
    }
    let cases: Vec<Case> = serde_json::from_slice(&bytes)?;
    validate(&cases)?;
    db.read_snapshot(|db| {
        let digest = db.corpus_sha256()?;
        if m.schema_version != 2
            || m.cases_sha256 != hash(&bytes)
            || m.corpus_sha256 != digest
            || m.provenance_sha256 != db.provenance_sha256()?
            || m.case_count != cases.len()
            || cases.iter().any(|c| c.corpus_snapshot_id != digest)
        {
            return Err("live evaluation manifest mismatch".into());
        }
        db.visit_rows(|r| {
            if r.source_id == "approved" {
                Err("approved overlay not allowed in fixed evaluation corpus".into())
            } else {
                Ok(())
            }
        })?;
        for c in &cases {
            if c.language != "ja" {
                return Err("v0.1 evaluation input must be Japanese".into());
            }
            if c.split == Split::Test && exposed.contains(&normalized(&c.query)) {
                return Err("test query overlaps development exposure registry".into());
            }
            for id in c.gold_sense_ids.iter().chain(&c.hard_negative_sense_ids) {
                let key: [String; 2] = serde_json::from_str(id)?;
                if serde_json::to_string(&key)? != *id
                    || key[0] == "approved"
                    || db.row_by_key(&key[0], &key[1])?.is_none()
                {
                    return Err("noncanonical or absent evaluation sense key".into());
                }
            }
        }
        Ok(cases.len())
    })
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub case_id: String,
    pub ranked_sense_ids: Vec<String>,
    pub adopted_sense_id: Option<String>,
    pub appropriate: Option<bool>,
    pub meaning_valid: Option<bool>,
    pub place_valid: Option<bool>,
    pub reviewer_ids: Vec<String>,
    pub morphology_valid: Option<bool>,
}
#[derive(Debug, Default, Serialize)]
pub struct Metric {
    pub numerator: f64,
    pub denominator: usize,
    pub missing: usize,
}
impl Metric {
    pub fn value(&self) -> Option<f64> {
        (self.denominator > 0 && self.missing == 0)
            .then(|| self.numerator / self.denominator as f64)
    }
    fn add(&mut self, v: Option<f64>) {
        self.denominator += 1;
        match v {
            Some(v) => self.numerator += v,
            None => self.missing += 1,
        }
    }
}
#[derive(Debug, Default, Serialize)]
pub struct Score {
    pub cases: usize,
    pub missing_observations: usize,
    pub recall_at_5: Metric,
    pub hit_at_5: Metric,
    pub mrr: Metric,
    pub false_adoption: Metric,
    pub appropriate: Metric,
    pub meaning: Metric,
    pub place: Metric,
    pub morphology: Metric,
    pub human_gate: bool,
    pub provisional_self_reported_thresholds_pass: bool,
    pub gates_pass: bool,
}
fn boolean(v: Option<bool>) -> Option<f64> {
    v.map(|b| if b { 1.0 } else { 0.0 })
}
pub fn score(cases: &[Case], split: Split, observations: &[Observation]) -> Result<Score, String> {
    validate(cases)?;
    let selected: BTreeMap<_, _> = cases
        .iter()
        .filter(|c| c.split == split)
        .map(|c| (&c.case_id, c))
        .collect();
    let mut by_id = BTreeMap::new();
    for o in observations {
        if !selected.contains_key(&o.case_id)
            || by_id.insert(&o.case_id, o).is_some()
            || !unique_ids(&o.ranked_sense_ids)
            || !unique_ids(&o.reviewer_ids)
            || o.adopted_sense_id
                .as_ref()
                .is_some_and(|s| !o.ranked_sense_ids.contains(s))
        {
            return Err("invalid or duplicate observation".into());
        }
    }
    let mut out = Score {
        cases: selected.len(),
        human_gate: true,
        ..Score::default()
    };
    for c in selected.values() {
        let o = by_id.get(&c.case_id).copied();
        if o.is_none() {
            out.missing_observations += 1;
        }
        let human = o.is_some_and(|o| o.reviewer_ids.len() >= 2);
        if !human {
            out.human_gate = false;
        }
        if !c.gold_sense_ids.is_empty() {
            out.recall_at_5.add(o.map(|o| {
                o.ranked_sense_ids
                    .iter()
                    .take(5)
                    .filter(|id| c.gold_sense_ids.contains(id))
                    .count() as f64
                    / c.gold_sense_ids.len() as f64
            }));
            out.hit_at_5.add(o.map(|o| {
                if o.ranked_sense_ids
                    .iter()
                    .take(5)
                    .any(|id| c.gold_sense_ids.contains(id))
                {
                    1.0
                } else {
                    0.0
                }
            }));
            out.mrr.add(o.map(|o| {
                o.ranked_sense_ids
                    .iter()
                    .position(|id| c.gold_sense_ids.contains(id))
                    .map_or(0.0, |i| 1.0 / (i + 1) as f64)
            }));
        }
        if let Some(id) = o.and_then(|o| o.adopted_sense_id.as_ref()) {
            out.false_adoption
                .add(Some(if c.gold_sense_ids.contains(id) {
                    0.0
                } else {
                    1.0
                }));
        }
        if c.primary_stratum <= 5 {
            out.appropriate.add(if human {
                boolean(o.and_then(|o| o.appropriate))
            } else {
                None
            });
        }
        if c.primary_stratum == 5 {
            out.meaning.add(if human {
                boolean(o.and_then(|o| o.meaning_valid))
            } else {
                None
            });
            out.place.add(if human {
                boolean(o.and_then(|o| o.place_valid))
            } else {
                None
            });
            out.morphology
                .add(boolean(o.and_then(|o| o.morphology_valid)));
        }
    }
    out.human_gate &=
        out.appropriate.missing == 0 && out.meaning.missing == 0 && out.place.missing == 0;
    out.provisional_self_reported_thresholds_pass = out.missing_observations == 0
        && out.human_gate
        && out.recall_at_5.value().is_some_and(|v| v >= 0.95)
        && out.false_adoption.value().is_some_and(|v| v <= 0.05)
        && out.appropriate.value().is_some_and(|v| v >= 0.80)
        && out.meaning.value().is_some_and(|v| v >= 0.90)
        && out.place.value().is_some_and(|v| v >= 0.95)
        && out.morphology.value() == Some(1.0);
    // Reviewer IDs alone cannot establish human identity, independence or expertise.
    // Full acceptance also requires verified candidate-level evidence and offline runs.
    out.human_gate = false;
    out.gates_pass = false;
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<Case> {
        (1..=6)
            .flat_map(|s| {
                (0..40).map(move |i| {
                    let id = format!("{s}-{i}");
                    Case {
                        case_id: id.clone(),
                        group_id: id.clone(),
                        split: if i < 16 { Split::Dev } else { Split::Test },
                        primary_stratum: s,
                        query: format!("synthetic query {s} {i}"),
                        language: "ja".into(),
                        corpus_snapshot_id: "fixture".into(),
                        gold_sense_ids: if s <= 4 {
                            vec![format!("gold-{id}")]
                        } else {
                            vec![]
                        },
                        hard_negative_sense_ids: if s == 4 {
                            vec![format!("negative-{id}")]
                        } else {
                            vec![]
                        },
                    }
                })
            })
            .collect()
    }
    #[test]
    fn split_and_leakage() {
        let mut c = fixture();
        assert!(validate(&c).is_ok());
        c[16].query = c[0].query.to_uppercase();
        assert!(validate(&c).is_err());
        let mut c = fixture();
        c[1].query = c[0].query.clone();
        assert!(validate(&c).is_err());
        let mut c = fixture();
        c[1].gold_sense_ids = c[0].gold_sense_ids.clone();
        assert!(validate(&c).is_err());
        let mut c = fixture();
        c[16].group_id = c[0].group_id.clone();
        assert!(validate(&c).is_err());
        let mut c = fixture();
        c[0].hard_negative_sense_ids = c[0].gold_sense_ids.clone();
        assert!(validate(&c).is_err());
        assert!(validate(&fixture()[1..]).is_err());
    }
    #[test]
    fn live_binding_rejects_absent_and_noncanonical_keys() {
        use crate::store::{Row, Store};
        let dir = std::env::temp_dir().join(format!(
            "lexigen-live-eval-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let mut db = Store::open(dir.join("db.sqlite")).unwrap();
        let mut cases = fixture();
        let mut rows = Vec::new();
        for c in &mut cases {
            for id in c
                .gold_sense_ids
                .iter_mut()
                .chain(&mut c.hard_negative_sense_ids)
            {
                rows.push(Row {
                    source_id: "fixture".into(),
                    sense_id: id.clone(),
                    word: "melbi".into(),
                    language: "ja".into(),
                    kind: "gismu".into(),
                    gloss: format!("synthetic {id}"),
                });
                *id = serde_json::to_string(&["fixture", id.as_str()]).unwrap();
            }
        }
        let data = serde_json::to_vec(&rows).unwrap();
        let rp = dir.join("rows.json");
        let sp = dir.join("source.json");
        std::fs::write(&rp, &data).unwrap();
        std::fs::write(&sp,serde_json::to_vec(&serde_json::json!({"schema_version":1,"sha256":hash(&data),"row_count":rows.len(),"source_id":"fixture","language":"ja","canonical_url":"https://example.invalid/fixture","revision":"fixture","license_status":"local_use_permitted"})).unwrap()).unwrap();
        db.import(&sp, &rp).unwrap();
        let corpus = db.corpus_sha256().unwrap();
        for c in &mut cases {
            c.corpus_snapshot_id = corpus.clone();
        }
        let (mp, cp, ep) = (
            dir.join("manifest.json"),
            dir.join("cases.json"),
            dir.join("exposures.json"),
        );
        let exposures = serde_json::to_vec(&["synthetic query 1 16"]).unwrap();
        std::fs::write(&ep, &exposures).unwrap();
        let check = |cases: &[Case]| {
            let b = serde_json::to_vec(cases).unwrap();
            std::fs::write(&cp, &b).unwrap();
            std::fs::write(
                &mp,
                serde_json::to_vec(&LiveEvalManifest {
                    schema_version: 2,
                    cases_sha256: hash(&b),
                    corpus_sha256: corpus.clone(),
                    provenance_sha256: db.provenance_sha256().unwrap(),
                    exposures_sha256: hash(&exposures),
                    case_count: cases.len(),
                })
                .unwrap(),
            )
            .unwrap();
            validate_live(&db, &mp, &cp, &ep)
        };
        assert!(check(&cases).is_err());
        cases[16].query = "unexposed test query".into();
        assert_eq!(check(&cases).unwrap(), 240);
        cases[0].gold_sense_ids[0] = "[\"fixture\",\"absent\"]".into();
        assert!(check(&cases).is_err());
        cases[0].gold_sense_ids[0] = "[ \"fixture\", \"gold-1-0\"]".into();
        assert!(check(&cases).is_err());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn missing_and_zero_denominator() {
        let cases = fixture();
        let s = score(&cases, Split::Test, &[]).unwrap();
        assert_eq!(s.cases, 144);
        assert_eq!(s.recall_at_5.denominator, 96);
        assert_eq!(s.recall_at_5.missing, 96);
        assert_eq!(s.recall_at_5.value(), None);
        assert_eq!(s.false_adoption.value(), None);
        assert!(!s.human_gate && !s.gates_pass);
    }
    #[test]
    fn manifest_checks_and_complete_synthetic_score() {
        let dir = std::env::temp_dir().join(format!(
            "lexigen-eval-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let (mp, cp, sp) = (
            dir.join("manifest.json"),
            dir.join("cases.json"),
            dir.join("corpus.json"),
        );
        let corpus = b"synthetic corpus";
        let mut cases = fixture();
        for c in &mut cases {
            c.corpus_snapshot_id = hash(corpus);
        }
        let bytes = serde_json::to_vec(&cases).unwrap();
        let manifest = EvalManifest {
            schema_version: 1,
            cases_sha256: hash(&bytes),
            corpus_sha256: hash(corpus),
            case_count: cases.len(),
        };
        std::fs::write(&mp, serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(&cp, &bytes).unwrap();
        std::fs::write(&sp, corpus).unwrap();
        assert_eq!(load(&mp, &cp, &sp).unwrap().len(), 240);
        std::fs::write(&sp, b"changed corpus").unwrap();
        assert!(load(&mp, &cp, &sp).is_err());
        std::fs::remove_dir_all(dir).unwrap();
        let mut obs: Vec<_> = cases
            .iter()
            .filter(|c| c.split == Split::Test)
            .map(|c| Observation {
                case_id: c.case_id.clone(),
                ranked_sense_ids: c.gold_sense_ids.clone(),
                adopted_sense_id: c.gold_sense_ids.first().cloned(),
                appropriate: Some(true),
                meaning_valid: Some(true),
                place_valid: Some(true),
                reviewer_ids: vec!["synthetic-a".into(), "synthetic-b".into()],
                morphology_valid: Some(true),
            })
            .collect();
        let s = score(&cases, Split::Test, &obs).unwrap();
        assert!(s.provisional_self_reported_thresholds_pass);
        assert!(!s.human_gate && !s.gates_pass);
        obs[0].reviewer_ids.pop();
        assert!(!score(&cases, Split::Test, &obs).unwrap().gates_pass);
    }
}

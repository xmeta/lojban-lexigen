// canary
//! Conservative source-grounded detail proposals. A textual xN marker
//! is evidence of a mention, not proof of predicate valency or role mapping.
use crate::store::Row;
use serde_json::{json, Value};

fn markers(s: &str) -> Vec<(usize, usize, u8)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'x' || (i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        if b.get(j) == Some(&b'_') {
            j += 1;
        }
        let brace = b.get(j) == Some(&b'{');
        if brace {
            j += 1;
        }
        let Some(&v) = b.get(j) else {
            break;
        };
        if !(b'1'..=b'5').contains(&v) {
            i += 1;
            continue;
        }
        j += 1;
        if brace {
            if b.get(j) != Some(&b'}') {
                i += 1;
                continue;
            }
            j += 1;
        }
        if b.get(j)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            i += 1;
            continue;
        }
        out.push((i, j, v - b'0'));
        i = j;
    }
    out
}
pub fn evidence(row: &Row) -> Value {
    let mentions = markers(&row.gloss);
    let mut items = Vec::new();
    // Only ordered contiguous initial mentions permit a role-span hypothesis.
    // Repeated/out-of-order markers are still retained as raw marker evidence.
    let ordered = !mentions.is_empty()
        && mentions
            .iter()
            .enumerate()
            .all(|(i, (_, _, n))| usize::from(*n) == i + 1);
    for (i, (start, end, index)) in mentions.iter().take(32).enumerate() {
        let stop = mentions.get(i + 1).map_or(row.gloss.len(), |m| m.0);
        let span = row.gloss[*end..stop].trim_matches(|c: char| {
            c.is_whitespace() || matches!(c, '$' | ',' | ';' | '、' | '。')
        });
        let text = span.chars().take(240).collect::<String>();
        items.push(
            json!({"index":index,"marker":&row.gloss[*start..*end],"byte_offset":start,
            "following_excerpt":text,"excerpt_truncated":span.chars().count()>240}),
        );
    }
    json!({"source_id":row.source_id,"sense_id":row.sense_id,"word":row.word,
        "definition":row.gloss,"marker_mentions":items,"marker_count":mentions.len(),
        "interpretation":if ordered{"ordered_marker_spans_not_roles_verified"}else{"no_unambiguous_ordered_marker_spans"},
        "semantic_status":"unknown","place_status":"unknown"})
}
fn word_safe(w: &str) -> bool {
    !w.is_empty() && w.len() <= 128 && w.bytes().all(|b| matches!(b, b'a'..=b'z' | b'\''))
}
pub fn draft(row: &Row, word: &str, head_hypothesis: bool) -> Value {
    let ev = evidence(row);
    let mut places = Vec::new();
    if ev["interpretation"] == "ordered_marker_spans_not_roles_verified" {
        for m in ev["marker_mentions"].as_array().into_iter().flatten() {
            places.push(json!({"index":m["index"],"component_place":m["index"],
                "source_id":row.source_id,"sense_id":row.sense_id,
                "role_excerpt":m["following_excerpt"],"status":"unverified_hypothesis"}));
        }
    }
    // Existential placeholders, not claims about actual objects. No assertion
    // that the sentence passes an independent syntax parser.
    let examples = if word_safe(word) && !places.is_empty() {
        let mut ex = vec![format!("da {word}")];
        if places.len() >= 2 {
            ex.push(format!("da {word} de"));
        }
        ex
    } else {
        vec![]
    };
    json!({"word":word,"basis":if head_hypothesis{"last_component_head_hypothesis"}else{"selected_sense_definition"},
        "source_evidence":ev,"place_hypotheses":places,"example_templates":examples,
        "example_status":"unverified_template","semantic_status":"unknown","place_status":"unknown","syntax_status":"unknown",
        "uncertainty":"Marker excerpts are not validated role descriptions; head inheritance may be wrong. Omitted arguments are unspecified."})
}
#[cfg(test)]
mod tests {
    use super::*;
    fn row(g: &str) -> Row {
        Row {
            source_id: "fixture".into(),
            sense_id: "1".into(),
            word: "melbi".into(),
            language: "ja".into(),
            kind: "gismu".into(),
            gloss: g.into(),
        }
    }
    #[test]
    fn markers_and_unknown() {
        let r = row("$x_1$ は美しい。$x_{2}$ にとって。");
        let v = draft(&r, "melbi", false);
        assert_eq!(v["place_hypotheses"].as_array().unwrap().len(), 2);
        assert_eq!(v["place_hypotheses"][1]["component_place"], 2);
        assert_eq!(v["example_templates"][1], "da melbi de");
        assert_eq!(v["syntax_status"], "unknown");
        for g in ["x2 then x1", "x1 then x1", "x10", "ax1", "no roles"] {
            assert!(draft(&row(g), "melbi", false)["place_hypotheses"]
                .as_array()
                .unwrap()
                .is_empty());
        }
        assert!(draft(&r, "mi klama", false)["example_templates"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}

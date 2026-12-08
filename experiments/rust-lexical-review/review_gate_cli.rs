//! One bounded decision per process. The trusted synthetic session supplies
//! the actual census and pins, and consumes the search token before invoking
//! this helper. Never a production permission or a mutation command.
mod review_gate;
use review_gate::{Candidate, Digest, Evidence, Review, ReviewGate};
use std::io::{self, Read};

fn digest(s: &str) -> Result<Digest, ()> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    let mut result = [0; 32];
    for (i, b) in result.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| ())?;
    }
    Ok(result)
}

fn id(s: &str) -> bool {
    s.strip_prefix("j2-").is_some_and(|v| digest(v).is_ok())
}

fn decide(raw: &str) -> Result<Review, ()> {
    // Fixed ASCII record: session, view, db, complete, matching, count;
    // then count pairs of evidence/id, followed by the explicit dismissed IDs.
    if !raw.is_ascii() || raw.len() > 8192 || !raw.ends_with('\n') {
        return Err(());
    }
    let mut fields = raw.split_ascii_whitespace();
    let session = digest(fields.next().ok_or(())?)?;
    let view = digest(fields.next().ok_or(())?)?;
    let db = digest(fields.next().ok_or(())?)?;
    let complete = match fields.next() {
        Some("1") => true,
        Some("0") => false,
        _ => return Err(()),
    };
    let matching = fields.next().ok_or(())?.parse::<usize>().map_err(|_| ())?;
    let count = fields.next().ok_or(())?.parse::<usize>().map_err(|_| ())?;
    if count > 20 || matching > 100_000 {
        return Err(());
    }
    let mut candidates = Vec::with_capacity(count);
    for _ in 0..count {
        let evidence = match fields.next() {
            Some("word") => Evidence::ExactWord,
            Some("gloss") => Evidence::ExactGloss,
            Some("normalized") => Evidence::NormalizedExact,
            Some("other") => Evidence::NonExact,
            _ => return Err(()),
        };
        let candidate = fields.next().ok_or(())?;
        if !id(candidate) {
            return Err(());
        }
        candidates.push(Candidate {
            id: candidate.into(),
            evidence,
        });
    }
    let dismissed: Vec<_> = fields.collect();
    if dismissed.len() > 20 || dismissed.iter().any(|s| !id(s)) {
        return Err(());
    }
    let mut gate = ReviewGate::new(session).map_err(|_| ())?;
    let token = gate
        .begin(view, db, complete, matching, candidates)
        .map_err(|_| ())?;
    if !dismissed.is_empty() {
        gate.dismiss_all(token, db, &dismissed).map_err(|_| ())?;
    }
    gate.take_for_composition(token, db).map_err(|_| ())
}

fn main() {
    let mut raw = String::new();
    let result = io::stdin()
        .take(8193)
        .read_to_string(&mut raw)
        .map_err(|_| ())
        .and_then(|_| decide(&raw));
    match result {
        Ok(Review::NoHits) => println!("NO_HITS"),
        Ok(Review::AllNonExactDismissed) => println!("ALL_NONEXACT_DISMISSED"),
        Err(()) => {
            println!("REJECTED");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(tail: &str) -> String {
        format!(
            "{} {} {} {}\n",
            "1".repeat(64),
            "2".repeat(64),
            "3".repeat(64),
            tail
        )
    }
    #[test]
    fn closed_wire_contract() {
        let a = format!("j2-{}", "a".repeat(64));
        let b = format!("j2-{}", "b".repeat(64));
        assert_eq!(decide(&packet("1 0 0")), Ok(Review::NoHits));
        assert_eq!(
            decide(&packet(&format!("1 2 2 other {a} other {b} {b} {a}"))),
            Ok(Review::AllNonExactDismissed)
        );
        for tail in [
            format!("1 1 1 other {a}"),
            format!("1 2 2 other {a} other {b} {a}"),
            format!("1 2 2 other {a} other {b} {a} {a}"),
            format!("1 1 1 word {a} {a}"),
            format!("1 1 1 gloss {a} {a}"),
            format!("1 1 1 normalized {a} {a}"),
            format!("1 2 1 other {a} {a}"),
            format!("0 1 1 other {a} {a}"),
            format!("1 0 0 {a}"),
            "1 1 1 unknown bogus".into(),
            "1 21 21".into(),
        ] {
            assert_eq!(decide(&packet(&tail)), Err(()), "{tail}");
        }
        assert_eq!(decide(packet("1 0 0").trim_end()), Err(()));
        assert_eq!(decide(&"x".repeat(8193)), Err(()));
    }
}

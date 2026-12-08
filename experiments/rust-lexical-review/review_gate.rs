//! Isolated candidate for the lexical review decision, without database or
//! model access. The caller must establish the current corpus and view digest.
//! This gate does not grant mutation, runtime, or production authorization.
use std::collections::BTreeSet;

pub type Digest = [u8; 32];
const MAX_VISIBLE: usize = 20;
const MAX_MATCHES: usize = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    ExactWord,
    ExactGloss,
    NormalizedExact,
    NonExact,
}

#[derive(Clone, Debug)]
pub struct Candidate {
    pub id: String,
    pub evidence: Evidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewToken {
    session: Digest,
    sequence: u64,
    view: Digest,
    database: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Review {
    NoHits,
    AllNonExactDismissed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    StaleView,
    IncompleteCensus,
    ExactCandidate,
    IncompleteDismissal,
    ReviewRequired,
    SequenceExhausted,
}

struct Active {
    token: ViewToken,
    complete: bool,
    matching: usize,
    candidates: Vec<Candidate>,
    dismissed: bool,
}

impl Active {
    fn check(&self, token: ViewToken, database: Digest) -> Result<(), Error> {
        if self.token != token || self.token.database != database {
            return Err(Error::StaleView);
        }
        if !self.complete || self.matching != self.candidates.len() {
            return Err(Error::IncompleteCensus);
        }
        if self
            .candidates
            .iter()
            .any(|c| c.evidence != Evidence::NonExact)
        {
            return Err(Error::ExactCandidate);
        }
        Ok(())
    }
}

/// Session identity must come from the trusted caller's fresh random source.
/// Digests must be independently checked against actual view/database bytes.
/// Selection, cancellation, failure, and any DB change must invalidate this
/// state. A caller must not interpret a Review as authorization or consent.
pub struct ReviewGate {
    session: Digest,
    sequence: u64,
    active: Option<Active>,
}

impl ReviewGate {
    pub fn new(session: Digest) -> Result<Self, Error> {
        if session == [0; 32] {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            session,
            sequence: 0,
            active: None,
        })
    }

    pub fn invalidate(&mut self) {
        self.active = None;
    }

    pub fn begin(
        &mut self,
        view: Digest,
        database: Digest,
        complete: bool,
        matching: usize,
        candidates: Vec<Candidate>,
    ) -> Result<ViewToken, Error> {
        self.invalidate();
        let mut ids = BTreeSet::new();
        if view == [0; 32]
            || database == [0; 32]
            || matching > MAX_MATCHES
            || candidates.len() > MAX_VISIBLE
            || matching < candidates.len()
            || candidates.iter().any(|c| {
                c.id.is_empty()
                    || c.id.len() > 128
                    || c.id.chars().any(char::is_control)
                    || c.id.trim() != c.id
                    || !ids.insert(c.id.as_str())
            })
        {
            return Err(Error::InvalidInput);
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceExhausted)?;
        let token = ViewToken {
            session: self.session,
            sequence: self.sequence,
            view,
            database,
        };
        self.active = Some(Active {
            token,
            complete,
            matching,
            candidates,
            dismissed: false,
        });
        Ok(token)
    }

    /// A user must explicitly dismiss every visible nonexact candidate. A
    /// truncated or incomplete census never qualifies, even if all visible
    /// candidates were dismissed. Exact matches require a separate policy.
    pub fn dismiss_all(
        &mut self,
        token: ViewToken,
        database: Digest,
        ids: &[&str],
    ) -> Result<(), Error> {
        let mut active = self.active.take().ok_or(Error::StaleView)?;
        active.check(token, database)?;
        if active.candidates.is_empty() || ids.len() != active.candidates.len() {
            return Err(Error::IncompleteDismissal);
        }
        let expected: BTreeSet<_> = active.candidates.iter().map(|c| c.id.as_str()).collect();
        let given: BTreeSet<_> = ids.iter().copied().collect();
        if given.len() != ids.len() || given != expected {
            return Err(Error::IncompleteDismissal);
        }
        active.dismissed = true;
        self.active = Some(active);
        Ok(())
    }

    /// Consumes the decision once, even on failure. The caller still must
    /// validate morphology, source rights, explicit operation consent, and
    /// live admission independently. No database operation is performed here.
    pub fn take_for_composition(
        &mut self,
        token: ViewToken,
        database: Digest,
    ) -> Result<Review, Error> {
        let active = self.active.take().ok_or(Error::StaleView)?;
        active.check(token, database)?;
        if active.candidates.is_empty() {
            Ok(Review::NoHits)
        } else if active.dismissed {
            Ok(Review::AllNonExactDismissed)
        } else {
            Err(Error::ReviewRequired)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const DB: Digest = [2; 32];
    const VIEW: Digest = [3; 32];
    fn gate() -> ReviewGate {
        ReviewGate::new([1; 32]).unwrap()
    }
    fn row(id: &str, evidence: Evidence) -> Candidate {
        Candidate {
            id: id.into(),
            evidence,
        }
    }
    fn nonexact() -> Vec<Candidate> {
        vec![row("a", Evidence::NonExact), row("b", Evidence::NonExact)]
    }

    #[test]
    fn no_hit_is_one_shot() {
        let mut g = gate();
        let t = g.begin(VIEW, DB, true, 0, vec![]).unwrap();
        assert_eq!(g.take_for_composition(t, DB), Ok(Review::NoHits));
        assert_eq!(g.take_for_composition(t, DB), Err(Error::StaleView));
    }

    #[test]
    fn all_nonexact_requires_explicit_review() {
        let mut g = gate();
        let t = g.begin(VIEW, DB, true, 2, nonexact()).unwrap();
        assert_eq!(g.take_for_composition(t, DB), Err(Error::ReviewRequired));
        let t = g.begin(VIEW, DB, true, 2, nonexact()).unwrap();
        assert_eq!(g.dismiss_all(t, DB, &["b", "a"]), Ok(()));
        assert_eq!(
            g.take_for_composition(t, DB),
            Ok(Review::AllNonExactDismissed)
        );
        assert_eq!(g.take_for_composition(t, DB), Err(Error::StaleView));
    }

    #[test]
    fn incomplete_duplicate_and_unknown_dismissals_fail_closed() {
        for ids in [
            vec![],
            vec!["a"],
            vec!["a", "a", "b"],
            vec!["a", "x"],
            vec!["a", "b", "x"],
        ] {
            let mut g = gate();
            let t = g.begin(VIEW, DB, true, 2, nonexact()).unwrap();
            assert_eq!(g.dismiss_all(t, DB, &ids), Err(Error::IncompleteDismissal));
            assert_eq!(g.take_for_composition(t, DB), Err(Error::StaleView));
        }
    }

    #[test]
    fn unseen_or_unscanned_hits_are_never_dismissed() {
        for (complete, matching) in [(false, 2), (true, 3), (false, 3)] {
            let mut g = gate();
            let t = g.begin(VIEW, DB, complete, matching, nonexact()).unwrap();
            assert_eq!(
                g.dismiss_all(t, DB, &["a", "b"]),
                Err(Error::IncompleteCensus)
            );
        }
        let mut g = gate();
        let t = g.begin(VIEW, DB, false, 0, vec![]).unwrap();
        assert_eq!(g.take_for_composition(t, DB), Err(Error::IncompleteCensus));
    }

    #[test]
    fn exact_word_gloss_and_normalized_matches_block_composition() {
        for evidence in [
            Evidence::ExactWord,
            Evidence::ExactGloss,
            Evidence::NormalizedExact,
        ] {
            let mut g = gate();
            let t = g
                .begin(VIEW, DB, true, 1, vec![row("a", evidence)])
                .unwrap();
            assert_eq!(g.dismiss_all(t, DB, &["a"]), Err(Error::ExactCandidate));
            let t = g
                .begin(VIEW, DB, true, 1, vec![row("a", evidence)])
                .unwrap();
            assert_eq!(g.take_for_composition(t, DB), Err(Error::ExactCandidate));
        }
    }

    #[test]
    fn identical_view_reissue_and_cross_session_are_stale() {
        let mut g = gate();
        let t1 = g.begin(VIEW, DB, true, 2, nonexact()).unwrap();
        g.dismiss_all(t1, DB, &["a", "b"]).unwrap();
        let t2 = g.begin(VIEW, DB, true, 2, nonexact()).unwrap();
        assert_ne!(t1, t2);
        assert_eq!(g.take_for_composition(t1, DB), Err(Error::StaleView));
        let mut other = ReviewGate::new([4; 32]).unwrap();
        other.begin(VIEW, DB, true, 2, nonexact()).unwrap();
        assert_eq!(
            other.dismiss_all(t1, DB, &["a", "b"]),
            Err(Error::StaleView)
        );
    }

    #[test]
    fn database_change_and_cancel_invalidate_review() {
        let mut g = gate();
        let t = g.begin(VIEW, DB, true, 2, nonexact()).unwrap();
        g.dismiss_all(t, DB, &["a", "b"]).unwrap();
        assert_eq!(g.take_for_composition(t, [8; 32]), Err(Error::StaleView));
        let t = g.begin(VIEW, DB, true, 2, nonexact()).unwrap();
        g.dismiss_all(t, DB, &["a", "b"]).unwrap();
        g.invalidate();
        assert_eq!(g.take_for_composition(t, DB), Err(Error::StaleView));
    }

    #[test]
    fn invalid_census_cannot_preserve_previous_review() {
        let mut g = gate();
        let t = g.begin(VIEW, DB, true, 2, nonexact()).unwrap();
        g.dismiss_all(t, DB, &["a", "b"]).unwrap();
        assert_eq!(
            g.begin(VIEW, DB, true, 1, nonexact()),
            Err(Error::InvalidInput)
        );
        assert_eq!(g.take_for_composition(t, DB), Err(Error::StaleView));
        assert_eq!(
            g.begin(
                VIEW,
                DB,
                true,
                2,
                vec![row("a", Evidence::NonExact), row("a", Evidence::NonExact)]
            ),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            g.begin(VIEW, DB, true, 1, vec![row("", Evidence::NonExact)]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            g.begin(VIEW, DB, true, MAX_MATCHES + 1, vec![]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            g.begin(
                VIEW,
                DB,
                true,
                21,
                (0..21)
                    .map(|i| row(&i.to_string(), Evidence::NonExact))
                    .collect()
            ),
            Err(Error::InvalidInput)
        );
        assert!(matches!(ReviewGate::new([0; 32]), Err(Error::InvalidInput)));
    }

    #[test]
    fn sequence_overflow_fails_closed() {
        let mut g = gate();
        g.sequence = u64::MAX;
        assert_eq!(
            g.begin(VIEW, DB, true, 0, vec![]),
            Err(Error::SequenceExhausted)
        );
        assert!(g.active.is_none());
    }
}

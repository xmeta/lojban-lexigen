// canary
//! Bounded gismu-only CLL 4.11/4.12 baseline; not a general brivla parser.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
const G_HASH: &str = "f2fc4cff4f265ad02717d56733b4627ffa78c616db78dcaa44caab694e1dd5b7";
const R_HASH: &str = "31b90a8551cb3cb9f4d0c6873867af1906e9210c398bf49f20e5c21aa02d0d24";
fn v(x: u8) -> bool {
    b"aeiou".contains(&x)
}
fn c(x: u8) -> bool {
    b"bcdfgjklmnprstvxz".contains(&x)
}
fn initial(a: u8, b: u8) -> bool {
    b"bl br cf ck cl cm cn cp cr ct dj dr dz fl fr gl gr jb jd jg jm jv kl kr ml mr pl pr sf sk sl sm sn sp sr st tc tr ts vl vr xl xr zb zd zg zm zv".split(|x|*x==b' ').any(|x|x==[a,b])
}
fn pair(a: u8, b: u8) -> bool {
    a != b
        && !(b"bdgjvz".contains(&a) && b"cfkpstx".contains(&b)
            || b"cfkpstx".contains(&a) && b"bdgjvz".contains(&b))
        && !(b"cjsz".contains(&a) && b"cjsz".contains(&b))
        && !matches!(
            (a, b),
            (b'x', b'c' | b'k') | (b'c' | b'k', b'x') | (b'm', b'z')
        )
}
fn form(s: &str) -> Option<i64> {
    match s.as_bytes() {
        [a, b, d] if c(*a) && v(*b) && c(*d) => Some(5),
        [a, b, d] if c(*a) && c(*b) && v(*d) && initial(*a, *b) => Some(7),
        [a, b, d] if c(*a) && matches!((*b, *d), (b'a', b'i' | b'u') | (b'e' | b'o', b'i')) => {
            Some(8)
        }
        [a, b, b'\'', d] if c(*a) && v(*b) && v(*d) => Some(6),
        [a, b, d, e] if c(*a) && v(*b) && c(*d) && c(*e) && pair(*d, *e) => Some(2),
        [a, b, d, e] if c(*a) && c(*b) && v(*d) && c(*e) && initial(*a, *b) => Some(4),
        [a, b, d, e, f] if c(*a) && v(*b) && c(*d) && c(*e) && v(*f) && pair(*d, *e) => Some(1),
        [a, b, d, e, f] if c(*a) && c(*b) && v(*d) && c(*e) && v(*f) && initial(*a, *b) => Some(3),
        _ => None,
    }
}
#[cfg(test)]
fn join(a: &str, b: &str) -> Option<(String, i64)> {
    join_multi(&[a, b])
}
pub const MAX_COMPONENTS: usize = 6;
pub const MAX_SEARCH_STATES: usize = 100_000;
pub const MULTI_MORPHOLOGY_SCOPE: &str = "cll-4.11-4.12/gismu-only/2-6/v1";
const MAX_WORD_BYTES: usize = 5 * MAX_COMPONENTS;
fn position_ok(f: i64, last: bool) -> bool {
    if last {
        matches!(f, 1 | 3 | 6 | 7 | 8)
    } else {
        matches!(f, 2 | 4 | 5 | 6 | 7 | 8)
    }
}
fn join_multi(rafsi: &[&str]) -> Option<(String, i64)> {
    if !(2..=MAX_COMPONENTS).contains(&rafsi.len()) {
        return None;
    }
    let forms = rafsi.iter().map(|r| form(r)).collect::<Option<Vec<_>>>()?;
    let n = forms.len();
    if forms
        .iter()
        .enumerate()
        .any(|(i, f)| !position_ok(*f, i + 1 == n))
    {
        return None;
    }
    let mut hyphens = vec![""; n - 1];
    // CLL 4.11 steps 4a-c. Only the initial CVV needs r/n.
    for i in (0..n - 1).rev() {
        let x = *rafsi[i].as_bytes().last()?;
        let y = rafsi[i + 1].as_bytes()[0];
        hyphens[i] = if i == 0 && matches!(forms[0], 6 | 8) && (n > 2 || forms[1] != 7) {
            if y == b'r' {
                "n"
            } else {
                "r"
            }
        } else if matches!(forms[i], 2 | 4) || (c(x) && c(y) && !pair(x, y)) {
            "y"
        } else {
            ""
        };
    }
    // CLL step 5: examine initial CVC run up to a y boundary,
    // or a final CVCCV whose internal cluster is a legal initial.
    // The first y itself is a boundary, not a C/C joint.
    if forms[0] == 5 {
        let mut all_initial = true;
        for i in 0..n - 1 {
            if forms[i] != 5 {
                break;
            }
            if hyphens[i] == "y" {
                if i > 0 && all_initial {
                    hyphens[0] = "y";
                }
                break;
            }
            let x = *rafsi[i].as_bytes().last()?;
            let y = rafsi[i + 1].as_bytes()[0];
            all_initial &= initial(x, y);
            if !all_initial {
                break;
            }
            if i + 2 == n && forms[i + 1] == 1 {
                let b = rafsi[i + 1].as_bytes();
                if initial(b[2], b[3]) {
                    hyphens[0] = "y";
                }
                break;
            }
        }
    }
    let mut word = String::new();
    for (i, r) in rafsi.iter().enumerate() {
        word.push_str(r);
        if i + 1 < n {
            word.push_str(hyphens[i]);
        }
    }
    let h = hyphens.iter().filter(|h| !h.is_empty()).count() as i64;
    let score = 1000 * word.len() as i64
        - 500 * word.bytes().filter(|x| *x == b'\'').count() as i64
        + 100 * h
        - 10 * forms.iter().sum::<i64>()
        - word.bytes().filter(|x| v(*x)).count() as i64;
    Some((word, score))
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiCandidate {
    pub word: String,
    pub components: Vec<String>,
    pub rafsi: Vec<String>,
    pub score: i64,
}
fn consume(budget: &mut usize) -> Result<(), String> {
    *budget = budget
        .checked_sub(1)
        .ok_or("morphology search limit exceeded")?;
    Ok(())
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub word: String,
    pub components: [String; 2],
    pub rafsi: [String; 2],
    pub score: i64,
}
pub struct Lexicon {
    roots: BTreeMap<String, BTreeSet<String>>,
    reverse: BTreeMap<String, BTreeSet<String>>,
    gismu_sha256: String,
    rafsi_sha256: String,
}
pub const MORPHOLOGY_SCOPE: &str = "cll-4.11-4.12/two-gismu/v1";
fn read_fixed(p: &Path, hash: &str) -> Result<String, String> {
    let bytes = std::fs::read(p).map_err(|e| e.to_string())?;
    if format!("{:x}", Sha256::digest(&bytes)) != hash {
        return Err("dictionary hash mismatch".into());
    }
    if !bytes.is_ascii() {
        return Err("non-ASCII dictionary".into());
    }
    String::from_utf8(bytes).map_err(|e| e.to_string())
}
impl Lexicon {
    pub fn open(gismu: &Path, rafsi: &Path) -> Result<Self, String> {
        Self::parse(&read_fixed(gismu, G_HASH)?, &read_fixed(rafsi, R_HASH)?)
    }
    fn parse(g: &str, r: &str) -> Result<Self, String> {
        let mut roots = BTreeMap::<String, BTreeSet<String>>::new();
        for line in g.lines() {
            if let Some(w) = line.split_whitespace().next() {
                if matches!(form(w), Some(1 | 3)) {
                    roots
                        .entry(w.into())
                        .or_default()
                        .extend([w.into(), w[..4].into()]);
                }
            }
        }
        for line in r.lines() {
            let mut it = line.split_whitespace();
            if let (Some(a), Some(w)) = (it.next(), it.next()) {
                if let Some(forms) = roots.get_mut(w) {
                    if matches!(form(a), Some(5..=8)) {
                        forms.insert(a.into());
                    }
                }
            }
        }
        if roots.is_empty() {
            return Err("empty roots".into());
        }
        let mut reverse = BTreeMap::<String, BTreeSet<String>>::new();
        for (w, forms) in &roots {
            for f in forms {
                reverse.entry(f.clone()).or_default().insert(w.clone());
            }
        }
        Ok(Self {
            roots,
            reverse,
            gismu_sha256: format!("{:x}", Sha256::digest(g.as_bytes())),
            rafsi_sha256: format!("{:x}", Sha256::digest(r.as_bytes())),
        })
    }
    pub fn source_hashes(&self) -> (&str, &str) {
        (&self.gismu_sha256, &self.rafsi_sha256)
    }
    pub fn generate_multi(&self, components: &[&str]) -> Result<Vec<MultiCandidate>, String> {
        if !(2..=MAX_COMPONENTS).contains(&components.len()) {
            return Err("unsupported component count".into());
        }
        let choices = components
            .iter()
            .enumerate()
            .map(|(i, root)| {
                let forms = self.roots.get(*root).ok_or("unknown gismu")?;
                Ok(forms
                    .iter()
                    .filter_map(|r| {
                        form(r)
                            .filter(|f| position_ok(*f, i + 1 == components.len()))
                            .map(|_| r.as_str())
                    })
                    .collect::<Vec<_>>())
            })
            .collect::<Result<Vec<_>, String>>()?;
        let mut budget = MAX_SEARCH_STATES;
        let mut out = Vec::new();
        self.generate_walk(&choices, components, &mut Vec::new(), &mut budget, &mut out)?;
        out.sort_by(|a, b| a.score.cmp(&b.score).then(a.word.cmp(&b.word)));
        out.dedup_by(|a, b| a.word == b.word);
        Ok(out)
    }
    fn generate_walk<'a>(
        &self,
        choices: &[Vec<&'a str>],
        components: &[&str],
        rafsi: &mut Vec<&'a str>,
        budget: &mut usize,
        out: &mut Vec<MultiCandidate>,
    ) -> Result<(), String> {
        consume(budget)?;
        if rafsi.len() == choices.len() {
            if let Some((word, score)) = join_multi(rafsi) {
                let ds = self.decompose_bounded(&word, budget)?;
                if ds.len() == 1
                    && ds[0]
                        .components
                        .iter()
                        .map(String::as_str)
                        .eq(components.iter().copied())
                {
                    out.push(MultiCandidate {
                        word,
                        score,
                        components: components.iter().map(|s| s.to_string()).collect(),
                        rafsi: rafsi.iter().map(|s| s.to_string()).collect(),
                    });
                }
            }
            return Ok(());
        }
        for r in &choices[rafsi.len()] {
            rafsi.push(r);
            self.generate_walk(choices, components, rafsi, budget, out)?;
            rafsi.pop();
        }
        Ok(())
    }
    pub fn decompose_multi(&self, word: &str) -> Result<Vec<MultiCandidate>, String> {
        let mut budget = MAX_SEARCH_STATES;
        self.decompose_bounded(word, &mut budget)
    }
    fn decompose_bounded(
        &self,
        word: &str,
        budget: &mut usize,
    ) -> Result<Vec<MultiCandidate>, String> {
        if !word.is_ascii() || word.len() > MAX_WORD_BYTES || word.len() < 6 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        self.decompose_walk(word, 0, &mut Vec::new(), &mut Vec::new(), budget, &mut out)?;
        out.sort_by(|a, b| a.components.cmp(&b.components).then(a.rafsi.cmp(&b.rafsi)));
        out.dedup();
        Ok(out)
    }
    fn decompose_walk<'a>(
        &self,
        word: &'a str,
        pos: usize,
        rafsi: &mut Vec<&'a str>,
        roots: &mut Vec<String>,
        budget: &mut usize,
        out: &mut Vec<MultiCandidate>,
    ) -> Result<(), String> {
        consume(budget)?;
        if pos == word.len() {
            if let Some((canonical, score)) = join_multi(rafsi) {
                if canonical == word {
                    out.push(MultiCandidate {
                        word: canonical,
                        score,
                        components: roots.clone(),
                        rafsi: rafsi.iter().map(|r| r.to_string()).collect(),
                    });
                }
            }
            return Ok(());
        }
        if rafsi.len() == MAX_COMPONENTS {
            return Ok(());
        }
        for len in 3..=5 {
            let end = pos + len;
            if end > word.len() {
                continue;
            }
            let r = &word[pos..end];
            let Some(f) = form(r) else {
                continue;
            };
            if !position_ok(f, end == word.len()) {
                continue;
            }
            let Some(matches) = self.reverse.get(r) else {
                continue;
            };
            for root in matches {
                consume(budget)?;
                rafsi.push(r);
                roots.push(root.clone());
                self.decompose_walk(word, end, rafsi, roots, budget, out)?;
                if end < word.len()
                    && matches!(word.as_bytes()[end], b'y' | b'r' | b'n')
                    && end + 1 < word.len()
                {
                    self.decompose_walk(word, end + 1, rafsi, roots, budget, out)?;
                }
                roots.pop();
                rafsi.pop();
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn synthetic_fixture() -> Self {
        Self::parse("melbi\nnanmu\nnamcu", "mel melbi\nnau nanmu\nna'u namcu").unwrap()
    }
    pub fn generate(&self, a: &str, b: &str) -> Result<Vec<Candidate>, String> {
        Ok(self
            .generate_multi(&[a, b])?
            .into_iter()
            .filter_map(two_candidate)
            .collect())
    }
    pub fn decompose(&self, word: &str) -> Vec<Candidate> {
        let Ok(ds) = self.decompose_multi(word) else {
            return Vec::new();
        };
        if ds.iter().any(|d| d.components.len() != 2) {
            return Vec::new();
        }
        ds.into_iter().filter_map(two_candidate).collect()
    }
}
fn two_candidate(c: MultiCandidate) -> Option<Candidate> {
    Some(Candidate {
        word: c.word,
        score: c.score,
        components: c.components.try_into().ok()?,
        rafsi: c.rafsi.try_into().ok()?,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cll_golden_multi() {
        // CLL 4.12 examples 12.1-12.4 and 4.13 three-component examples.
        for (rafsi, expected, score) in [
            (vec!["zba", "sai"], "zbasai", 5847),
            (vec!["nun", "nau"], "nunynau", 6967),
            (vec!["sai", "zba", "ta'u"], "sairzbata'u", 10385),
            (vec!["zba", "zbas", "sarji"], "zbazbasysarji", 12976),
            (vec!["loj", "ban", "gri"], "lojbangri", 8827),
            (vec!["loj", "bau", "gri"], "lojbaugri", 8796),
        ] {
            assert_eq!(join_multi(&rafsi), Some((expected.into(), score)));
        }
        let l = Lexicon::parse(
            "logji\nbangu\ngirzu",
            "loj logji\nban bangu\nbau bangu\ngri girzu",
        )
        .unwrap();
        let generated = l.generate_multi(&["logji", "bangu", "girzu"]).unwrap();
        let expected = [
            "lojbangri",
            "lojbaugri",
            "lojbangygri",
            "logjybangri",
            "logjybaugri",
            "logjybangygri",
            "lojbangirzu",
            "lojbaugirzu",
            "lojbangygirzu",
            "logjybangirzu",
            "logjybaugirzu",
            "logjybangygirzu",
        ];
        assert_eq!(generated.len(), expected.len());
        for w in expected {
            assert!(generated.iter().any(|c| c.word == w), "{w}");
        }
        for candidate in generated {
            assert_eq!(l.decompose_multi(&candidate.word).unwrap(), vec![candidate]);
        }
    }
    #[test]
    fn multi_boundaries_and_roundtrip() {
        assert_eq!(join_multi(&["sai", "rai", "zba"]).unwrap().0, "sainraizba");
        assert_eq!(join_multi(&["zba", "sai", "zba"]).unwrap().0, "zbasaizba");
        assert_eq!(join_multi(&["tos", "mab", "ru'a"]).unwrap().0, "tosmabru'a");
        assert_eq!(
            join_multi(&["tos", "mab", "bradi"]).unwrap().0,
            "tosymabybradi"
        );
        assert!(join_multi(&["melbi", "nau", "gri"]).is_none());
        let l = Lexicon::synthetic_fixture();
        assert!(l.generate_multi(&["melbi"]).is_err());
        assert!(l.generate_multi(&["melbi"; MAX_COMPONENTS + 1]).is_err());
        assert!(l.generate_multi(&["melbi", "fake"]).is_err());
        for w in ["", "melyynau", "melnauy", "mélna'u", "melrnanmu"] {
            assert!(l.decompose_multi(w).unwrap().is_empty(), "{w}");
        }
        assert!(l.decompose_bounded("melnau", &mut 0).is_err());
        for a in ["melbi", "nanmu", "namcu"] {
            for b in ["melbi", "nanmu", "namcu"] {
                for c in ["melbi", "nanmu", "namcu"] {
                    let candidates = l.generate_multi(&[a, b, c]).unwrap();
                    assert!(!candidates.is_empty());
                    for candidate in candidates {
                        assert_eq!(l.decompose_multi(&candidate.word).unwrap(), vec![candidate]);
                    }
                }
            }
        }
    }
    #[test]
    fn golden_and_negative() {
        let l = Lexicon::parse(
            "melbi\nnanmu\nnamcu\nzbasu\nsarji",
            "mel melbi\nnau nanmu\nna'u namcu\nzba zbasu",
        )
        .unwrap();
        assert_eq!(l.generate("melbi", "nanmu").unwrap()[0].word, "melnau");
        assert_eq!(l.decompose("melna'u")[0].components[1], "namcu");
        assert!(l.decompose("melyynau").is_empty());
        assert!(l.generate("fake", "nanmu").is_err());
        assert_eq!(join("zbas", "sarji").unwrap().0, "zbasysarji");
        // CLL tosmabru boundary: s+m and b+r are legal initial pairs.
        // This is a rule-level test, not a claim that these are assigned rafsi.
        assert_eq!(join("tos", "mabru").unwrap().0, "tosymabru");
        for candidate in l.generate("melbi", "nanmu").unwrap() {
            assert_eq!(l.decompose(&candidate.word), vec![candidate]);
        }
    }
}

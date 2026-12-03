//! Bounded two-gismu CLL 4.11/4.12 baseline; not a general brivla parser.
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
fn join(a: &str, b: &str) -> Option<(String, i64)> {
    let (fa, fb) = (form(a)?, form(b)?);
    if ![2, 4, 5, 6, 7, 8].contains(&fa) || ![1, 3, 6, 7, 8].contains(&fb) {
        return None;
    }
    let (x, y) = (*a.as_bytes().last()?, b.as_bytes()[0]);
    let h = if [6, 8].contains(&fa) && fb != 7 {
        if y == b'r' {
            "n"
        } else {
            "r"
        }
    } else if [2, 4].contains(&fa)
        || (c(x) && c(y) && !pair(x, y))
        || (fa == 5 && fb == 1 && initial(x, y) && initial(b.as_bytes()[2], b.as_bytes()[3]))
    {
        "y"
    } else {
        ""
    };
    let word = format!("{a}{h}{b}");
    let score = 1000 * word.len() as i64
        - 500 * word.bytes().filter(|x| *x == b'\'').count() as i64
        + 100 * h.len() as i64
        - 10 * (fa + fb)
        - word.bytes().filter(|x| v(*x)).count() as i64;
    Some((word, score))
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
    #[cfg(test)]
    pub(crate) fn synthetic_fixture() -> Self {
        Self::parse("melbi\nnanmu\nnamcu", "mel melbi\nnau nanmu\nna'u namcu").unwrap()
    }
    pub fn generate(&self, a: &str, b: &str) -> Result<Vec<Candidate>, String> {
        let aa = self.roots.get(a).ok_or("unknown first gismu")?;
        let bb = self.roots.get(b).ok_or("unknown last gismu")?;
        let mut out = Vec::new();
        for x in aa {
            for y in bb {
                if let Some((word, score)) = join(x, y) {
                    let ds = self.decompose(&word);
                    if ds.len() == 1 && ds[0].components == [a, b] {
                        out.push(Candidate {
                            word,
                            components: [a.into(), b.into()],
                            rafsi: [x.clone(), y.clone()],
                            score,
                        });
                    }
                }
            }
        }
        out.sort_by(|a, b| a.score.cmp(&b.score).then(a.word.cmp(&b.word)));
        out.dedup_by(|a, b| a.word == b.word);
        Ok(out)
    }
    pub fn decompose(&self, word: &str) -> Vec<Candidate> {
        let mut out = Vec::new();
        if !word.is_ascii() || word.len() > 11 {
            return out;
        }
        for i in 3..=4 {
            for h in 0..=1 {
                if i + h >= word.len() {
                    continue;
                }
                let (a, b) = (&word[..i], &word[i + h..]);
                if let (Some(aa), Some(bb), Some((canonical, score))) =
                    (self.reverse.get(a), self.reverse.get(b), join(a, b))
                {
                    if canonical != word {
                        continue;
                    }
                    for x in aa {
                        for y in bb {
                            out.push(Candidate {
                                word: word.into(),
                                components: [x.clone(), y.clone()],
                                rafsi: [a.into(), b.into()],
                                score,
                            });
                        }
                    }
                }
            }
        }
        out
    }
}
#[cfg(test)]
mod tests {
    use super::*;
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

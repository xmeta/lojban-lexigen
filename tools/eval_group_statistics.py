"""Group-weighted paired bootstrap and Wilson intervals; no acceptance decision.

The CLI analyzes the already exposed development pilot, not fixed-test data.
Missing values are retained; a complete-case interval cannot substitute for
the intended estimand. No per-query data are printed or exported.
"""
import argparse
import hashlib
import json
import math
import random
import statistics
import unittest

import bekko_reference as ref

SEED = 20261204
REPLICATES = 10000
ARMS = ("lexical", "a8m_dense", "a8m_hybrid", "a25m_dense", "a25m_hybrid")


def wilson(success, total):
    if type(success) is not int or type(total) is not int or not 0 <= success <= total:
        raise ValueError("invalid binomial counts")
    if not total:
        return None
    z = 1.959963984540054
    p = success / total
    d = 1 + z*z/total
    center = (p + z*z/(2*total))/d
    half = z*math.sqrt(p*(1-p)/total + z*z/(4*total*total))/d
    return [max(0., center-half), min(1., center+half)]


def group_means(rows):
    groups = {}
    ids = set()
    for case, group, value in rows:
        if not isinstance(case, str) or not case or case in ids or not isinstance(group, str) or not group:
            raise ValueError("invalid case/group identity")
        if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1):
            raise ValueError("metric value outside [0,1]")
        ids.add(case)
        groups.setdefault(group, []).append(value)
    return {g: None if None in vs else statistics.fmean(vs) for g, vs in groups.items()}


def paired(a, b):
    # Require identical case/group sets, not merely overlapping group IDs.
    aa, bb = list(a), list(b)
    ga, gb = group_means(aa), group_means(bb)
    if {(c,g) for c,g,_ in aa} != {(c,g) for c,g,_ in bb}:
        raise ValueError("unmatched cases/groups")
    n = len(ga)
    differences = [ga[g]-gb[g] for g in sorted(ga) if ga[g] is not None and gb[g] is not None]
    out = {"groups": n, "missing_groups": n-len(differences), "difference_a_minus_b": None,
           "percentile_95": None, "seed": SEED, "replicates": REPLICATES}
    if n < 2 or len(differences) != n:
        return out
    rng = random.Random(SEED)
    draws = sorted(sum(differences[rng.randrange(n)] for _ in range(n))/n for _ in range(REPLICATES))
    out.update(difference_a_minus_b=statistics.fmean(differences),
               percentile_95=[draws[math.floor(.025*(REPLICATES-1))], draws[math.ceil(.975*(REPLICATES-1))]])
    return out


def analyze(data):
    summary, rows = data["summary"], data["records"]
    if summary["scope"] != "authored_dev_pilot_not_formal_gold" or summary["gates_pass"] is not False or summary["human_gate"] is not False or summary["groups"] != 16 or len(rows) != 16:
        raise ValueError("only the exposed development pilot is supported")
    def valid_key(k):
        return isinstance(k,list) and len(k)==2 and all(isinstance(v,str) and v for v in k)
    for r in rows:
        if (not isinstance(r["target_word"],str) or not r["target_word"]
                or r["target_key"] != ["LLG-G","gismu:"+r["target_word"]]
                or not isinstance(r["arms"],dict) or not set(r["arms"])<=set(ARMS)):
            raise ValueError("invalid pilot target or arm")
        for item in r["arms"].values():
            if item is None: continue
            keys,words=item["keys"],item["words"]
            if (not isinstance(keys,list) or not isinstance(words,list) or len(keys)!=len(words)
                    or not all(valid_key(k) for k in keys) or len({tuple(k) for k in keys})!=len(keys)
                    or not all(isinstance(w,str) and w for w in words)):
                raise ValueError("invalid pilot ranking")
    metrics = {}
    for mode in ("sense", "word"):
        observations = {}
        for arm in ARMS:
            values = []
            for r in rows:
                item = r["arms"].get(arm)
                value = None
                if item is not None:
                    ranks, target = (item["keys"], r["target_key"]) if mode == "sense" else (item["words"], r["target_word"])
                    value = int(target in ranks[:5])
                values.append((r["group_id"],r["group_id"],value))
            means = group_means(values)
            observed = [v for v in means.values() if v is not None]
            metrics[mode+"_"+arm] = {"groups": len(means), "missing_groups": len(means)-len(observed),
                                     "hits": int(sum(observed)),
                                     "hit_at_5": statistics.fmean(observed) if len(observed)==len(means) else None,
                                     "wilson_95": wilson(int(sum(observed)),len(observed)) if len(observed)==len(means) else None}
            observations[arm] = values
        for a,b in (("a8m_dense","lexical"),("a25m_dense","lexical"),("a8m_hybrid","a8m_dense"),("a25m_hybrid","a25m_dense"),("a8m_dense","a25m_dense")):
            metrics[mode+"_paired_"+a+"_vs_"+b] = paired(observations[a],observations[b])
    return {"scope":"exploratory_authored_dev_groups_not_representative_sample", "metrics":metrics,
            "human_gate":False,"gates_pass":False,
            "limitation":"Intervals describe sampling variability under the assumed group resampling; no population representativeness or formal gold established."}


class Tests(unittest.TestCase):
    def test_bounds(self):
        self.assertIsNone(wilson(0,0))
        self.assertAlmostEqual(wilson(16,16)[0],.8063923195)
        self.assertAlmostEqual(wilson(0,16)[1],.1936076805)
        with self.assertRaises(ValueError): wilson(3,2)
    def test_group_weighting(self):
        a=[("1","x",1),("2","x",1),("3","y",0)]
        b=[("1","x",0),("2","x",0),("3","y",0)]
        self.assertEqual(paired(a,b)["difference_a_minus_b"],.5)
        self.assertEqual(paired(a,b),paired(a,b))
        self.assertIsNone(paired(a,[("1","x",None),*b[1:]])["percentile_95"])
        with self.assertRaises(ValueError): paired(a,b[:-1])
        with self.assertRaises(ValueError): group_means(a+a)
    def test_pilot_missing_and_duplicate(self):
        rows=[dict(group_id=str(i),target_word="melbi",target_key=["LLG-G","gismu:melbi"],arms={}) for i in range(16)]
        data=dict(summary=dict(scope="authored_dev_pilot_not_formal_gold",gates_pass=False,human_gate=False,groups=16),records=rows)
        m=analyze(data)["metrics"]["sense_lexical"]
        self.assertEqual(m["missing_groups"],16)
        self.assertIsNone(m["hit_at_5"])
        rows[0]["arms"]["lexical"]=dict(keys=[["LLG-G","gismu:melbi"]]*2,words=["melbi"]*2)
        with self.assertRaises(ValueError): analyze(data)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pilot"); p.add_argument("--output"); p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:
        return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    if not a.pilot or not a.output: p.error("--pilot and --output required")
    raw=ref.local_path(a.pilot).read_bytes()
    result=analyze(json.loads(raw))
    result["pilot_sha256"]=hashlib.sha256(raw).hexdigest()
    with ref.local_path(a.output).open("xb") as f: f.write((json.dumps(result,sort_keys=True)+"\n").encode())
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__": raise SystemExit(main())

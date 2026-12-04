"""Custodian-side pure aggregate arithmetic; CLI accepts synthetic self-test only.

Group-level sufficient statistics contain no query text or gold labels.
Callers must keep even these group-level statistics in independent custody.
This module does not establish eligibility, independence or expert validity.
"""
import argparse
import math
import random
import sys
import unittest
from dataclasses import dataclass
from fractions import Fraction

REPLICATES = 10000
MAX_GROUPS = 10000
MAX_ELIGIBLE = 10**9


@dataclass(frozen=True)
class Group:
    group_id: str
    numerator: int | float
    eligible: int
    missing: int


def _count(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError("invalid count")
    return value


def _seed(seed):
    return _count(seed, 2**64 - 1)


def _groups(rows):
    if not isinstance(rows, (list, tuple)) or not 0 < len(rows) <= MAX_GROUPS:
        raise ValueError("expected bounded nonempty group sequence")
    by_id = {}
    for row in rows:
        if type(row) is not Group:
            raise ValueError("expected Group")
        if not isinstance(row.group_id, str) or not row.group_id.strip() or len(row.group_id) > 256:
            raise ValueError("invalid group identity")
        if row.group_id in by_id:
            raise ValueError("duplicate group identity")
        n = _count(row.eligible, MAX_ELIGIBLE)
        m = _count(row.missing, n)
        v = row.numerator
        if type(v) not in (int, float) or not 0 <= v <= n-m or not math.isfinite(v):
            raise ValueError("invalid numerator")
        by_id[row.group_id] = row
    return tuple(by_id[k] for k in sorted(by_id))


def _summary(rows):
    n = sum(r.eligible for r in rows)
    m = sum(r.missing for r in rows)
    v = math.fsum(r.numerator for r in rows)
    return dict(groups=len(rows), eligible=n, missing=m, numerator=v,
                value=v/n if n and not m else None)


def point(rows):
    """Query-weighted ratio; incomplete or empty denominator is undefined."""
    return _summary(_groups(rows))


def _quantile(sorted_values, probability):
    # Inverse empirical CDF (nearest rank), not interpolated quantiles.
    return sorted_values[math.ceil(probability*len(sorted_values))-1]


def _interval(values, seed, method):
    if len(values) != REPLICATES:
        return None
    values.sort()
    return dict(method=method, level=.95, lower=_quantile(values,.025),
                upper=_quantile(values,.975), replicates=REPLICATES, seed=seed)


def group_bootstrap(rows, seed):
    """Sample G groups with replacement G times; ratio of sampled sums.

    Return null interval if any replicate has zero denominator. No dropping
    undefined draws, no redraws, and no conditioning on successful samples.
    """
    _seed(seed)
    rs = _groups(rows)
    result = _summary(rs)
    result.update(interval=None, undefined_replicates=None, interval_reason=None)
    if result["value"] is None:
        result["interval_reason"] = "missing_observations" if result["missing"] else "zero_denominator"
        return result
    rng = random.Random(seed)
    values = []
    undefined = 0
    for _ in range(REPLICATES):
        chosen = [rs[rng.randrange(len(rs))] for _ in rs]
        n = sum(r.eligible for r in chosen)
        if not n:
            undefined += 1
        else:
            values.append(math.fsum(r.numerator for r in chosen)/n)
    result["undefined_replicates"] = undefined
    result["interval"] = _interval(values, seed, "group_bootstrap")
    if undefined:
        result["interval_reason"] = "zero_denominator_replicates"
    return result


def paired_recall_at_5(left, right, seed):
    """Left minus right query-weighted Recall@5; same group draws for both.

    Every group's eligibility must agree, including zero-eligible groups.
    Input numerators are sums of per-query Recall@5 fractions, not hit counts.
    """
    _seed(seed)
    a, b = _groups(left), _groups(right)
    if tuple((r.group_id,r.eligible) for r in a) != tuple((r.group_id,r.eligible) for r in b):
        raise ValueError("paired group universe or eligibility mismatch")
    sa, sb = _summary(a), _summary(b)
    result = dict(groups=len(a), eligible=sa["eligible"], left_missing=sa["missing"],
                  right_missing=sb["missing"], left_value=sa["value"], right_value=sb["value"],
                  difference=None, interval=None, undefined_replicates=None, interval_reason=None)
    if sa["value"] is None or sb["value"] is None:
        result["interval_reason"] = "missing_observations" if sa["missing"] or sb["missing"] else "zero_denominator"
        return result
    result["difference"] = sa["value"]-sb["value"]
    rng = random.Random(seed)
    values = []
    undefined = 0
    for _ in range(REPLICATES):
        indices = [rng.randrange(len(a)) for _ in a]
        n = sum(a[i].eligible for i in indices)
        if not n:
            undefined += 1
        else:
            values.append((math.fsum(a[i].numerator for i in indices)-
                           math.fsum(b[i].numerator for i in indices))/n)
    result["undefined_replicates"] = undefined
    result["interval"] = _interval(values,seed,"paired_group_bootstrap")
    if undefined:
        result["interval_reason"] = "zero_denominator_replicates"
    return result


def wilson_binary(rows):
    """Supplementary Wilson interval for declared independent binary units.

    Require at most one eligible Bernoulli observation per group. Statistical
    independence itself remains a caller assumption, never certified here.
    """
    rs = _groups(rows)
    if any(r.eligible > 1 or type(r.numerator) is not int for r in rs):
        raise ValueError("Wilson requires independent binary units")
    result = _summary(rs)
    result.update(interval=None, independence_verified=False)
    if result["value"] is not None:
        p,n=result["value"],result["eligible"]
        z=1.959963984540054
        d=1+z*z/n
        center=(p+z*z/(2*n))/d
        radius=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d
        result["interval"]=dict(method="wilson",level=.95,lower=max(0.,center-radius),
                                upper=min(1.,center+radius),replicates=None,seed=None)
    return result


class Tests(unittest.TestCase):
    def fixture(self):
        return [Group("a",1,1,0),Group("b",0,3,0)]

    def test_query_weighting(self):
        rows=self.fixture()
        self.assertEqual(point(rows)["value"],.25)
        self.assertNotEqual(point(rows)["value"],.5)
        r=group_bootstrap(rows,42)
        self.assertEqual(r["interval"],dict(method="group_bootstrap",level=.95,lower=0.,
                         upper=1.,replicates=10000,seed=42))
        self.assertEqual(r,group_bootstrap(list(reversed(rows)),42))

    def test_paired(self):
        a=self.fixture()
        b=[Group("b",3,3,0),Group("a",0,1,0)]
        r=paired_recall_at_5(a,b,42)
        self.assertEqual(r["difference"],-.5)
        self.assertEqual(r["interval"]["lower"],-1.)
        self.assertEqual(r["interval"]["upper"],1.)
        same=paired_recall_at_5(a,list(reversed(a)),2**64-1)
        self.assertEqual(same["difference"],0.)
        self.assertEqual(same["interval"]["lower"],0.)
        self.assertEqual(same["interval"]["upper"],0.)

    def test_missing_and_zero(self):
        for rows in ([Group("a",0,2,1)],[Group("a",0,0,0)]):
            self.assertIsNone(point(rows)["value"])
            self.assertIsNone(group_bootstrap(rows,0)["interval"])
            self.assertIsNone(paired_recall_at_5(rows,rows,0)["difference"])
        rows=[Group("a",0,0,0),Group("b",1,1,0)]
        r=group_bootstrap(rows,0)
        self.assertEqual(r["value"],1.)
        self.assertGreater(r["undefined_replicates"],0)
        self.assertIsNone(r["interval"])
        self.assertIsNone(paired_recall_at_5(rows,rows,0)["interval"])

    def test_invalid_stats(self):
        for rows in ([],[Group("a",2,1,0)],[Group("a",1,1,1)],
                     [Group("a",float("nan"),1,0)],[Group("a",True,1,0)],
                     [Group("a",0,True,0)],[Group("a",0,1,-1)],
                     [Group("a",0,1,0),Group("a",0,1,0)]):
            with self.assertRaises(ValueError):point(rows)
        for seed in (-1,True,2**64,1.5):
            with self.assertRaises(ValueError):group_bootstrap(self.fixture(),seed)

    def test_pair_mismatch(self):
        for other in ([Group("a",1,1,0)],[Group("a",1,1,0),Group("c",0,3,0)],
                      [Group("a",1,1,0),Group("b",0,2,0)]):
            with self.assertRaises(ValueError):paired_recall_at_5(self.fixture(),other,0)

    def test_wilson(self):
        rows=[Group("a",1,1,0),Group("b",0,1,0)]
        r=wilson_binary(rows)
        self.assertAlmostEqual(r["interval"]["lower"],.09453120573423074)
        self.assertAlmostEqual(r["interval"]["upper"],.9054687942657693)
        self.assertFalse(r["independence_verified"])
        self.assertIsNone(wilson_binary([Group("a",0,1,1)])["interval"])
        with self.assertRaises(ValueError):wilson_binary(self.fixture())
        with self.assertRaises(ValueError):wilson_binary([Group("a",.5,1,0)])


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--self-test",action="store_true",required=True)
    parser.parse_args()
    return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__=="__main__":
    sys.exit(main())

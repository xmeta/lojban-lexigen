"""Custodian-only bridge from sufficient statistics to public schema 2 objects.

No file ingestion, no private data CLI, no certification. Keep group IDs and
rows under independent custody. Only returned aggregate objects are intended
for structural validation; actual publication requires separate approval.
"""
import argparse
import math
import sys
import unittest
import grouped_metric_reference as g
import public_evaluation_result as p
import preregistration_preflight as pre


def _universe(rows, eligibility):
    """Compare against a separately supplied group->eligible count contract."""
    g.point(rows)
    if not isinstance(eligibility,dict) or any(type(n) is not int or n<0 for n in eligibility.values()):
        raise ValueError("invalid eligibility contract")
    if {r.group_id:r.eligible for r in rows}!=eligibility:
        raise ValueError("group universe or eligible count mismatch")


def _refusal(reason,undefined=None):
    return dict(object=None,reason=reason,undefined_replicates=undefined)


def metric_object(name,rows,eligibility,seed,*,expected_seed):
    """Return object/reason envelope; never fabricate an undefined interval.

    Eligibility is metric-specific: use common fixed denominators for recall,
    MRR and answerable metrics; for arm-dependent candidate/adoption counts,
    supply that arm's independently reconciled eligibility map.
    """
    g._seed(seed);g._seed(expected_seed)
    if seed!=expected_seed:raise ValueError("seed differs from preregistration")
    if name not in p.METRICS|p.EXTRA_METRICS:raise ValueError("unknown metric")
    _universe(rows,eligibility)
    if name not in p.FRACTIONAL:
        if any(not float(r.numerator).is_integer() for r in rows):
            raise ValueError("binary numerator must be an integer per group")
    r=g.group_bootstrap(rows,seed)
    if r["value"] is not None and r["interval"] is None:
        return _refusal(r["interval_reason"],r["undefined_replicates"])
    obj={k:r[k] for k in ("eligible","missing","numerator","value","interval")}
    if name not in p.FRACTIONAL:
        obj["numerator"]=sum(int(row.numerator) for row in rows)
    try:
        p.metric(name,obj,r["eligible"],r["eligible"]-r["missing"],seed)
    except (ValueError,TypeError,KeyError,OverflowError):
        return _refusal("schema2_metric_rejected",r["undefined_replicates"])
    return dict(object=obj,reason=r["interval_reason"],undefined_replicates=r["undefined_replicates"])


def paired_object(left_id,right_id,left,right,eligibility,seed,*,expected_seed):
    """Schema2 Recall@5 pair over exactly 96 existing-word concept groups.

    Paired groups count only groups with complete, nonempty eligibility in
    both arms. Incomplete pairs carry null estimates, as schema2 requires.
    The caller must additionally reconcile completed groups with arm strata.
    """
    g._seed(seed);g._seed(expected_seed)
    if seed!=expected_seed:raise ValueError("seed differs from preregistration")
    if not all(isinstance(x,str) and pre.REFERENCE.fullmatch(x) for x in (left_id,right_id)) or left_id>=right_id:
        raise ValueError("pair must have distinct canonical arm IDs")
    _universe(left,eligibility);_universe(right,eligibility)
    if len(eligibility)!=96:raise ValueError("schema2 pair requires 96 groups")
    r=g.paired_recall_at_5(left,right,seed)
    b={x.group_id:x for x in right}
    n=sum(x.eligible>0 and x.missing==0 and b[x.group_id].missing==0 for x in left)
    obj=dict(left=left_id,right=right_id,metric="recall_at_5",method="paired_group_bootstrap",
             seed=seed,replicates=g.REPLICATES,paired_groups=n,missing_groups=96-n,
             difference=None,lower=None,upper=None)
    if r["difference"] is not None and r["interval"] is None:
        return _refusal(r["interval_reason"],r["undefined_replicates"])
    if n==96 and r["difference"] is not None:
        obj.update(difference=r["difference"],lower=r["interval"]["lower"],upper=r["interval"]["upper"])
    return dict(object=obj,reason=r["interval_reason"] or ("incomplete_paired_groups" if n!=96 else None),
                undefined_replicates=r["undefined_replicates"])


class Tests(unittest.TestCase):
    def test_fractional(self):
        rows=[g.Group("a",.5,1,0),g.Group("b",1.5,3,0)]
        for name in ("recall_at_5","mrr"):
            r=metric_object(name,rows,{"a":1,"b":3},42,expected_seed=42)
            self.assertEqual(r["object"]["value"],.5)
            p.metric(name,r["object"],4,4,42)
    def test_binary(self):
        rows=[g.Group("a",2.,3,0),g.Group("b",1,2,0)]
        for name in ("place_items","novel_place_items","morphology","unknown_rafsi","meaning"):
            obj=metric_object(name,rows,{"a":3,"b":2},42,expected_seed=42)["object"]
            self.assertIs(type(obj["numerator"]),int)
            p.metric(name,obj,5,5,42)
        with self.assertRaises(ValueError):metric_object("meaning",[g.Group("a",.5,1,0)],{"a":1},42,expected_seed=42)
    def test_missing_zero_undefined(self):
        for rows,eligibility,reason in (
            ([g.Group("a",0,2,1)],{"a":2},"missing_observations"),
            ([g.Group("a",0,0,0)],{"a":0},"zero_denominator")):
            r=metric_object("recall_at_5",rows,eligibility,0,expected_seed=0)
            self.assertEqual(r["reason"],reason)
            self.assertIsNone(r["object"]["value"])
            p.metric("recall_at_5",r["object"],sum(eligibility.values()),2,0)
        r=metric_object("recall_at_5",[g.Group("a",0,0,0),g.Group("b",1,1,0)],{"a":0,"b":1},0,expected_seed=0)
        self.assertIsNone(r["object"])
        self.assertEqual(r["reason"],"zero_denominator_replicates")
        self.assertGreater(r["undefined_replicates"],0)
    def test_contract(self):
        rows=[g.Group("a",1,1,0)]
        for e in ({"a":2},{"b":1},{"a":True}):
            with self.assertRaises(ValueError):metric_object("mrr",rows,e,0,expected_seed=0)
        with self.assertRaises(ValueError):metric_object("mrr",rows,{"a":1},1,expected_seed=0)
    def test_pair(self):
        # Synthetic numeric groups only: no test queries, labels or records.
        a=[g.Group(str(i),1,2,0) for i in range(96)]
        b=[g.Group(str(i),0,2,0) for i in range(96)]
        e={str(i):2 for i in range(96)}
        obj=paired_object("A","B",a,b,e,42,expected_seed=42)["object"]
        self.assertEqual(obj["difference"],.5)
        self.assertEqual(obj["lower"],.5)
        self.assertEqual(obj["upper"],.5)
        self.assertEqual(obj["paired_groups"],96)
        b[0]=g.Group("0",0,2,1)
        obj=paired_object("A","B",a,b,e,42,expected_seed=42)["object"]
        self.assertEqual(obj["paired_groups"],95)
        self.assertIsNone(obj["difference"])
        with self.assertRaises(ValueError):paired_object("A","B",a,b,e,41,expected_seed=42)
        b[0]=g.Group("0",0,1,0)
        with self.assertRaises(ValueError):paired_object("A","B",a,b,e,42,expected_seed=42)


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--self-test",action="store_true",required=True)
    parser.parse_args()
    return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1


if __name__=="__main__":sys.exit(main())

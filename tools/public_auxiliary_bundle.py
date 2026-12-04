"""Public-only binding of P auxiliary aggregates to L result/revision.
No private observations, identities, file-input CLI or formal gate credit.
The custodian supplies externally retained digests, not hashes inferred from
the incoming result. Arithmetic checks are not independent resampling.
"""
import argparse
import copy
import json
import math
import sys
import unittest

import custodian_auxiliary_reference as a
import custodian_observation_reference as k
import preregistration_preflight as pre
import public_evaluation_result as p
import public_evaluation_workflow as w

BASE = {"groups", "eligible", "missing", "numerator", "value"}
INTERVAL = {"interval", "undefined_replicates", "interval_reason"}
CENSUS = {"component_units", "component_gold_units", "component_goldless_units", "risk_queries"}
RISK = {"eligible", "observed_outcomes", "existing_adoptions", "known_wrong_adoptions"}
DEFINITIONS = dict(component_denominator="eligible component units",
    language_denominator="queries with at least one gold sense in the named language",
    confusion_denominator="predeclared risk-eligible queries; no adoption counts as no confusion")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def anchored(raw, digest, limit=2 * 1024**2):
    pre.digest(digest)
    require(type(raw) is bytes and len(raw) <= limit and p.sha(raw) == digest, "public bytes anchor")
    obj = json.loads(raw.decode("utf8"), object_pairs_hook=pre.unique, parse_constant=pre.no_constant)
    require(type(obj) is dict, "public object required")
    return obj


def point(name, row, groups, cap, seed=None):
    pre.exact(row, BASE if seed is None else BASE | INTERVAL)
    pre.integer(row["groups"], groups)
    n = p.count(row["eligible"], cap)
    m = p.count(row["missing"], n)
    v = p.number(row["numerator"], n-m)
    if name.endswith("_confusion") or ".hit_" in name:
        require(v == int(v), "binary sum not integral")
    if not n or m:
        require(row["value"] is None, "undefined auxiliary point")
    else:
        require(p.near(p.number(row["value"], 1), v/n), "auxiliary point arithmetic")
    if seed is None:
        return
    ci, u, reason = (row[x] for x in ("interval", "undefined_replicates", "interval_reason"))
    if not n or m:
        require(ci is None and u is None and reason == ("missing_observations" if m else "zero_denominator"),
                "undefined auxiliary interval")
        return
    p.count(u, 10000)
    if u:
        require(ci is None and reason == "zero_denominator_replicates", "undefined bootstrap draws")
    else:
        require(reason is None, "unexpected interval reason")
        pre.exact(ci, {"method", "level", "lower", "upper", "replicates", "seed"})
        require(ci["method"] == "group_bootstrap" and ci["level"] == .95, "interval type")
        pre.integer(ci["replicates"], 10000)
        pre.integer(ci["seed"], seed)
        require(p.number(ci["lower"], 1) <= p.number(ci["upper"], 1), "interval bounds")


def census(c, q, main):
    pre.exact(c, CENSUS)
    units = p.count(c["component_units"], q*6)
    gold = p.count(c["component_gold_units"], units)
    pre.integer(c["component_goldless_units"], units-gold)
    pre.exact(c["risk_queries"], set(a.RISKS))
    for r in c["risk_queries"].values():
        pre.exact(r, RISK)
        n = p.count(r["eligible"], q)
        observed = p.count(r["observed_outcomes"], min(n, main["completed_queries"]))
        adopted = p.count(r["existing_adoptions"], min(observed, main["existing_adoptions"]))
        p.count(r["known_wrong_adoptions"], min(adopted, int(main["metrics"]["false_adoption"]["numerator"])))
    root = c["risk_queries"]["hard_negative"]
    for name in ("antonym", "place_direction"):
        require(all(c["risk_queries"][name][f] <= root[f] for f in RISK), "risk subset census")


def metrics(rows, c, e, main, groups, seed=None):
    pre.exact(rows, set(a.METRICS))
    for name, row in rows.items():
        family = name.split(".")[0]
        cap = c["component_gold_units"] if family == "component_retrieval" else (
            c["risk_queries"][name.removesuffix("_confusion")]["eligible"] if name.endswith("_confusion")
            else e["gold_queries"])
        point(name, row, groups, cap, seed)
        if family == "component_retrieval":
            pre.integer(row["eligible"], cap)
            require(row["eligible"]-row["missing"] <= 6*main["completed_queries"], "component execution bound")
        elif name.endswith("_confusion"):
            r = c["risk_queries"][name.removesuffix("_confusion")]
            pre.integer(row["eligible"], cap)
            adoption=main["metrics"]["false_adoption"]
            known=adoption["eligible"]-adoption["missing"]
            correct=known-adoption["numerator"]
            outside=main["existing_adoptions"]-r["existing_adoptions"]
            nonadopt=r["observed_outcomes"]-r["existing_adoptions"]
            require(nonadopt+max(0,correct-outside) <= row["eligible"]-row["missing"] <= min(r["observed_outcomes"],nonadopt+known) and row["numerator"] <= r["known_wrong_adoptions"],
                    "risk observations bound")
        else:
            base = main["metrics"][name.split(".",1)[1]]
            require(row["missing"] <= base["missing"] and row["eligible"]-row["missing"] <= base["eligible"]-base["missing"], "language retrieval execution bound")
    # P's language positions are disjoint subsets of the same main top20
    # list. A language hit implies an observed main hit; at rank 1 at most
    # one language can hit. Missing main retrieval cannot create aux hits.
    for metric in ("hit_at_1","hit_at_5","hit_at_20","mrr"):
        base=main["metrics"][metric]["numerator"]
        values=[rows[family+"."+metric]["numerator"] for family in a.LANG.values()]
        require(all(v<=base or p.near(v,base) for v in values) and
                (sum(values)<=base*(1 if metric=="hit_at_1" else 2) or p.near(sum(values),base*(1 if metric=="hit_at_1" else 2))),
                "language hits contradict base retrieval")
    for name in ("antonym","place_direction"):
        require(rows[name+"_confusion"]["numerator"] <= rows["hard_negative_confusion"]["numerator"],"risk confusion subset")
    for family in a.FAMILIES:
        retrieval = {m:rows[family+"."+m] for m in a.RETRIEVAL}
        require(len({(r["eligible"],r["missing"]) for r in retrieval.values()}) == 1, "retrieval denominator mismatch")
        p.retrieval_consistency(retrieval)


def validate(manifest_raw, registry, main_raw, aux_raw, revisions, *,
             expected_sha256, development_sha256, exposure_sha256, eligibility_sha256,
             main_sha256, auxiliary_sha256, revision_sha256, contract_sha256):
    """Validate public aggregate bytes and the entire externally anchored
    main revision chain (latest first). No private hashes are returned.
    """
    manifest = anchored(manifest_raw, expected_sha256, pre.MAX_BYTES)
    pre.validate(manifest, contract_sha256)
    pre.verify_anchor(manifest_raw, manifest, expected_sha256, development_sha256, exposure_sha256)
    main = anchored(main_raw, main_sha256)
    validated = p.validate(main, manifest, expected_sha256, registry, eligibility_sha256)
    aux = anchored(aux_raw, auxiliary_sha256)
    pre.exact(aux, {"schema_version","scope","main_result_sha256","manifest_sha256","registry_sha256",
                    "seed","mrr_cutoff","groups","bootstrap_replicates","arms"} | set(DEFINITIONS) | set(a.FLAGS))
    pre.integer(aux["schema_version"],1)
    require(aux["scope"] == "public_auxiliary_only" and aux["main_result_sha256"] == main_sha256
            and aux["manifest_sha256"] == expected_sha256 and aux["registry_sha256"] == p.sha(p.canonical(registry)),
            "auxiliary binding")
    pre.integer(aux["seed"], manifest["seed"])
    for name, expected in (("groups",144),("mrr_cutoff",20),("bootstrap_replicates",10000)):
        pre.integer(aux[name], expected)
    require(all(aux[x] is False for x in a.FLAGS) and all(aux[x] == v for x,v in DEFINITIONS.items()), "auxiliary gate or definition changed")
    pre.exact(aux["arms"], set(registry))
    universe = {}
    for arm, summary in aux["arms"].items():
        pre.exact(summary, {"overall","strata","census","census_by_stratum"})
        pre.exact(summary["strata"], pre.STRATA)
        pre.exact(summary["census_by_stratum"], pre.STRATA)
        for s in pre.STRATA:
            c = summary["census_by_stratum"][s]
            e = main["eligibility"][s]
            m = main["arms"][arm]["strata"][s]
            rows = summary["strata"][s]
            census(c,e["queries"],m)
            metrics(rows,c,e,m,24)
            identity = (c["component_units"],c["component_gold_units"],c["component_goldless_units"],
                        tuple((r,c["risk_queries"][r]["eligible"]) for r in a.RISKS),
                        tuple((key,rows[key]["eligible"]) for key in sorted(a.METRICS)))
            require(universe.setdefault(s,identity)==identity,"auxiliary eligibility differs across arms")
        require(p.canonical(summary["census"]) == p.canonical(a.add_census(list(summary["census_by_stratum"].values()))), "census reconciliation")
        pre.exact(summary["overall"], set(a.METRICS))
        for name, row in summary["overall"].items():
            parts = [summary["strata"][s][name] for s in pre.STRATA]
            point(name,row,144,sum(x["eligible"] for x in parts),manifest["seed"])
            for field in ("eligible","missing"):
                pre.integer(row[field],sum(x[field] for x in parts))
            require(p.near(row["numerator"],math.fsum(x["numerator"] for x in parts)), "auxiliary numerator reconciliation")
    identity = dict(expected_sha256=expected_sha256,development_sha256=development_sha256,
                    exposure_sha256=exposure_sha256,eligibility_sha256=eligibility_sha256)
    require(isinstance(revisions,(list,tuple)) and 0<len(revisions)<=1000,"revision chain required")
    digest=revision_sha256
    newer_result=None
    for i,raw in enumerate(revisions):
        rec=anchored(raw,digest)
        n=w.validate_record(rec,identity)
        pre.integer(n,len(revisions)-i)
        require(rec["result_sha256"]!=newer_result,"unchanged consecutive result")
        newer_result=rec["result_sha256"]
        if i==0:
            require(rec["result_sha256"]==main_sha256 and p.canonical(rec["validation"])==p.canonical(dict(validated,result_sha256=main_sha256,external_anchor_matched=True)),
                    "head revision does not validate this main result")
        digest=rec["previous_sha256"]
    require(digest is None,"incomplete revision ancestry")
    return dict(structure_valid=True,main_result_sha256=main_sha256,auxiliary_sha256=auxiliary_sha256,
                revision_sha256=revision_sha256,revision_count=len(revisions),arm_count=len(registry),
                interval_resampling_verified=False,private_custody_verified=False,**a.FLAGS)


def attach_revision(raw, registry, main_raw, aux_raw, kw):
    """Synthetic tests only; construct the same public record as workflow."""
    manifest=json.loads(raw)
    validated=p.validate(json.loads(main_raw),manifest,kw["manifest_sha256"],registry,kw["eligibility_sha256"])
    identity=dict(expected_sha256=kw["manifest_sha256"],development_sha256=kw["development_sha256"],
                  exposure_sha256=kw["exposure_sha256"],eligibility_sha256=kw["eligibility_sha256"])
    digest=p.sha(main_raw)
    record=p.canonical(dict(schema="public-evaluation-revision-v1",revision=1,anchors=identity,previous_sha256=None,
        result_sha256=digest,revision_reason=None,validation=dict(validated,result_sha256=digest,external_anchor_matched=True),
        formal_gate_pass=False,freeze_allowed=False))
    args=dict(**identity,main_sha256=digest,auxiliary_sha256=p.sha(aux_raw),
              revision_sha256=p.sha(record),contract_sha256=kw["contract_sha256"])
    return (raw,registry,main_raw,aux_raw,[record]),args


def missing_fixture():
    main,m,_,reg,eh=p.Tests().fixture_v2()
    contract=p.sha((pre.ROOT/"docs/EVALUATION_PROTOCOL.md").read_bytes())
    m["commitments"]["evaluation_contract_sha256"]=contract
    raw=p.canonical(m); main["manifest_sha256"]=p.sha(raw)
    main_raw=p.canonical(main)
    def row(groups):return dict(groups=groups,eligible=0,missing=0,numerator=0.,value=None)
    def summary():
        census=dict(component_units=0,component_gold_units=0,component_goldless_units=0,
                    risk_queries={r:{f:0 for f in RISK} for r in a.RISKS})
        return dict(overall={n:dict(row(144),interval=None,undefined_replicates=None,interval_reason="zero_denominator") for n in a.METRICS},
                    strata={s:{n:row(24) for n in a.METRICS} for s in pre.STRATA},
                    census=copy.deepcopy(census),census_by_stratum={s:copy.deepcopy(census) for s in pre.STRATA})
    aux=p.canonical(dict(schema_version=1,scope="public_auxiliary_only",main_result_sha256=p.sha(main_raw),
        manifest_sha256=p.sha(raw),registry_sha256=p.sha(p.canonical(reg)),seed=m["seed"],groups=144,mrr_cutoff=20,
        bootstrap_replicates=10000,arms={arm:summary() for arm in reg},**DEFINITIONS,**a.FLAGS))
    return attach_revision(raw,reg,main_raw,aux,dict(manifest_sha256=p.sha(raw),contract_sha256=contract,
        development_sha256=m["commitments"]["development_commitment_sha256"],
        exposure_sha256=m["evidence"]["development_exposure_audit"]["sha256"],eligibility_sha256=eh))


class Tests(unittest.TestCase):
    def test_missing_public_bundle(self):
        args,kw=missing_fixture()
        r=validate(*args,**kw)
        self.assertTrue(r["structure_valid"])
        self.assertFalse(r["formal_gate_pass"])
        self.assertFalse(r["interval_resampling_verified"])

    def test_tamper(self):
        args,kw=missing_fixture()
        with self.assertRaises(ValueError):validate(*args,**dict(kw,auxiliary_sha256="f"*64))
        for key,value in (("formal_gate_pass",True),("main_result_sha256","f"*64),("private_group",[]),("seed",False)):
            obj=json.loads(args[3]);obj[key]=value
            raw=p.canonical(obj)
            with self.assertRaises(ValueError):validate(*args[:3],raw,args[4],**dict(kw,auxiliary_sha256=p.sha(raw)))
        obj=json.loads(args[3]);obj["arms"]["L"]["overall"]["component_retrieval.mrr"]["numerator"]=1
        raw=p.canonical(obj)
        with self.assertRaises(ValueError):validate(*args[:3],raw,args[4],**dict(kw,auxiliary_sha256=p.sha(raw)))
        rev=json.loads(args[4][0]);rev["revision"]=2;rev["previous_sha256"]="e"*64;rev["revision_reason"]="corrected_reporting"
        raw=p.canonical(rev)
        with self.assertRaises(ValueError):validate(*args[:4],[raw],**dict(kw,revision_sha256=p.sha(raw)))

    def test_cross_metric_bounds(self):
        # One observed base query with exactly one hit at rank 1. Each
        # language can be gold-eligible, but both cannot hit at rank 1.
        def row(n,m,v):return dict(groups=24,eligible=n,missing=m,numerator=v,value=v/n if n and not m else None)
        rows={name:row(0,0,0) for name in a.METRICS}
        for m in a.RETRIEVAL:rows["japanese_japanese_retrieval."+m]=row(1,0,1)
        base={m:row(1,0,1) for m in a.RETRIEVAL}
        main=dict(completed_queries=1,existing_adoptions=0,metrics=dict(base,false_adoption=row(0,0,0)))
        c=dict(component_units=0,component_gold_units=0,component_goldless_units=0,risk_queries={r:dict(eligible=0,observed_outcomes=0,existing_adoptions=0,known_wrong_adoptions=0) for r in a.RISKS})
        c["risk_queries"]["hard_negative"].update(eligible=1,observed_outcomes=1)
        rows["hard_negative_confusion"]=row(1,0,0)
        e=dict(gold_queries=1)
        metrics(rows,c,e,main,24)
        bad=copy.deepcopy(rows)
        for m in a.RETRIEVAL:bad["japanese_english_retrieval."+m]=row(1,0,1)
        with self.assertRaisesRegex(ValueError,"language hits"):metrics(bad,c,e,main,24)
        bad=copy.deepcopy(rows);bad["hard_negative_confusion"]=row(1,1,0)
        with self.assertRaisesRegex(ValueError,"risk observations"):metrics(bad,c,e,main,24)


class Pipeline(unittest.TestCase):
    def test_real_numeric_pipeline(self):
        # Reuse the preexisting public numeric fixture, never a real concept,
        # test query, gold ID or actual private group. No mocks or reduced draws.
        raw,reg,c,o,res,ov,kw=k.Tests().fixture()
        ac={};ao={arm:{} for arm in reg}
        for s,groups in c.items():
            ac[s]={}
            for arm in reg:ao[arm][s]={}
            for i,(gid,queries) in enumerate(sorted(groups.items())):
                ac[s][gid]={}
                for arm in reg:ao[arm][s][gid]={}
                for qid,q in queries.items():
                    language="ja" if i%2==0 else "en"
                    risk=s=="4"
                    ac[s][gid][qid]=dict(query_language="ja",gold_language_counts={x:q["gold_count"] if x==language else 0 for x in a.PARTITIONS},
                        component_gold_counts=[2,0,1] if s=="5" else [],risk_eligible=dict(hard_negative=risk,antonym=risk and i%2==0,place_direction=risk and i%2!=0))
                    for arm in reg:
                        b=o[arm][s][gid][qid]
                        wrong=arm=="B" and risk
                        if wrong:b.update(false_adoption=1,appropriate=0)
                        positions=None if b["retrieval"] is None else {x:[1] if x==language and arm=="A" else [] for x in a.PARTITIONS}
                        components=([[1,6],None,[5]] if arm=="A" else [[6],None,[]]) if s=="5" else []
                        ao[arm][s][gid][qid]=dict(language_gold_positions=positions,component_gold_positions=components,
                            confusion={r:int(wrong) if ac[s][gid][qid]["risk_eligible"][r] else None for r in a.RISKS})
        result=a.evaluate(raw,reg,c,o,res,ov,ac,ao,aux_contract_sha256=p.sha(p.canonical(ac)),**k.Tests().anchors(c,reg),**kw)
        args,anchors=attach_revision(raw,reg,result["public_bytes"],result["auxiliary_bytes"],kw)
        # Exercise the actual public revision writer as well as the private
        # numeric runner. Only public synthetic bytes reach the temp files.
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as folder:
            d=Path(folder)
            manifest=d/"preregistration-manifest.json";manifest.write_bytes(raw)
            arms=d/"registered-arms.json";arms.write_bytes(p.canonical(reg))
            main=d/"public-evaluation-result.json";main.write_bytes(result["public_bytes"])
            rev=d/w.NAME
            written=w.run(SimpleNamespace(manifest=manifest,arms=arms,result=main,output=rev,
                previous=None,previous_sha256=None,ancestor=[],reason=None,**{key:anchors[key] for key in w.ANCHORS}))
            self.assertEqual(written["sha256"],anchors["revision_sha256"])
            self.assertEqual(rev.read_bytes(),args[4][0])
        self.assertTrue(validate(*args,**anchors)["structure_valid"])
        report=json.loads(result["auxiliary_bytes"])
        for arm in reg:
            metrics=report["arms"][arm]["overall"]
            self.assertEqual(metrics["hard_negative_confusion"]["value"],int(arm=="B"))
            self.assertEqual(metrics["component_retrieval.recall_at_5"]["value"],.75 if arm=="A" else 0)
            self.assertEqual(metrics["component_retrieval.recall_at_5"]["interval"]["replicates"],10000)
            self.assertEqual(report["arms"][arm]["census"]["component_goldless_units"],24)
        self.assertNotIn(b'"q:1:0"',result["auxiliary_bytes"])
        self.assertFalse(result["formal_gate_pass"])


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--self-test",action="store_true")
    group.add_argument("--pipeline-test",action="store_true")
    args=parser.parse_args()
    sys.exit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests if args.self_test else Pipeline)).wasSuccessful() else 1)

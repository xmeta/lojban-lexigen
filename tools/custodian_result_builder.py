"""Pure custodian-side schema2 assembly. CLI runs synthetic self-tests only.

Inputs are private anonymous group sufficient statistics, not query or gold
records. Only aggregate output is returned. Anchors must be independently
retained; matching bytes does not authenticate custody or authorize release.
"""
import argparse
import copy
import itertools
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import custodian_aggregate_reference as bridge
import grouped_metric_reference as gm
import public_evaluation_result as p
import preregistration_preflight as pre

METRICS=p.METRICS|p.EXTRA_METRICS
ELIGIBILITY={"queries","gold_queries","answerable_queries","place_evaluation_queries",
             "place_item_units","existing_place_queries","novel_place_queries",
             "existing_place_item_units","novel_place_item_units","overlay_fixture_queries"}
COUNTS={"completed_queries","answered","abstained","existing_adoptions","novel_answers",
        "other_answers","novel_candidates","paraphrase_answers"}
STAT={"eligible","missing","numerator"}

def eligibility_group(e,s):
    pre.exact(e,ELIGIBILITY)
    q=p.count(e["queries"],p.MAX_COUNT)
    if not q:raise ValueError("empty concept group")
    pre.integer(e["gold_queries"],q if int(s)<=4 else 0)
    pre.integer(e["answerable_queries"],q if int(s)<=5 else 0)
    pq=p.count(e["place_evaluation_queries"],e["answerable_queries"])
    pi=p.count(e["place_item_units"],p.MAX_COUNT)
    if not pq<=pi<=5*pq:raise ValueError("invalid group place rubric")
    for prefix in ("existing","novel"):
        n=p.count(e[prefix+"_place_queries"],pq)
        i=p.count(e[prefix+"_place_item_units"],pi)
        if not n<=i<=5*n:raise ValueError("invalid group place split")
    if sum(e[x+"_place_queries"] for x in ("existing","novel"))!=pq or sum(e[x+"_place_item_units"] for x in ("existing","novel"))!=pi:
        raise ValueError("group place split mismatch")
    if int(s)<=4 and e["novel_place_queries"] or int(s)>=5 and e["existing_place_queries"]:
        raise ValueError("place stratum mismatch")
    p.count(e["overlay_fixture_queries"],p.MAX_COUNT)

def expected_metric(k,e,a,s):
    c=a["completed_queries"]; answered=a["answered"]
    if k in p.RETRIEVAL:return e["gold_queries"],c
    if k=="appropriate":return e["answerable_queries"],c
    if k=="false_adoption":return a["existing_adoptions"],a["existing_adoptions"]
    if k=="place":return e["place_evaluation_queries"],answered
    if k=="place_items":return e["place_item_units"],5*answered
    if k in ("existing_place","novel_place","existing_place_items","novel_place_items"):
        prefix=k.split("_")[0]
        cap=a["existing_adoptions"] if prefix=="existing" else a["novel_answers"]
        return (e[prefix+"_place_item_units"],5*cap) if k.endswith("_items") else (e[prefix+"_place_queries"],cap)
    if k in ("appropriate_abstention","appropriate_paraphrase"):
        return (e["queries"] if s=="6" else 0),c
    return a["novel_candidates"],a["novel_candidates"]

def group_check(e,a,s):
    pre.exact(a,COUNTS|{"metrics"})
    q=e["queries"]; c=p.count(a["completed_queries"],q)
    answered=p.count(a["answered"],c)
    pre.integer(a["abstained"],c-answered)
    existing=p.count(a["existing_adoptions"],answered)
    novel=p.count(a["novel_answers"],answered-existing)
    pre.integer(a["other_answers"],answered-existing-novel)
    para=p.count(a["paraphrase_answers"],a["other_answers"])
    if para and s!="6":raise ValueError("paraphrase stratum mismatch")
    candidates=p.count(a["novel_candidates"],p.MAX_COUNT)
    if candidates<novel or bool(candidates)!=bool(novel):raise ValueError("group candidate mismatch")
    pre.exact(a["metrics"],METRICS)
    for k,m in a["metrics"].items():
        pre.exact(m,STAT)
        n,cap=expected_metric(k,e,a,s)
        pre.integer(m["eligible"],n)
        missing=p.count(m["missing"],n)
        observed=n-missing
        if observed>cap:raise ValueError("group observed exceeds eligible execution")
        v=p.number(m["numerator"],observed) if k in p.FRACTIONAL else p.count(m["numerator"],observed)
        if k=="appropriate" and v>answered or k=="appropriate_abstention" and v>a["abstained"] or k=="appropriate_paraphrase" and v>para:
            raise ValueError("group outcome mismatch")
        if k=="false_adoption" and int(s)>=5 and v!=observed:raise ValueError("group false adoption mismatch")
    for total,suffix in (("place","_place"),("place_items","_place_items")):
        for field in STAT:
            if a["metrics"][total][field]!=sum(a["metrics"][x+suffix][field] for x in ("existing","novel")):
                raise ValueError("group place split mismatch")
    for prefix in ("","existing_","novel_"):
        p.place_consistency(a["metrics"][prefix+"place"],dict(a["metrics"][prefix+"place_items"],interval=None))
    p.retrieval_consistency(a["metrics"])
    p.appropriate_consistency(a["metrics"],a,q)

def build(manifest_raw,registered_arms,eligibility,arms,*,contract_sha256,manifest_sha256,
          development_sha256,exposure_sha256,eligibility_sha256,group_eligibility_sha256,
          overlay_fixture_sha256,seed):
    """Return aggregate object or reason; invalid declarations raise ValueError.

    eligibility: stratum -> anonymous group ID -> common counts.
    arms: arm -> {strata: stratum -> group ID -> counts+metrics,
                  resources: schema2 resources, overlay_fixture: schema2 overlay}.
    The private group eligibility anchor and public eligibility anchor must
    both be retained independently. The private digest never enters output.
    """
    manifest=pre.parse(manifest_raw)
    pre.validate(manifest,contract_sha256)
    pre.verify_anchor(manifest_raw,manifest,manifest_sha256,development_sha256,exposure_sha256)
    gm._seed(seed)
    if seed!=manifest["seed"]:raise ValueError("seed mismatch")
    if not isinstance(registered_arms,dict) or not 1<=len(registered_arms)<=64:
        raise ValueError("invalid arm registry")
    for k,v in registered_arms.items():
        if not isinstance(k,str) or not pre.REFERENCE.fullmatch(k):raise ValueError("invalid arm")
        pre.digest(v)
    if p.sha(p.canonical(registered_arms))!=manifest["commitments"]["model_configuration_sha256"]:
        raise ValueError("arm anchor mismatch")
    pre.exact(eligibility,pre.STRATA);pre.exact(arms,set(registered_arms))
    ids=set(); public_e={}
    for s in sorted(pre.STRATA):
        es=eligibility[s]
        if not isinstance(es,dict) or len(es)!=24:raise ValueError("expected 24 groups")
        for gid,e in es.items():
            if not isinstance(gid,str) or not gid or len(gid)>256 or gid in ids:raise ValueError("invalid or duplicate group ID")
            ids.add(gid);eligibility_group(e,s)
        public_e[s]=dict(groups=24,**{k:sum(e[k] for e in es.values()) for k in sorted(ELIGIBILITY)})
    pre.digest(eligibility_sha256)
    if p.sha(p.canonical(public_e))!=eligibility_sha256:raise ValueError("eligibility anchor mismatch")
    pre.digest(group_eligibility_sha256)
    if p.sha(p.canonical(eligibility))!=group_eligibility_sha256:
        raise ValueError("private group eligibility anchor mismatch")
    pre.digest(overlay_fixture_sha256)
    total_queries=sum(e["queries"] for e in public_e.values())
    overlay_n=sum(e["overlay_fixture_queries"] for e in public_e.values())
    # Validate all groups before expensive resampling.
    for a in arms.values():
        pre.exact(a,{"strata","resources","overlay_fixture"});pre.exact(a["strata"],pre.STRATA)
        pre.exact(a["resources"],p.RESOURCES)
        for k,v in a["resources"].items():p.resource(k,v,total_queries)
        o=a["overlay_fixture"]
        pre.exact(o,{"fixture_sha256","eligible","missing","exact_matches","value"})
        if o["fixture_sha256"]!=overlay_fixture_sha256:raise ValueError("overlay fixture anchor mismatch")
        pre.integer(o["eligible"],overlay_n)
        missing=p.count(o["missing"],overlay_n)
        hits=p.count(o["exact_matches"],overlay_n-missing)
        if not overlay_n or missing:
            if o["value"] is not None:raise ValueError("undefined overlay value")
        elif not p.near(p.number(o["value"],1),hits/overlay_n):
            raise ValueError("overlay arithmetic mismatch")
        for s in sorted(pre.STRATA):
            pre.exact(a["strata"][s],set(eligibility[s]))
            for gid,e in eligibility[s].items():group_check(e,a["strata"][s][gid],s)
    result=dict(schema_version=2,scope="public_aggregate_only",manifest_sha256=manifest_sha256,
                test_commitment_sha256=manifest["commitments"]["test_commitment_sha256"],
                eligibility=public_e,arms={},paired_comparisons=[])
    paired={}; complete={}
    for arm in sorted(arms):
        a=arms[arm]; public_s={}; paired[arm]=[];complete[arm]=set()
        for s in sorted(pre.STRATA):
            rs=a["strata"][s]; es=eligibility[s]
            totals={k:sum(x[k] for x in rs.values()) for k in sorted(COUNTS)}
            q=public_e[s]["queries"]
            done={gid for gid in rs if rs[gid]["completed_queries"]==es[gid]["queries"]}
            metrics={}
            for k in sorted(METRICS):
                rows=[gm.Group(gid,**rs[gid]["metrics"][k]) for gid in sorted(rs)]
                expected={gid:expected_metric(k,es[gid],rs[gid],s)[0] for gid in rs}
                r=bridge.metric_object(k,rows,expected,seed,expected_seed=manifest["seed"])
                if r["object"] is None:
                    return dict(object=None,reason=r["reason"],arm=arm,stratum=s,metric=k)
                metrics[k]=r["object"]
                if k=="recall_at_5" and int(s)<=4:paired[arm].extend(rows)
            if int(s)<=4:complete[arm].update(done)
            public_s[s]=dict(**totals,completed_groups=len(done),missing_queries=q-totals["completed_queries"],
                             coverage=totals["answered"]/q,metrics=metrics)
        result["arms"][arm]=dict(configuration_sha256=registered_arms[arm],strata=public_s,
                                  resources=copy.deepcopy(a["resources"]),overlay_fixture=copy.deepcopy(a["overlay_fixture"]))
    expected={gid:e["gold_queries"] for s in ("1","2","3","4") for gid,e in eligibility[s].items()}
    for left,right in itertools.combinations(sorted(arms),2):
        r=bridge.paired_object(left,right,paired[left],paired[right],expected,seed,expected_seed=manifest["seed"])
        if r["object"] is None:return dict(object=None,reason=r["reason"],pair=[left,right])
        obj=r["object"]
        # Completion is an independent condition, not just metric coverage.
        la={x.group_id:x for x in paired[left]};ra={x.group_id:x for x in paired[right]}
        n=sum(not la[i].missing and not ra[i].missing for i in complete[left]&complete[right])
        obj.update(paired_groups=n,missing_groups=96-n)
        if n!=96:obj.update(difference=None,lower=None,upper=None)
        result["paired_comparisons"].append(obj)
    p.validate(result,manifest,manifest_sha256,registered_arms,eligibility_sha256)
    return dict(object=result,reason=None,gate_pass=False,public_release_authorized=False)

class Tests(unittest.TestCase):
    def fixture(self):
        m=pre.Tests().fixture(); registry={"A":p.sha(b"A"),"B":p.sha(b"B")}
        contract=p.sha((pre.ROOT/"docs/EVALUATION_PROTOCOL.md").read_bytes())
        m["commitments"]["evaluation_contract_sha256"]=contract
        m["commitments"]["model_configuration_sha256"]=p.sha(p.canonical(registry))
        raw=p.canonical(m)
        e={}; arms={}
        for s in sorted(pre.STRATA):
            e[s]={}
            for i in range(24):
                existing=int(int(s)<=4); novel=int(s=="5")
                e[s][f"{s}:{i}"]=dict(queries=1,gold_queries=existing,answerable_queries=existing+novel,
                    place_evaluation_queries=existing+novel,place_item_units=2*(existing+novel),
                    existing_place_queries=existing,novel_place_queries=novel,
                    existing_place_item_units=2*existing,novel_place_item_units=2*novel,overlay_fixture_queries=0)
        for arm in registry:
            strata={}
            for s,es in e.items():
                strata[s]={}
                for gid,x in es.items():
                    existing=int(int(s)<=4);novel=int(s=="5");answered=existing+novel
                    a=dict(completed_queries=1,answered=answered,abstained=1-answered,
                           existing_adoptions=existing,novel_answers=novel,other_answers=0,
                           novel_candidates=novel,paraphrase_answers=0)
                    a["metrics"]={}
                    for k in METRICS:
                        n,_=expected_metric(k,x,a,s)
                        success=0 if k in ("false_adoption","morphology","unknown_rafsi","appropriate_paraphrase") else n
                        if arm=="B" and k in p.RETRIEVAL:success=0
                        a["metrics"][k]=dict(eligible=n,missing=0,numerator=success)
                    strata[s][gid]=a
            resources={}
            for k in p.RESOURCES:
                n=20 if k=="cold_total_s" else 432 if k.startswith("warm_") else 1
                resources[k]=dict(planned=n,observed=0,missing=n,p50=None,p95=None,reason="blocked")
            arms[arm]=dict(strata=strata,resources=resources,overlay_fixture=dict(fixture_sha256=p.sha(b"overlay"),eligible=0,missing=0,exact_matches=0,value=None))
        public_e={s:dict(groups=24,**{k:sum(x[k] for x in es.values()) for k in ELIGIBILITY}) for s,es in e.items()}
        kwargs=dict(contract_sha256=contract,manifest_sha256=p.sha(raw),
                    development_sha256=m["commitments"]["development_commitment_sha256"],
                    exposure_sha256=m["evidence"]["development_exposure_audit"]["sha256"],
                    eligibility_sha256=p.sha(p.canonical(public_e)),
                    group_eligibility_sha256=p.sha(p.canonical(e)),
                    overlay_fixture_sha256=p.sha(b"overlay"),seed=m["seed"])
        return raw,registry,e,arms,kwargs
    def test_full_cli(self):
        raw,registry,e,arms,kw=self.fixture()
        r=build(raw,registry,e,arms,**kw)["object"]
        self.assertEqual(r["paired_comparisons"][0]["difference"],1)
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            for name,data in (("preregistration-manifest.json",raw),("registered-arms.json",p.canonical(registry)),("public-evaluation-result.json",p.canonical(r))):
                (d/name).write_bytes(data)
            cmd=[sys.executable,"-B","-S",str(Path(p.__file__).resolve()),"--manifest",str(d/"preregistration-manifest.json"),
                 "--arms",str(d/"registered-arms.json"),"--result",str(d/"public-evaluation-result.json"),
                 "--expected-sha256",kw["manifest_sha256"],"--development-sha256",kw["development_sha256"],
                 "--exposure-sha256",kw["exposure_sha256"],"--eligibility-sha256",kw["eligibility_sha256"]]
            proc=subprocess.run(cmd,capture_output=True,timeout=30)
            self.assertEqual(proc.returncode,0,proc.stdout)
            self.assertFalse(json.loads(proc.stdout)["gate_pass"])
            digest=p.sha(p.canonical(r))
            self.assertEqual(json.loads(proc.stdout)["result_sha256"],digest)
            revision=d/"public-evaluation-revision.json"
            workflow=cmd.copy()
            workflow[3]=str(Path(p.__file__).with_name("public_evaluation_workflow.py"))
            w=subprocess.run(workflow+["--output",str(revision)],capture_output=True,timeout=30)
            self.assertEqual(w.returncode,0,w.stdout)
            head=json.loads(w.stdout)
            self.assertEqual(head["revision"],1)
            self.assertFalse(head["formal_gate_pass"])
            self.assertEqual(head["result_sha256"],digest)
            self.assertEqual(head["sha256"],p.sha(revision.read_bytes()))
            self.assertNotIn(kw["group_eligibility_sha256"].encode(),p.canonical(r))
            self.assertNotIn(kw["group_eligibility_sha256"].encode(),revision.read_bytes())
            self.assertNotIn(b'"1:0"',p.canonical(r))
            cmd[-1]="a"*64
            self.assertEqual(subprocess.run(cmd,capture_output=True,timeout=30).returncode,1)
    def test_bad_groups(self):
        raw,registry,e,a,kw=self.fixture()
        del a["B"]["strata"]["1"]["1:0"]
        with self.assertRaises(ValueError):build(raw,registry,e,a,**kw)

    def test_retrieval_consistency(self):
        raw,registry,e,a,kw=self.fixture()
        row=a["A"]["strata"]["1"]["1:0"]
        for k in (1,5,20):row["metrics"][f"hit_at_{k}"]["numerator"]=0
        with self.assertRaises(ValueError):group_check(e["1"]["1:0"],row,"1")
        for k in (1,5,20):row["metrics"][f"hit_at_{k}"]["missing"]=1
        group_check(e["1"]["1:0"],row,"1")
        for k in (1,5,20):row["metrics"][f"hit_at_{k}"].update(missing=0,numerator=1)
        row["metrics"]["mrr"]["numerator"]=0
        with self.assertRaises(ValueError):group_check(e["1"]["1:0"],row,"1")
        raw,registry,e,a,kw=self.fixture()
        a["A"]["strata"]["1"]["1:0"]["metrics"]["place_items"]["missing"]=1
        with self.assertRaises(ValueError):build(raw,registry,e,a,**kw)
    def test_anchors(self):
        for k in ("manifest_sha256","eligibility_sha256","development_sha256","exposure_sha256",
                  "group_eligibility_sha256","overlay_fixture_sha256"):
            raw,registry,e,a,kw=self.fixture();kw[k]="a"*64
            with self.assertRaises(ValueError):build(raw,registry,e,a,**kw)
        raw,registry,e,a,kw=self.fixture();kw["seed"]+=1
        with self.assertRaises(ValueError):build(raw,registry,e,a,**kw)
    def test_early_refusals(self):
        from unittest.mock import patch
        for case in ("allocation","arm","resource","overlay","missing"):
            raw,registry,e,a,kw=self.fixture()
            if case=="allocation":
                # Transfer one item between groups without changing public sums.
                for gid,delta in (("1:0",1),("1:1",-1)):
                    e["1"][gid]["place_item_units"]+=delta
                    e["1"][gid]["existing_place_item_units"]+=delta
            elif case=="arm":a["C"]=copy.deepcopy(a["A"])
            elif case=="resource":a["B"]["resources"]["cold_total_s"]["planned"]=19
            elif case=="overlay":a["B"]["overlay_fixture"]["fixture_sha256"]=p.sha(b"other")
            else:del e["1"]["1:0"]
            with patch.object(bridge,"metric_object") as probe:
                with self.assertRaises(ValueError):build(raw,registry,e,a,**kw)
                probe.assert_not_called()
    def test_order_reproducibility(self):
        # All-missing metrics avoid additional expensive bootstrap while still
        # exercising full assembly, both anchors and canonical JSON ordering.
        raw,registry,e,a,kw=self.fixture()
        for arm in a.values():
            for s,rows in arm["strata"].items():
                for gid,row in rows.items():
                    row.update({k:0 for k in COUNTS})
                    for k,m in row["metrics"].items():
                        n,_=expected_metric(k,e[s][gid],row,s)
                        m.update(eligible=n,missing=n,numerator=0)
        def reverse(x):
            return {k:reverse(v) for k,v in reversed(list(x.items()))} if isinstance(x,dict) else x
        first=build(raw,registry,e,a,**kw)["object"]
        second=build(raw,reverse(registry),reverse(e),reverse(a),**kw)["object"]
        self.assertEqual(p.canonical(first),p.canonical(second))
    def test_undefined(self):
        raw,registry,e,a,kw=self.fixture()
        # One novel answer only; zero-denominator bootstrap draws must refuse.
        for gid,row in a["A"]["strata"]["5"].items():
            if gid=="5:0":continue
            row.update(answered=0,abstained=1,novel_answers=0,novel_candidates=0)
            for k,m in row["metrics"].items():
                n,_=expected_metric(k,e["5"][gid],row,"5")
                m.update(eligible=n,missing=n,numerator=0)
        r=build(raw,registry,e,a,**kw)
        self.assertIsNone(r["object"]);self.assertEqual(r["reason"],"zero_denominator_replicates")

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--self-test",action="store_true",required=True)
    parser.parse_args()
    return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

if __name__=="__main__":sys.exit(main())

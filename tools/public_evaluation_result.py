"""Public aggregate result validation only; no private evaluation inputs.

Schema 2 separates group, query and candidate denominators. Schema 1 is
retained only as a legacy structural validator, not a formal result.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import sys
import unittest
import subprocess
import tempfile
import itertools
import preregistration_preflight as pre

METRICS={"recall_at_1","recall_at_5","recall_at_20","hit_at_1","hit_at_5","hit_at_20","mrr",
         "false_adoption","appropriate","meaning","place","morphology","unknown_rafsi"}
EXTRA_METRICS={"place_items","appropriate_abstention","appropriate_paraphrase",
               "existing_place","novel_place","existing_place_items","novel_place_items"}
AUXILIARY=("component_retrieval","japanese_english_retrieval","japanese_japanese_retrieval",
           "hard_negative_confusion","antonym_confusion","place_direction_confusion")
FRACTIONAL={"recall_at_1","recall_at_5","recall_at_20","mrr"}
RESOURCES={"cold_total_s","warm_total_s","warm_tokenize_s","warm_embedding_s",
           "warm_search_s","warm_fusion_s","rss_bytes","vram_bytes","index_bytes",
           "model_bytes","index_build_s"}

def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
def count(v,maximum):
    if type(v) is not int or not 0<=v<=maximum:raise ValueError("invalid count")
    return v
def number(v,maximum=None):
    if type(v) not in (int,float) or not math.isfinite(v) or v<0 or (maximum is not None and v>maximum):
        raise ValueError("invalid numeric value")
    return v
def near(a,b):return math.isclose(a,b,rel_tol=1e-9,abs_tol=1e-9)

def retrieval_consistency(metrics):
    """Necessary bounds over the same eligible queries, including missingness.

    MRR is computed on the returned top-20 list. Missing observations can
    contribute at most one per eligible query; no shared observed subset is
    assumed. These bounds do not certify per-query rankings.
    """
    def le(left,right,scale=1):
        a,b=metrics[left],metrics[right]
        if a["eligible"]!=b["eligible"]:
            raise ValueError("retrieval eligible mismatch")
        x=a["numerator"]; y=scale*(b["numerator"]+b["missing"])
        if x>y and not near(x,y):raise ValueError("retrieval metric inconsistency")
    for prefix in ("recall","hit"):
        le(f"{prefix}_at_1",f"{prefix}_at_5")
        le(f"{prefix}_at_5",f"{prefix}_at_20")
    for k in (1,5,20):
        le(f"recall_at_{k}",f"hit_at_{k}")
        le(f"hit_at_{k}","mrr",k)
    le("mrr","hit_at_20")
    h=[metrics[f"hit_at_{k}"] for k in (1,5,20)]; m=metrics["mrr"]
    if all(not x["missing"] for x in [*h,m]):
        a,b,c=(x["numerator"] for x in h)
        lo=a+(b-a)/5+(c-b)/20;hi=a+(b-a)/2+(c-b)/6
        v=m["numerator"]
        if (v<lo and not near(v,lo)) or (v>hi and not near(v,hi)):
            raise ValueError("MRR inconsistent with top-20 hits")

def metric(name,m,groups,completed,seed=None):
    pre.exact(m,{"eligible","missing","numerator","value","interval"})
    n=count(m["eligible"],groups)
    missing=count(m["missing"],n)
    observed=n-missing
    if observed>completed:raise ValueError("metric exceeds completed groups")
    numerator=number(m["numerator"],observed) if name in FRACTIONAL else count(m["numerator"],observed)
    if missing or not n:
        if m["value"] is not None or m["interval"] is not None:raise ValueError("undefined metric must be null")
        return
    value=number(m["value"],1)
    if not near(value,numerator/n):raise ValueError("metric arithmetic mismatch")
    ci=m["interval"]
    pre.exact(ci,{"method","level","lower","upper","replicates","seed"})
    if ci["level"]!=.95:raise ValueError("interval confidence mismatch")
    lo,hi=number(ci["lower"],1),number(ci["upper"],1)
    if lo>hi:raise ValueError("inverted interval")
    if ci["method"]=="wilson":
        if name in FRACTIONAL or ci["replicates"] is not None or ci["seed"] is not None:
            raise ValueError("invalid Wilson interval")
        z=1.959963984540054
        den=1+z*z/n; center=(value+z*z/(2*n))/den
        radius=z*math.sqrt(value*(1-value)/n+z*z/(4*n*n))/den
        if not near(lo,max(0,center-radius)) or not near(hi,min(1,center+radius)):
            raise ValueError("Wilson arithmetic mismatch")
    elif ci["method"]=="group_bootstrap":
        pre.integer(ci["replicates"],10000)
        count(ci["seed"],2**64-1)
        if seed is not None and ci["seed"]!=seed:raise ValueError("bootstrap seed changed")
    else:raise ValueError("unsupported interval method")

def resource(name,r,queries=144):
    pre.exact(r,{"planned","observed","missing","p50","p95","reason"})
    planned=count(r["planned"],10**9)
    observed=count(r["observed"],planned)
    if count(r["missing"],planned)!=planned-observed:raise ValueError("resource accounting mismatch")
    if name=="cold_total_s" and planned<20:raise ValueError("cold plan below 20")
    if name.startswith("warm_") and planned<3*queries:raise ValueError("warm plan below three query passes")
    if not planned or observed!=planned:
        if r["p50"] is not None or r["p95"] is not None or r["reason"] not in {"not_applicable","blocked","failed","not_measured"}:
            raise ValueError("invalid resource missingness")
        if planned and r["reason"]=="not_applicable":raise ValueError("planned resource cannot be N/A")
    else:
        if r["reason"] is not None or number(r["p50"])>number(r["p95"]):
            raise ValueError("invalid resource quantiles")

def validate_legacy(result,manifest,manifest_sha,registered_arms):
    pre.exact(result,{"schema_version","scope","manifest_sha256","test_commitment_sha256","arms"})
    pre.integer(result["schema_version"],1)
    if result["scope"]!="public_aggregate_only" or result["manifest_sha256"]!=manifest_sha or result["test_commitment_sha256"]!=manifest["commitments"]["test_commitment_sha256"]:
        raise ValueError("result commitment mismatch")
    if not isinstance(registered_arms,dict) or not registered_arms or len(registered_arms)>64:
        raise ValueError("invalid registered arms")
    for arm,digest in registered_arms.items():
        if not pre.REFERENCE.fullmatch(arm):raise ValueError("invalid arm ID")
        pre.digest(digest)
    if sha(canonical(registered_arms))!=manifest["commitments"]["model_configuration_sha256"]:
        raise ValueError("arm registry not bound to preregistration")
    pre.exact(result["arms"],set(registered_arms))
    for arm,a in result["arms"].items():
        pre.exact(a,{"configuration_sha256","strata","resources"})
        if a["configuration_sha256"]!=registered_arms[arm]:raise ValueError("arm configuration changed")
        pre.exact(a["strata"],pre.STRATA)
        for s in a["strata"].values():
            pre.exact(s,{"groups","completed","missing","answered","abstained","coverage","metrics"})
            pre.integer(s["groups"],24)
            completed=count(s["completed"],24)
            if count(s["missing"],24)!=24-completed:raise ValueError("group accounting mismatch")
            answered=count(s["answered"],completed)
            if count(s["abstained"],completed)!=completed-answered:raise ValueError("outcome accounting mismatch")
            if not near(number(s["coverage"],1),answered/24):raise ValueError("coverage mismatch")
            pre.exact(s["metrics"],METRICS)
            for name,m in s["metrics"].items():metric(name,m,24,completed,manifest["seed"])
            for name in ("false_adoption","meaning","place","morphology","unknown_rafsi"):
                if s["metrics"][name]["eligible"]-s["metrics"][name]["missing"]>answered:
                    raise ValueError("answer metric exceeds answered groups")
            # Abstentions remain in the denominator of appropriate-answer
            # coverage for answerable groups, but cannot be successes.
            if s["metrics"]["appropriate"]["numerator"]>answered:
                raise ValueError("appropriate successes exceed answered groups")
        pre.exact(a["resources"],RESOURCES)
        for name,r in a["resources"].items():resource(name,r)
    return dict(structure_valid=True,legacy_schema=True,external_anchor_matched=False,arm_count=len(registered_arms),
                test_groups=144,gate_pass=False,freeze_allowed=False,expert_verified=False,
                evidence_verified=False,interval_resampling_verified=False,
                public_release_authorized=False,private_test_accessed=False)

THRESHOLDS={"recall_at_5":(.95,">="),"false_adoption":(.05,"<="),
            "appropriate":(.8,">="),"meaning":(.9,">="),"place":(.95,">="),
            "morphology":(0,"<="),"unknown_rafsi":(0,"<=")}
RETRIEVAL={k for k in METRICS if k.startswith(("recall_","hit_")) or k=="mrr"}
MAX_COUNT=10**7
MAX_PLACE_ITEMS=5

def place_consistency(query,items):
    """Conservative rubric: each observed query has 1..5 fully judged items.

    A query succeeds only if all its items succeed and the query-level
    ordering/role/omission/addition checks succeed. A query may fail despite
    every item succeeding. Partial item adjudication is not representable:
    count only complete query rubrics as observed; otherwise retain missing.
    These are necessary aggregate constraints, not proof of actual allocation.
    """
    q=query["eligible"]; n=items["eligible"]
    if not q<=n<=MAX_PLACE_ITEMS*q:
        raise ValueError("place eligible item count outside 1..5 per query")
    oq=q-query["missing"]; oi=n-items["missing"]
    if not oq<=oi<=MAX_PLACE_ITEMS*oq:
        raise ValueError("place observed item count outside 1..5 per observed query")
    # The unobserved queries also need a feasible allocation of rubric items.
    if not query["missing"]<=items["missing"]<=MAX_PLACE_ITEMS*query["missing"]:
        raise ValueError("place missing item count outside 1..5 per missing query")
    sq=query["numerator"]; si=items["numerator"]
    fq=oq-sq; fi=oi-si
    if sq>si or fi>MAX_PLACE_ITEMS*fq:
        raise ValueError("place query and item success counts inconsistent")
    if items["interval"] is not None and items["interval"]["method"]!="group_bootstrap":
        raise ValueError("place items require group bootstrap")

def appropriate_consistency(metrics,counts,queries):
    """Necessary marginal bounds under the K observation contract.

    A successful appropriate answer needs either a known correct adoption
    or one fully valid novel candidate. Distinct successful novel queries
    require distinct candidates. Each candidate axis bounds the intersection
    from above, not below; no matching across axes is inferred.
    A rubric-eligible success also needs an observed valid place judgment.
    Non-rubric queries can account for the remaining successes. Marginals
    cannot certify the actual allocation, selected candidate, or judgment.
    """
    a=metrics["appropriate"]["numerator"]
    f=metrics["false_adoption"]
    correct=f["eligible"]-f["missing"]-f["numerator"]
    meaning=metrics["meaning"]["numerator"]
    valid=[]
    for k in ("morphology","unknown_rafsi"):
        m=metrics[k];valid.append(m["eligible"]-m["missing"]-m["numerator"])
    novel=min(counts["novel_answers"],meaning,*valid)
    if a>correct+novel:
        raise ValueError("appropriate successes exceed supported adoption/candidate upper bound")
    place=metrics["place"]
    if a>min(queries,metrics["appropriate"]["eligible"])-place["eligible"]+place["numerator"]:
        raise ValueError("appropriate successes exceed rubric-compatible upper bound")


def validate(result,manifest,manifest_sha,registered_arms,eligibility_sha=None):
    if result.get("schema_version")==1:
        raise ValueError("legacy schema cannot represent formal denominators")
    pre.exact(result,{"schema_version","scope","manifest_sha256","test_commitment_sha256",
                      "eligibility","arms","paired_comparisons"})
    pre.integer(result["schema_version"],2)
    if result["scope"]!="public_aggregate_only" or result["manifest_sha256"]!=manifest_sha or result["test_commitment_sha256"]!=manifest["commitments"]["test_commitment_sha256"]:
        raise ValueError("result commitment mismatch")
    if not isinstance(registered_arms,dict) or not 1<=len(registered_arms)<=64:
        raise ValueError("invalid registered arms")
    for arm,d in registered_arms.items():
        if not isinstance(arm,str) or not pre.REFERENCE.fullmatch(arm):raise ValueError("invalid arm")
        pre.digest(d)
    if sha(canonical(registered_arms))!=manifest["commitments"]["model_configuration_sha256"]:
        raise ValueError("arm registry changed")
    pre.exact(result["eligibility"],pre.STRATA)
    pre.digest(eligibility_sha)
    if sha(canonical(result["eligibility"]))!=eligibility_sha:
        raise ValueError("independent eligibility anchor mismatch")
    total_queries=0
    for stratum,e in result["eligibility"].items():
        pre.exact(e,{"groups","queries","gold_queries","answerable_queries","place_evaluation_queries","place_item_units","overlay_fixture_queries",
                     "existing_place_queries","novel_place_queries","existing_place_item_units","novel_place_item_units"})
        pre.integer(e["groups"],24)
        q=count(e["queries"],MAX_COUNT)
        if q<24:raise ValueError("missing concept groups")
        pre.integer(e["gold_queries"],q if int(stratum)<=4 else 0)
        pre.integer(e["answerable_queries"],q if int(stratum)<=5 else 0)
        count(e["place_evaluation_queries"],e["answerable_queries"])
        count(e["place_item_units"],MAX_COUNT)
        if not e["place_evaluation_queries"]<=e["place_item_units"]<=MAX_PLACE_ITEMS*e["place_evaluation_queries"]:
            raise ValueError("invalid place rubric counts")
        for prefix in ("existing","novel"):
            pq=count(e[prefix+"_place_queries"],e["place_evaluation_queries"])
            pi=count(e[prefix+"_place_item_units"],e["place_item_units"])
            if not pq<=pi<=MAX_PLACE_ITEMS*pq:
                raise ValueError("invalid split place rubric")
        if e["existing_place_queries"]+e["novel_place_queries"]!=e["place_evaluation_queries"] or e["existing_place_item_units"]+e["novel_place_item_units"]!=e["place_item_units"]:
            raise ValueError("place split does not reconcile")
        if int(stratum)<=4 and e["novel_place_queries"] or int(stratum)>=5 and e["existing_place_queries"]:
            raise ValueError("place rubric incompatible with stratum")
        count(e["overlay_fixture_queries"],MAX_COUNT)
        total_queries+=q
    pre.exact(result["arms"],set(registered_arms))
    aggregates={}
    for arm,a in result["arms"].items():
        pre.exact(a,{"configuration_sha256","strata","resources","overlay_fixture"})
        if a["configuration_sha256"]!=registered_arms[arm]:raise ValueError("arm configuration changed")
        pre.exact(a["strata"],pre.STRATA)
        sums={k:[0,0,0] for k in METRICS|EXTRA_METRICS}
        missing_groups=0; novel_layer_candidates=0; retrieval_completed_groups=0
        place_by_stratum={}
        for stratum,s in a["strata"].items():
            e=result["eligibility"][stratum]; q=e["queries"]
            pre.exact(s,{"completed_groups","completed_queries","missing_queries","answered","abstained",
                         "existing_adoptions","novel_answers","other_answers","novel_candidates","paraphrase_answers","coverage","metrics"})
            g=count(s["completed_groups"],24)
            c=count(s["completed_queries"],q)
            if c<g or (g==24)!=(c==q):raise ValueError("group completion inconsistent")
            pre.integer(s["missing_queries"],q-c)
            answered=count(s["answered"],c)
            pre.integer(s["abstained"],c-answered)
            existing=count(s["existing_adoptions"],answered)
            novel=count(s["novel_answers"],answered-existing)
            pre.integer(s["other_answers"],answered-existing-novel)
            paraphrases=count(s["paraphrase_answers"],s["other_answers"])
            if stratum!="6" and paraphrases:raise ValueError("stratum6 paraphrase diagnostic only")
            candidates=count(s["novel_candidates"],MAX_COUNT)
            if candidates<novel or bool(candidates)!=bool(novel):raise ValueError("novel answers and candidates inconsistent")
            missing_groups+=24-g
            if int(stratum)<=4:retrieval_completed_groups+=g
            if stratum=="5":novel_layer_candidates=candidates
            if not near(number(s["coverage"],1),answered/q):raise ValueError("coverage mismatch")
            pre.exact(s["metrics"],METRICS|EXTRA_METRICS)
            for name,m in s["metrics"].items():
                if name in RETRIEVAL:
                    expected=e["gold_queries"]; observed_cap=c
                elif name=="appropriate":
                    expected=e["answerable_queries"]; observed_cap=c
                elif name=="false_adoption":
                    expected=existing; observed_cap=existing
                elif name=="place":
                    expected=e["place_evaluation_queries"]; observed_cap=answered
                elif name=="place_items":
                    expected=e["place_item_units"]; observed_cap=min(expected,MAX_PLACE_ITEMS*answered)
                elif name in ("existing_place","novel_place","existing_place_items","novel_place_items"):
                    prefix=name.split("_")[0]
                    cap=existing if prefix=="existing" else novel
                    expected=e[prefix+"_place_item_units" if name.endswith("_items") else prefix+"_place_queries"]
                    observed_cap=min(expected,MAX_PLACE_ITEMS*cap) if name.endswith("_items") else cap
                elif name in ("appropriate_abstention","appropriate_paraphrase"):
                    expected=q if stratum=="6" else 0; observed_cap=c
                else:
                    expected=candidates; observed_cap=candidates
                pre.integer(m["eligible"],expected)
                metric(name,m,expected,observed_cap,manifest["seed"])
                if name=="appropriate" and m["numerator"]>answered:raise ValueError("abstention counted as success")
                if name=="appropriate_abstention" and m["numerator"]>s["abstained"]:raise ValueError("answer counted as appropriate abstention")
                if name=="appropriate_paraphrase" and m["numerator"]>paraphrases:raise ValueError("paraphrase successes exceed paraphrase answers")
                if name=="false_adoption" and int(stratum)>=5 and m["numerator"]!=expected-m["missing"]:
                    raise ValueError("existing adoption without gold must be false")
                if q>24 and m["interval"] is not None and m["interval"]["method"]!="group_bootstrap":
                    raise ValueError("multiple queries require group bootstrap")
                # Candidate counts can contain multiple correlated observations
                # per group even when there is exactly one query per group.
                if name in {"meaning","morphology","unknown_rafsi"} and m["interval"] is not None and m["interval"]["method"]!="group_bootstrap":
                    raise ValueError("candidate metrics require group bootstrap")
                for i,k in enumerate(("eligible","missing","numerator")):sums[name][i]+=m[k]
            for total,suffix in (("place","_place"),("place_items","_place_items")):
                for field in ("eligible","missing","numerator"):
                    if s["metrics"][total][field]!=sum(s["metrics"][prefix+suffix][field] for prefix in ("existing","novel")):
                        raise ValueError("place metric split does not reconcile")
            for prefix in ("","existing_","novel_"):
                place_consistency(s["metrics"][prefix+"place"],s["metrics"][prefix+"place_items"])
            place_by_stratum[stratum]={k:{f:s["metrics"][k][f] for f in ("eligible","missing","numerator","value")}
                                       for k in ("existing_place","novel_place","existing_place_items","novel_place_items")}
            retrieval_consistency(s["metrics"])
            appropriate_consistency(s["metrics"],s,q)
        pooled={k:dict(zip(("eligible","missing","numerator"),v)) for k,v in sums.items()}
        appropriate_consistency(pooled,dict(novel_answers=sum(s["novel_answers"] for s in a["strata"].values())),
                                sum(e["queries"] for e in result["eligibility"].values()))
        overlay_n=sum(e["overlay_fixture_queries"] for e in result["eligibility"].values())
        overlay=a["overlay_fixture"]
        pre.exact(overlay,{"fixture_sha256","eligible","missing","exact_matches","value"})
        pre.digest(overlay["fixture_sha256"])
        pre.integer(overlay["eligible"],overlay_n)
        om=count(overlay["missing"],overlay_n)
        hits=count(overlay["exact_matches"],overlay_n-om)
        if not overlay_n or om:
            if overlay["value"] is not None:raise ValueError("undefined overlay metric")
        elif not near(number(overlay["value"],1),hits/overlay_n):raise ValueError("overlay arithmetic mismatch")
        pre.exact(a["resources"],RESOURCES)
        for name,r in a["resources"].items():resource(name,r,total_queries)
        points={k:(v[2]/v[0] if v[0] and not v[1] else None) for k,v in sums.items()}
        checks={}
        for k,(threshold,op) in THRESHOLDS.items():
            v=points[k]
            checks[k]=None if v is None else (v>=threshold if op==">=" else v<=threshold)
        checks["overlay_exact_match"]=None if overlay["value"] is None else overlay["value"]==1
        resource_missing={k:dict(planned=v["planned"],observed=v["observed"],missing=v["missing"],reason=v["reason"])
                          for k,v in a["resources"].items() if not v["planned"] or v["missing"]}
        provisional={k:dict(value=points[k],threshold=t,operator=op,met=checks[k],certified=False)
                     for k,(t,op) in THRESHOLDS.items()}
        aggregates[arm]=dict(points=points,counts={k:dict(eligible=v[0],missing=v[1],numerator=v[2]) for k,v in sums.items()},
                             missing_groups=missing_groups,all_groups_complete=missing_groups==0,
                             retrieval_completed_groups=retrieval_completed_groups,
                             novel_layer_nonempty=novel_layer_candidates>0,
                             overlay_nonempty=overlay_n>0,
                             place_by_stratum=place_by_stratum,
                             resource_missing=resource_missing,
                             auxiliary_metrics={k:dict(value=None,reason="aggregate_schema_not_implemented",gate_pass=False) for k in AUXILIARY},
                             provisional_point_diagnostics=provisional,
                             formal_point_thresholds_verified=False,
                             overlay_value=overlay["value"],point_thresholds=checks,
                             all_point_thresholds_met=False)
    if len({a["overlay_fixture"]["fixture_sha256"] for a in result["arms"].values()})!=1:
        raise ValueError("overlay fixture changed across arms")
    pairs=result["paired_comparisons"]
    if not isinstance(pairs,list):raise ValueError("paired comparisons must be array")
    expected_pairs=set(itertools.combinations(sorted(registered_arms),2))
    seen=set()
    for p in pairs:
        pre.exact(p,{"left","right","metric","method","seed","replicates","paired_groups","missing_groups","difference","lower","upper"})
        pair=(p["left"],p["right"])
        if pair not in expected_pairs or pair in seen or p["metric"]!="recall_at_5" or p["method"]!="paired_group_bootstrap":
            raise ValueError("invalid paired comparison")
        seen.add(pair);pre.integer(p["seed"],manifest["seed"]);pre.integer(p["replicates"],10000)
        # Existing-word retrieval applies to the first four strata only.
        n=count(p["paired_groups"],min(96,*(aggregates[x]["retrieval_completed_groups"] for x in pair)));pre.integer(p["missing_groups"],96-n)
        left=aggregates[pair[0]]["points"]["recall_at_5"];right=aggregates[pair[1]]["points"]["recall_at_5"]
        if n!=96 or left is None or right is None:
            if any(p[k] is not None for k in ("difference","lower","upper")):raise ValueError("incomplete paired estimate")
        else:
            vals=[p[k] for k in ("difference","lower","upper")]
            if not all(type(v) in (int,float) and math.isfinite(v) and -1<=v<=1 for v in vals):
                raise ValueError("invalid paired interval")
            if not near(vals[0],left-right) or vals[1]>vals[2]:raise ValueError("paired difference mismatch")
    if seen!=expected_pairs:raise ValueError("missing registered arm pair")
    return dict(structure_valid=True,schema_version=2,test_groups=144,total_queries=total_queries,
                eligibility_anchor_matched=True,eligibility_independent_custody_verified=False,
                meaning_place_aggregation_certified=False,
                appropriate_answer_joint_evidence_verified=False,
                arm_count=len(registered_arms),aggregates=aggregates,gate_pass=False,freeze_allowed=False,
                expert_verified=False,evidence_verified=False,interval_resampling_verified=False,
                paired_resampling_verified=False,public_release_authorized=False,private_test_accessed=False)

def read_public(path,name):
    p=Path(path)
    if p.name!=name or not p.is_file() or p.stat().st_size>2*1024**2:
        raise ValueError("invalid public input")
    with p.open("rb") as f:raw=f.read(2*1024**2+1)
    if len(raw)>2*1024**2:raise ValueError("public input exceeds bound")
    return raw,json.loads(raw.decode("utf8"),object_pairs_hook=pre.unique,parse_constant=pre.no_constant)

def run(a):
    raw,m=read_public(a.manifest,"preregistration-manifest.json")
    contract=sha((pre.ROOT/"docs/EVALUATION_PROTOCOL.md").read_bytes())
    pre.validate(m,contract)
    pre.verify_anchor(raw,m,a.expected_sha256,a.development_sha256,a.exposure_sha256)
    _,arms=read_public(a.arms,"registered-arms.json")
    result_raw,result=read_public(a.result,"public-evaluation-result.json")
    return validate(result,m,sha(raw),arms,a.eligibility_sha256)|{"result_sha256":sha(result_raw),"external_anchor_matched":True}

class Tests(unittest.TestCase):
    def fixture(self):
        m=pre.Tests().fixture(); arms={"L":sha(b"lexical"),"B8":sha(b"embedding")}
        m["commitments"]["model_configuration_sha256"]=sha(canonical(arms))
        h=sha(canonical(m))
        def missing_metric():return dict(eligible=24,missing=24,numerator=0,value=None,interval=None)
        def stratum():return dict(groups=24,completed=0,missing=24,answered=0,abstained=0,coverage=0,
                                  metrics={k:missing_metric() for k in METRICS})
        def resource_fixture(k):
            n=20 if k=="cold_total_s" else 432 if k.startswith("warm_") else 1
            return dict(planned=n,observed=0,missing=n,p50=None,p95=None,reason="blocked")
        r=dict(schema_version=1,scope="public_aggregate_only",manifest_sha256=h,
               test_commitment_sha256=m["commitments"]["test_commitment_sha256"],
               arms={k:dict(configuration_sha256=v,strata={s:stratum() for s in pre.STRATA},
                            resources={x:resource_fixture(x) for x in RESOURCES}) for k,v in arms.items()})
        return r,m,h,arms
    def test_valid_missing(self):
        self.assertFalse(validate_legacy(*self.fixture())["gate_pass"])
    def test_identity(self):
        for field in ("manifest_sha256","test_commitment_sha256"):
            r,m,h,a=self.fixture();r[field]="bad"
            with self.assertRaises(ValueError):validate_legacy(r,m,h,a)
        r,m,h,a=self.fixture();del r["arms"]["L"]
        with self.assertRaises(ValueError):validate_legacy(r,m,h,a)
        r,m,h,a=self.fixture();a["L"]=sha(b"changed")
        with self.assertRaises(ValueError):validate_legacy(r,m,h,a)
    def test_counts(self):
        for field,v in (("groups",23),("missing",23),("coverage",1),("answered",1)):
            r,m,h,a=self.fixture();r["arms"]["L"]["strata"]["1"][field]=v
            with self.assertRaises(ValueError):validate_legacy(r,m,h,a)
        r,m,h,a=self.fixture();r["arms"]["L"]["strata"]["1"]["metrics"]["mrr"]["value"]=0
        with self.assertRaises(ValueError):validate_legacy(r,m,h,a)
    def test_interval(self):
        m=dict(eligible=24,missing=0,numerator=12,value=.5,
               interval=dict(method="group_bootstrap",level=.95,lower=.2,upper=.8,replicates=10000,seed=42))
        metric("mrr",m,24,24)
        m["interval"]["upper"]=.4
        metric("mrr",m,24,24) # percentile bootstrap need not contain point estimate
        m["interval"]["upper"]=.1
        with self.assertRaises(ValueError):metric("mrr",m,24,24)
    def test_resources_and_private(self):
        r,m,h,a=self.fixture();r["arms"]["L"]["resources"]["cold_total_s"]["p95"]=1
        with self.assertRaises(ValueError):validate_legacy(r,m,h,a)

    def test_abstention_in_appropriate_denominator(self):
        r,m,h,a=self.fixture()
        s=r["arms"]["L"]["strata"]["1"]
        s.update(completed=24,missing=0,answered=0,abstained=24,coverage=0)
        s["metrics"]["appropriate"]=dict(eligible=24,missing=0,numerator=0,value=0,
            interval=dict(method="group_bootstrap",level=.95,lower=0,upper=0,replicates=10000,seed=m["seed"]))
        self.assertFalse(validate_legacy(r,m,h,a)["gate_pass"])
        s["metrics"]["appropriate"]["interval"]["seed"]=(m["seed"]+1)%2**64
        with self.assertRaises(ValueError):validate_legacy(r,m,h,a)
        s["metrics"]["appropriate"].update(numerator=1,value=1/24,interval=dict(method="group_bootstrap",level=.95,lower=0,upper=.5,replicates=10000,seed=m["seed"]))
        with self.assertRaises(ValueError):validate_legacy(r,m,h,a)
        r,m,h,a=self.fixture();r["arms"]["L"]["strata"]["1"]["query"]="private"
        with self.assertRaises(ValueError):validate_legacy(r,m,h,a)

    def fixture_v2(self):
        r,m,h,a=self.fixture()
        r["schema_version"]=2
        r["eligibility"]={s:dict(groups=24,queries=30,gold_queries=30 if int(s)<=4 else 0,
                                 answerable_queries=30 if int(s)<=5 else 0,
                                 place_evaluation_queries=20 if int(s)<=5 else 0,
                                 place_item_units=40 if int(s)<=5 else 0,
                                 existing_place_queries=20 if int(s)<=4 else 0,
                                 novel_place_queries=20 if s=="5" else 0,
                                 existing_place_item_units=40 if int(s)<=4 else 0,
                                 novel_place_item_units=40 if s=="5" else 0,
                                 overlay_fixture_queries=1) for s in pre.STRATA}
        for arm in r["arms"].values():
            arm["overlay_fixture"]=dict(fixture_sha256=sha(b"synthetic overlay"),eligible=6,missing=6,exact_matches=0,value=None)
            for s,e in r["eligibility"].items():
                def missing(n):return dict(eligible=n,missing=n,numerator=0,value=None,interval=None)
                arm["strata"][s]=dict(completed_groups=0,completed_queries=0,missing_queries=30,
                    answered=0,abstained=0,existing_adoptions=0,novel_answers=0,other_answers=0,novel_candidates=0,paraphrase_answers=0,coverage=0,
                    metrics={k:missing(e["gold_queries"] if k in RETRIEVAL else e["answerable_queries"]
                                       if k=="appropriate" else e["place_evaluation_queries"] if k=="place"
                                       else e["place_item_units"] if k=="place_items"
                                       else e[k+"_queries"] if k in ("existing_place","novel_place")
                                       else e[k.replace("_items","_item_units")] if k in ("existing_place_items","novel_place_items")
                                       else 30 if k in ("appropriate_abstention","appropriate_paraphrase") and s=="6"
                                       else 0) for k in METRICS|EXTRA_METRICS})
            for k,v in arm["resources"].items():
                if k.startswith("warm_"):v.update(planned=540,missing=540)
        r["paired_comparisons"]=[dict(left="B8",right="L",metric="recall_at_5",method="paired_group_bootstrap",
                                     seed=m["seed"],replicates=10000,paired_groups=0,missing_groups=96,
                                     difference=None,lower=None,upper=None)]
        return r,m,h,a,sha(canonical(r["eligibility"]))

    def test_v2_denominators(self):
        r,m,h,a,eh=self.fixture_v2()
        self.assertEqual(validate(r,m,h,a,eh)["total_queries"],180)
        for field,value in (("gold_queries",0),("answerable_queries",0),("groups",23)):
            r,m,h,a,eh=self.fixture_v2();r["eligibility"]["1"][field]=value
            with self.assertRaises(ValueError):validate(r,m,h,a,sha(canonical(r["eligibility"])))
        r,m,h,a,eh=self.fixture_v2();r["arms"]["L"]["strata"]["1"]["metrics"]["recall_at_5"]["eligible"]=24
        with self.assertRaises(ValueError):validate(r,m,h,a,eh)

    def test_retrieval_consistency(self):
        r,m,h,a,eh=self.fixture_v2()
        s=r["arms"]["L"]["strata"]["1"]
        s.update(completed_groups=24,completed_queries=30,missing_queries=0,abstained=30)
        ci=dict(method="group_bootstrap",level=.95,lower=0,upper=1,replicates=10000,seed=m["seed"])
        for k in RETRIEVAL:
            s["metrics"][k].update(missing=0,numerator=30,value=1,interval=ci)
        self.assertFalse(validate(r,m,h,a,eh)["gate_pass"])
        for k in (1,5,20):s["metrics"][f"hit_at_{k}"].update(numerator=0,value=0)
        with self.assertRaises(ValueError):validate(r,m,h,a,eh)
        # Missing hit observations could account for the difference; do not
        # assume an identical observed subset.
        for k in (1,5,20):s["metrics"][f"hit_at_{k}"].update(missing=30,numerator=0,value=None,interval=None)
        self.assertFalse(validate(r,m,h,a,eh)["gate_pass"])
        for k in (1,5,20):s["metrics"][f"hit_at_{k}"].update(missing=0,numerator=30,value=1,interval=ci)
        s["metrics"]["mrr"].update(numerator=0,value=0)
        with self.assertRaises(ValueError):validate(r,m,h,a,eh)

    def test_v2_abstain_and_candidates(self):
        r,m,h,a,eh=self.fixture_v2()
        s=r["arms"]["L"]["strata"]["5"]
        s.update(completed_groups=24,completed_queries=30,missing_queries=0,abstained=30)
        s["metrics"]["appropriate"].update(missing=0,value=0,
            interval=dict(method="group_bootstrap",level=.95,lower=0,upper=0,replicates=10000,seed=m["seed"]))
        v=validate(r,m,h,a,eh)
        self.assertFalse(v["gate_pass"])
        self.assertIsNone(v["aggregates"]["L"]["points"]["morphology"])
        s["metrics"]["appropriate"]["eligible"]=0
        with self.assertRaises(ValueError):validate(r,m,h,a,eh)
        r,m,h,a,eh=self.fixture_v2()
        r["arms"]["L"]["strata"]["5"]["novel_candidates"]=40
        with self.assertRaises(ValueError):validate(r,m,h,a,eh)

    def test_v2_cli(self):
        r,m,h,a,eh=self.fixture_v2()
        m["commitments"]["evaluation_contract_sha256"]=sha((pre.ROOT/"docs/EVALUATION_PROTOCOL.md").read_bytes())
        raw=canonical(m);h=sha(raw);r["manifest_sha256"]=h
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            manifest=p/"preregistration-manifest.json";manifest.write_bytes(raw)
            arms=p/"registered-arms.json";arms.write_bytes(canonical(a))
            result=p/"public-evaluation-result.json";result.write_bytes(canonical(r))
            cmd=[sys.executable,"-B","-S",str(Path(__file__).resolve()),
                 "--manifest",str(manifest),"--arms",str(arms),"--result",str(result),
                 "--expected-sha256",h,"--development-sha256",m["commitments"]["development_commitment_sha256"],
                 "--exposure-sha256",m["evidence"]["development_exposure_audit"]["sha256"],"--eligibility-sha256",eh]
            p1=subprocess.run(cmd,capture_output=True,timeout=20)
            self.assertEqual(p1.returncode,0,p1.stdout)
            self.assertFalse(json.loads(p1.stdout)["gate_pass"])
            bad=cmd.copy();bad[bad.index("--expected-sha256")+1]="a"*64
            self.assertEqual(subprocess.run(bad,capture_output=True,timeout=20).returncode,1)
            bad=cmd.copy();bad[bad.index("--eligibility-sha256")+1]="b"*64
            self.assertEqual(subprocess.run(bad,capture_output=True,timeout=20).returncode,1)
            self.assertEqual(subprocess.run(cmd[:-2],capture_output=True,timeout=20).returncode,1)
            r["paired_comparisons"][0]["seed"]+=1
            result.write_bytes(canonical(r))
            self.assertEqual(subprocess.run(cmd,capture_output=True,timeout=20).returncode,1)
            r["paired_comparisons"][0]["seed"]-=1
            # Reproduce the independent P1 counterexample through the real CLI
            # without modifying the externally pinned eligibility declaration.
            for stratum,prefix in (("1","existing_"),("5","novel_")):
                import copy
                bad_result=copy.deepcopy(r)
                s=bad_result["arms"]["L"]["strata"][stratum]
                s.update(completed_groups=1,completed_queries=1,missing_queries=29,
                         answered=1,abstained=0,coverage=1/30)
                if prefix=="existing_":
                    s["existing_adoptions"]=1
                    s["metrics"]["false_adoption"].update(eligible=1,missing=1)
                else:
                    s.update(novel_answers=1,novel_candidates=1)
                    for k in ("meaning","morphology","unknown_rafsi"):
                        s["metrics"][k].update(eligible=1,missing=1)
                for pfx in ("",prefix):
                    s["metrics"][pfx+"place_items"].update(missing=0,numerator=40,value=1,
                        interval=dict(method="group_bootstrap",level=.95,lower=1,upper=1,
                                      replicates=10000,seed=m["seed"]))
                result.write_bytes(canonical(bad_result))
                p2=subprocess.run(cmd,capture_output=True,timeout=20)
                self.assertEqual(p2.returncode,1)
                self.assertFalse(json.loads(p2.stdout)["structure_valid"])
            result.write_bytes(canonical(r))
            self.assertEqual(subprocess.run(cmd,capture_output=True,timeout=20).returncode,0)
            r["query"]="synthetic prohibited field"
            result.write_bytes(canonical(r))
            self.assertEqual(subprocess.run(cmd,capture_output=True,timeout=20).returncode,1)

    def test_v2_final_diagnostics(self):
        r,m,h,a,eh=self.fixture_v2()
        d=validate(r,m,h,a,eh)["aggregates"]["L"]
        self.assertFalse(d["novel_layer_nonempty"])
        self.assertTrue(d["overlay_nonempty"])
        self.assertEqual(d["missing_groups"],144)
        self.assertIsNone(d["auxiliary_metrics"]["component_retrieval"]["value"])
        self.assertEqual(d["resource_missing"]["cold_total_s"]["missing"],20)
        self.assertEqual(d["place_by_stratum"]["1"]["existing_place"]["eligible"],20)
        self.assertEqual(d["place_by_stratum"]["5"]["novel_place_items"]["eligible"],40)
        self.assertFalse(validate_legacy(*self.fixture())["external_anchor_matched"])
        r["paired_comparisons"][0].update(paired_groups=1,missing_groups=95)
        with self.assertRaises(ValueError):validate(r,m,h,a,eh)

    def test_v2_split_and_paraphrase(self):
        r,m,h,a,eh=self.fixture_v2()
        s=r["arms"]["L"]["strata"]["6"]
        s.update(completed_groups=24,completed_queries=30,missing_queries=0,
                 answered=10,abstained=20,other_answers=10,paraphrase_answers=10,coverage=1/3)
        for k,n in (("appropriate_abstention",20),("appropriate_paraphrase",10)):
            s["metrics"][k].update(missing=0,numerator=n,value=n/30,
                interval=dict(method="group_bootstrap",level=.95,lower=0,upper=1,replicates=10000,seed=m["seed"]))
        d=validate(r,m,h,a,eh)["aggregates"]["L"]
        self.assertEqual(d["points"]["appropriate_paraphrase"],1/3)
        self.assertEqual(d["points"]["appropriate_abstention"],2/3)
        s["paraphrase_answers"]=9
        with self.assertRaises(ValueError):validate(r,m,h,a,eh)
        r,m,h,a,eh=self.fixture_v2()
        r["eligibility"]["1"]["existing_place_queries"]=19
        with self.assertRaises(ValueError):validate(r,m,h,a,sha(canonical(r["eligibility"])))

    def test_place_item_p1(self):
        for stratum,prefix in (("1","existing_"),("5","novel_")):
            r,m,h,a,eh=self.fixture_v2()
            s=r["arms"]["L"]["strata"][stratum]
            s.update(completed_groups=24,completed_queries=30,missing_queries=0,
                     answered=1,abstained=29,coverage=1/30)
            if prefix=="existing_":
                s["existing_adoptions"]=1
                s["metrics"]["false_adoption"].update(eligible=1,missing=1)
            else:
                s.update(novel_answers=1,novel_candidates=1)
                for k in ("meaning","morphology","unknown_rafsi"):
                    s["metrics"][k].update(eligible=1,missing=1)
            for p in ("",prefix):
                s["metrics"][p+"place"].update(missing=19,numerator=1)
                s["metrics"][p+"place_items"].update(missing=38,numerator=2)
            self.assertFalse(validate(r,m,h,a,eh)["gate_pass"])
            for missing,success in ((0,40),(34,6),(40,0),(38,0),(38,1)):
                for p in ("",prefix):
                    s["metrics"][p+"place_items"].update(missing=missing,numerator=success,
                        value=1 if missing==0 else None,
                        interval=dict(method="group_bootstrap",level=.95,lower=1,upper=1,
                                      replicates=10000,seed=m["seed"]) if missing==0 else None)
                with self.assertRaises(ValueError):validate(r,m,h,a,eh)

    def test_place_item_bounds(self):
        def metric_fixture(n,missing,success):
            return dict(eligible=n,missing=missing,numerator=success,interval=None)
        for q,i in ((metric_fixture(1,0,1),metric_fixture(5,0,5)),
                    (metric_fixture(2,0,1),metric_fixture(4,0,3)),
                    (metric_fixture(2,1,0),metric_fixture(4,2,1))):
            place_consistency(q,i)
        for q,i in ((metric_fixture(1,0,1),metric_fixture(6,0,6)),
                    (metric_fixture(2,1,1),metric_fixture(4,0,4)),
                    (metric_fixture(2,0,2),metric_fixture(4,0,1)),
                    (metric_fixture(2,1,1),metric_fixture(4,4,0))):
            with self.assertRaises(ValueError):place_consistency(q,i)
        # Query-level ordering/addition can fail even with all items valid.
        place_consistency(metric_fixture(2,0,0),metric_fixture(4,0,4))
        q=metric_fixture(2,0,2);i=metric_fixture(4,0,4)
        i["interval"]={"method":"wilson"}
        with self.assertRaises(ValueError):place_consistency(q,i)
        r,m,h,a,eh=self.fixture_v2()
        r["eligibility"]["1"].update(place_item_units=101,existing_place_item_units=101)
        with self.assertRaises(ValueError):validate(r,m,h,a,sha(canonical(r["eligibility"])))

    def test_correlated_candidates_no_wilson(self):
        r,m,h,a,eh=self.fixture_v2()
        e=r["eligibility"]["5"]
        e.update(queries=24,answerable_queries=24)
        for arm in r["arms"].values():
            s=arm["strata"]["5"]
            s.update(missing_queries=24)
            s["metrics"]["appropriate"].update(eligible=24,missing=24)
        s=r["arms"]["L"]["strata"]["5"]
        s.update(completed_groups=24,completed_queries=24,missing_queries=0,
                 answered=1,abstained=23,novel_answers=1,novel_candidates=2,coverage=1/24)
        for k in ("meaning","morphology","unknown_rafsi"):
            s["metrics"][k].update(eligible=2,missing=2)
        eh=sha(canonical(r["eligibility"]))
        self.assertFalse(validate(r,m,h,a,eh)["gate_pass"])
        for k in ("meaning","morphology","unknown_rafsi"):
            x=s["metrics"][k]
            x.update(missing=0,numerator=0,value=0,
                interval=dict(method="wilson",level=.95,lower=0,upper=1.959963984540054**2/(2+1.959963984540054**2),replicates=None,seed=None))
            with self.assertRaises(ValueError):validate(r,m,h,a,eh)
            x["interval"]=dict(method="group_bootstrap",level=.95,lower=0,upper=0,replicates=10000,seed=m["seed"])
            self.assertFalse(validate(r,m,h,a,eh)["gate_pass"])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--self-test",action="store_true")
    for name in ("manifest","arms","result","expected-sha256","development-sha256","exposure-sha256","eligibility-sha256"):
        p.add_argument("--"+name)
    a=p.parse_args()
    if a.self_test:return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1
    try:print(json.dumps(run(a),sort_keys=True))
    except (ValueError,OSError,TypeError,KeyError,OverflowError):
        print(json.dumps(dict(structure_valid=False,gate_pass=False,freeze_allowed=False)))
        return 1
    return 0

if __name__=="__main__":sys.exit(main())

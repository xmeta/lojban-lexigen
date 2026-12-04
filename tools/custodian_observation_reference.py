"""Numeric-only, private custodian observation adapter to the J builder.

No text, gold identities, or file input. The private query contract and
observations must stay with the custodian. Derived groups are not public.
"""
import argparse
import copy
import math
import sys
import unittest
import custodian_result_builder as b
import public_evaluation_result as p
import preregistration_preflight as pre

CONTRACT={"gold_count","place_items","overlay_fixture_queries"}
OBS={"outcome","retrieval","appropriate","false_adoption","candidates","place",
     "appropriate_abstention","appropriate_paraphrase"}
CAND={"meaning","morphology","unknown_rafsi"}
OUTCOMES={None,"abstain","existing","novel","other","paraphrase"}

def binary(v):
    if v is not None and (type(v) is not int or v not in (0,1)):
        raise ValueError("expected binary observation or null")
    return v

def retrieval(gold,r):
    p.count(gold,p.MAX_COUNT)
    if r is None:return {k:None for k in p.RETRIEVAL}
    if not gold:raise ValueError("retrieval gold unavailable")
    pre.exact(r,{"hits_1","hits_5","hits_20","first_rank"})
    a,c,d=[p.count(r["hits_"+str(k)],min(k,gold)) for k in (1,5,20)]
    rank=r["first_rank"]
    if not a<=c<=d or c-a>4 or d-c>15:raise ValueError("impossible rank counts")
    if rank is not None:
        p.count(rank,20)
        if not rank:raise ValueError("invalid first rank")
    for k,h in ((1,a),(5,c),(20,d)):
        if bool(h)!=(rank is not None and rank<=k):raise ValueError("first rank inconsistent")
        if h and h>k-rank+1:raise ValueError("impossible hits after first rank")
    result={"mrr":0 if rank is None else 1/rank}
    for k,h in ((1,a),(5,c),(20,d)):
        result["recall_at_"+str(k)]=h/gold
        result["hit_at_"+str(k)]=int(h>0)
    return result

def query_stats(s,e,o):
    pre.exact(e,CONTRACT);pre.exact(o,OBS)
    gold=p.count(e["gold_count"],p.MAX_COUNT)
    if bool(gold)!=(int(s)<=4):raise ValueError("gold count stratum mismatch")
    items=p.count(e["place_items"],5)
    if s=="6" and items:raise ValueError("hold query has place rubric")
    # Local adapter convention: a query can contribute at most one overlay
    # fixture query. Protocol r1 L13 requires separate overlay evaluation;
    # it does not prescribe a query-to-fixture cardinality.
    overlay=p.count(e["overlay_fixture_queries"],1)
    existing=int(int(s)<=4);novel=int(s=="5")
    eligibility=dict(queries=1,gold_queries=int(bool(gold)),answerable_queries=int(s!="6"),
        place_evaluation_queries=int(bool(items)),place_item_units=items,
        existing_place_queries=existing*int(bool(items)),novel_place_queries=novel*int(bool(items)),
        existing_place_item_units=existing*items,novel_place_item_units=novel*items,
        overlay_fixture_queries=overlay)
    outcome=o["outcome"]
    if outcome not in OUTCOMES:raise ValueError("unknown outcome")
    if outcome=="paraphrase" and s!="6":raise ValueError("paraphrase outside hold layer")
    cs=o["candidates"]
    if not isinstance(cs,list) or bool(cs)!=(outcome=="novel"):raise ValueError("candidate/outcome mismatch")
    p.count(len(cs),p.MAX_COUNT)
    counts=dict(completed_queries=int(outcome is not None),answered=int(outcome not in (None,"abstain")),
        abstained=int(outcome=="abstain"),existing_adoptions=int(outcome=="existing"),
        novel_answers=int(outcome=="novel"),other_answers=int(outcome in ("other","paraphrase")),
        novel_candidates=len(cs),paraphrase_answers=int(outcome=="paraphrase"))
    metrics={}
    def stat(k,values):
        metrics[k]=dict(eligible=len(values),missing=sum(v is None for v in values),
            numerator=math.fsum(v for v in values if v is not None) if k in p.FRACTIONAL else sum(v for v in values if v is not None))
    if o["retrieval"] is not None and outcome is None:raise ValueError("retrieval on missing execution")
    rs=retrieval(gold,o["retrieval"])
    for k,v in rs.items():stat(k,[v] if gold else [])
    for k,eligible,allowed in (
        ("appropriate",s!="6",counts["answered"]),
        ("false_adoption",outcome=="existing",1),
        ("appropriate_abstention",s=="6",counts["abstained"]),
        ("appropriate_paraphrase",s=="6",counts["paraphrase_answers"])):
        v=binary(o[k])
        if not eligible or outcome is None:
            if v is not None:raise ValueError("judgment outside observed eligibility")
        elif v is not None and v>allowed:raise ValueError("judgment contradicts outcome")
        if k=="false_adoption" and int(s)>=5 and eligible and v not in (None,1):
            raise ValueError("existing adoption without gold")
        stat(k,[v] if eligible else [])
    for row in cs:
        pre.exact(row,CAND)
        for k in CAND:binary(row[k])
    for k in CAND:stat(k,[row[k] for row in cs])
    place=o["place"]; qv=None; iv=[None]*items
    if place is not None:
        if not items or outcome!=("existing" if existing else "novel"):
            raise ValueError("place judgment outside eligible answer")
        pre.exact(place,{"query_valid","items"})
        qv=binary(place["query_valid"])
        if not isinstance(place["items"],list) or len(place["items"])!=items:
            raise ValueError("place item count mismatch")
        iv=[binary(v) for v in place["items"]]
        if qv is None or any(v is None for v in iv):
            # J schema only supports complete query rubrics.
            qv=None;iv=[None]*items
        elif qv and not all(iv):raise ValueError("valid query with invalid item")
    # Positive appropriate-answer judgments must have compatible supporting
    # observations. These are necessary conditions, not authentication of
    # the selected candidate or expert adjudication. Other answer types have
    # no supporting correctness observation in this schema; fail closed.
    if o["appropriate"]==1:
        if outcome=="existing":
            if o["false_adoption"]!=0:raise ValueError("appropriate existing answer lacks known correct adoption")
        elif outcome=="novel":
            if not any(row["meaning"]==1 and row["morphology"]==0 and row["unknown_rafsi"]==0 for row in cs):
                raise ValueError("appropriate novel answer lacks a fully valid candidate")
        else:
            raise ValueError("appropriate answer lacks supported answer type")
        if items and qv!=1:
            raise ValueError("appropriate answer lacks complete valid place rubric")
    for prefix,eligible in (("",bool(items)),("existing_",bool(items and existing)),("novel_",bool(items and novel))):
        stat(prefix+"place",[qv] if eligible else [])
        stat(prefix+"place_items",iv if eligible else [])
    a=dict(counts,metrics=metrics)
    b.eligibility_group(eligibility,s);b.group_check(eligibility,a,s)
    return eligibility,a

def adapt(contract,observations,registered_arms,resources,overlays,*,
          query_contract_sha256,registry_sha256):
    """contract: stratum -> group -> opaque query -> fixed numeric contract.

    observations: arm -> same stratum/group/query universe -> numeric record.
    None outcome means no execution; abstain is an observed outcome. Candidate
    denominator is the actual emitted candidate count, not fixed across arms.
    Morphology/unknown_rafsi are violation indicators (1 means error).
    Both SHA-256 anchors must be independently retained before observation.
    registry_sha256 must equal the preregistered model_configuration_sha256;
    J builder subsequently checks that binding against the manifest.
    Private query contract hash is never returned. Overlay membership is 0/1
    per query in this adapter, separate from the declared overlay observations.
    MRR is top-20 restricted (J retrieval_consistency); first_rank None is no
    hit in top 20. Protocol r1 L36 does not explicitly name an MRR cutoff.
    """
    pre.exact(contract,pre.STRATA)
    if not isinstance(registered_arms,dict) or not 1<=len(registered_arms)<=64:raise ValueError("invalid registry")
    for arm,d in registered_arms.items():
        if not isinstance(arm,str) or not pre.REFERENCE.fullmatch(arm):raise ValueError("invalid arm")
        pre.digest(d)
    pre.digest(query_contract_sha256);pre.digest(registry_sha256)
    if p.sha(p.canonical(contract))!=query_contract_sha256:
        raise ValueError("private query contract anchor mismatch")
    if p.sha(p.canonical(registered_arms))!=registry_sha256:
        raise ValueError("registry anchor mismatch")
    for x in (observations,resources,overlays):pre.exact(x,set(registered_arms))
    gids=set();qids=set()
    es={}; arms={k:dict(strata={},resources=copy.deepcopy(resources[k]),overlay_fixture=copy.deepcopy(overlays[k])) for k in sorted(registered_arms)}
    for arm in arms:pre.exact(observations[arm],pre.STRATA)
    for s in sorted(pre.STRATA):
        groups=contract[s]
        if not isinstance(groups,dict) or len(groups)!=24:raise ValueError("expected 24 groups")
        es[s]={}
        for arm in arms:
            pre.exact(observations[arm][s],set(groups));arms[arm]["strata"][s]={}
        for gid,queries in sorted(groups.items()):
            if not isinstance(gid,str) or not gid.strip() or len(gid)>256 or gid in gids:raise ValueError("invalid group ID")
            gids.add(gid)
            if not isinstance(queries,dict) or not queries:raise ValueError("empty query group")
            for qid in queries:
                if not isinstance(qid,str) or not qid.strip() or len(qid)>256 or qid in qids:raise ValueError("invalid query ID")
                qids.add(qid)
            for arm in arms:
                obs=observations[arm][s][gid];pre.exact(obs,set(queries))
                rows=[query_stats(s,queries[qid],obs[qid]) for qid in sorted(queries)]
                e={k:sum(x[0][k] for x in rows) for k in b.ELIGIBILITY}
                a={k:sum(x[1][k] for x in rows) for k in b.COUNTS}
                a["metrics"]={k:{f:(math.fsum(x[1]["metrics"][k][f] for x in rows) if k in p.FRACTIONAL and f=="numerator" else sum(x[1]["metrics"][k][f] for x in rows)) for f in b.STAT} for k in b.METRICS}
                b.eligibility_group(e,s);b.group_check(e,a,s)
                es[s][gid]=e;arms[arm]["strata"][s][gid]=a
    return dict(eligibility=es,arms=arms,auxiliary_metrics={k:dict(value=None,reason="not_implemented") for k in p.AUXILIARY},
                mrr_cutoff=20,formal_gate_pass=False)

class Tests(unittest.TestCase):
    def anchors(self,c,reg):
        return dict(query_contract_sha256=p.sha(p.canonical(c)),registry_sha256=p.sha(p.canonical(reg)))
    def fixture(self):
        raw,registry,e,a,kw=b.Tests().fixture()
        contract={};obs={arm:{} for arm in registry}
        for s,groups in e.items():
            contract[s]={}
            for arm in registry:obs[arm][s]={}
            for gid,x in groups.items():
                qid="q:"+gid
                contract[s][gid]={qid:dict(gold_count=x["gold_queries"],place_items=x["place_item_units"],overlay_fixture_queries=0)}
                for arm in registry:
                    existing=int(s)<=4;novel=s=="5";hits=int(arm=="A")
                    row=dict(outcome="existing" if existing else "novel" if novel else "abstain",
                        retrieval=dict(hits_1=hits,hits_5=hits,hits_20=hits,first_rank=1 if hits else None) if existing else None,
                        appropriate=1 if s!="6" else None,false_adoption=0 if existing else None,
                        candidates=[dict(meaning=1,morphology=0,unknown_rafsi=0)] if novel else [],
                        place=dict(query_valid=1,items=[1,1]) if s!="6" else None,
                        appropriate_abstention=1 if s=="6" else None,appropriate_paraphrase=0 if s=="6" else None)
                    obs[arm][s][gid]={qid:row}
        return raw,registry,contract,obs,{k:v["resources"] for k,v in a.items()},{k:v["overlay_fixture"] for k,v in a.items()},kw
    def test_builder(self):
        raw,reg,c,o,res,ov,kw=self.fixture()
        v=adapt(c,o,reg,res,ov,**self.anchors(c,reg))
        result=b.build(raw,reg,v["eligibility"],v["arms"],**kw)
        self.assertFalse(result["gate_pass"])
        self.assertEqual(result["object"]["paired_comparisons"][0]["difference"],1)
        self.assertNotIn(b'"q:1:0"',p.canonical(result))
    def test_retrieval(self):
        r=retrieval(4,dict(hits_1=0,hits_5=2,hits_20=3,first_rank=2))
        self.assertEqual((r["recall_at_5"],r["hit_at_1"],r["mrr"]),(.5,0,.5))
        with self.assertRaises(ValueError):retrieval(4,dict(hits_1=1,hits_5=2,hits_20=3,first_rank=2))
        with self.assertRaises(ValueError):retrieval(4,dict(hits_1=0,hits_5=2,hits_20=3,first_rank=5))
    def test_missing(self):
        _,reg,c,o,res,ov,_=self.fixture()
        row=o["A"]["5"]["5:0"]["q:5:0"]
        row["candidates"][0]["meaning"]=None
        row["place"]["items"][0]=None
        row["appropriate"]=None
        v=adapt(c,o,reg,res,ov,**self.anchors(c,reg))["arms"]["A"]["strata"]["5"]["5:0"]["metrics"]
        self.assertEqual(v["meaning"],dict(eligible=1,missing=1,numerator=0))
        self.assertEqual(v["place_items"],dict(eligible=2,missing=2,numerator=0))
        self.assertEqual(v["appropriate"],dict(eligible=1,missing=1,numerator=0))
    def test_appropriate_support(self):
        _,reg,c,o,res,ov,_=self.fixture()
        e=c["1"]["1:0"]["q:1:0"]
        existing=o["A"]["1"]["1:0"]["q:1:0"]
        for changes in (dict(false_adoption=1),dict(false_adoption=None),
                        dict(place=None),dict(place=dict(query_valid=0,items=[1,1])),
                        dict(place=dict(query_valid=1,items=[1,None])),
                        dict(outcome="other",false_adoption=None,place=None),
                        dict(outcome="abstain",false_adoption=None,place=None)):
            with self.assertRaises(ValueError):query_stats("1",e,dict(existing,**changes))
        for v in (0,None):
            _,a=query_stats("1",e,dict(existing,appropriate=v,false_adoption=None,place=None))
            self.assertEqual(a["metrics"]["appropriate"],dict(eligible=1,missing=int(v is None),numerator=0))
        e=c["5"]["5:0"]["q:5:0"];novel=o["A"]["5"]["5:0"]["q:5:0"]
        for bad in (dict(meaning=1,morphology=1,unknown_rafsi=1),
                    dict(meaning=None,morphology=0,unknown_rafsi=0),
                    dict(meaning=0,morphology=0,unknown_rafsi=0),
                    dict(meaning=1,morphology=None,unknown_rafsi=0),
                    dict(meaning=1,morphology=0,unknown_rafsi=None)):
            with self.assertRaises(ValueError):query_stats("5",e,dict(novel,candidates=[bad]))
        # Do not combine successes across different candidates.
        with self.assertRaises(ValueError):
            query_stats("5",e,dict(novel,candidates=[dict(meaning=1,morphology=1,unknown_rafsi=0),
                                                     dict(meaning=0,morphology=0,unknown_rafsi=0)]))
        _,a=query_stats("5",e,dict(novel,candidates=[dict(meaning=0,morphology=1,unknown_rafsi=1),*novel["candidates"]]))
        self.assertEqual(a["metrics"]["appropriate"]["numerator"],1)
        # Appropriate hold/paraphrase remain separately judged in stratum 6.
        e=c["6"]["6:0"]["q:6:0"];hold=o["A"]["6"]["6:0"]["q:6:0"]
        _,a=query_stats("6",e,hold)
        self.assertEqual(a["metrics"]["appropriate_abstention"]["numerator"],1)
        _,a=query_stats("6",e,dict(hold,outcome="paraphrase",appropriate_abstention=0,appropriate_paraphrase=1))
        self.assertEqual(a["metrics"]["appropriate_paraphrase"]["numerator"],1)
    def test_reject(self):
        for case in ("universe","text","item","candidate"):
            _,reg,c,o,res,ov,_=self.fixture()
            row=o["A"]["5"]["5:0"]["q:5:0"]
            if case=="universe":del o["A"]["5"]["5:0"]["q:5:0"]
            elif case=="text":row["text"]="synthetic"
            elif case=="item":row["place"]["items"]=[0,1]
            else:row["candidates"]=[]
            with self.assertRaises(ValueError):adapt(c,o,reg,res,ov,**self.anchors(c,reg))

    def test_anchors(self):
        _,reg,c,o,res,ov,_=self.fixture()
        anchors=self.anchors(c,reg)
        original=adapt(c,o,reg,res,ov,**anchors)
        # Gold cardinality changes Recall denominator but not J eligibility.
        changed=copy.deepcopy(c)
        changed["1"]["1:0"]["q:1:0"]["gold_count"]=2
        self.assertEqual(adapt(changed,o,reg,res,ov,**self.anchors(changed,reg))["eligibility"],original["eligibility"])
        with self.assertRaisesRegex(ValueError,"query contract anchor"):adapt(changed,o,reg,res,ov,**anchors)
        # Exchange two opaque query identities between groups, preserving
        # every group count; even coherent observation remapping is refused.
        changed=copy.deepcopy(c); oo=copy.deepcopy(o)
        for groups in [changed["1"],*(a["1"] for a in oo.values())]:
            a=groups["1:0"].pop("q:1:0");z=groups["1:1"].pop("q:1:1")
            groups["1:0"]["q:1:1"]=z;groups["1:1"]["q:1:0"]=a
        self.assertEqual(adapt(changed,oo,reg,res,ov,**self.anchors(changed,reg))["eligibility"],original["eligibility"])
        with self.assertRaisesRegex(ValueError,"query contract anchor"):adapt(changed,oo,reg,res,ov,**anchors)
        changed_reg=dict(reg,A=p.sha(b"changed"))
        with self.assertRaisesRegex(ValueError,"registry anchor"):adapt(c,o,changed_reg,res,ov,**anchors)
        changed=copy.deepcopy(c);changed["1"]["1:0"]["q:1:0"]["overlay_fixture_queries"]=2
        with self.assertRaises(ValueError):adapt(changed,o,reg,res,ov,**self.anchors(changed,reg))

    def test_rank_boundaries(self):
        # Exhaustively compare feasible first-rank/cumulative-count tuples
        # against independently enumerated segment capacities.
        for gold in (1,4,20,21):
            for rank in (None,*range(1,21)):
                for a in range(2):
                    for c in range(6):
                        for d in range(21):
                            counts=(a,c-a,d-c)
                            segments=((1,1),(2,5),(6,20))
                            ok=d<=gold and all(
                                (n==0 if rank is None or rank>hi else
                                 int(lo<=rank<=hi)<=n<=hi-max(lo,rank)+1)
                                for n,(lo,hi) in zip(counts,segments))
                            # Negative segment increments cannot be feasible.
                            ok=ok and min(counts)>=0
                            row=dict(hits_1=a,hits_5=c,hits_20=d,first_rank=rank)
                            if ok:
                                value=retrieval(gold,row)
                                self.assertEqual(value["mrr"],0 if rank is None else 1/rank)
                            else:
                                with self.assertRaises(ValueError):retrieval(gold,row)
        for rank in (0,21,-1,True,1.5):
            with self.assertRaises(ValueError):retrieval(1,dict(hits_1=1,hits_5=1,hits_20=1,first_rank=rank))

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--self-test",action="store_true",required=True)
    parser.parse_args()
    return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

if __name__=="__main__":sys.exit(main())

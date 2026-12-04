"""Custodian-only auxiliary metrics, separate from schema2 and its formal gate.

No file inputs, text, sense IDs or real test fixture. The wrapper uses the
same private observations as L, and returns only public aggregate bytes.
Gold language partitions are disjoint; component units are separately fixed.
Confusion measures observed *adoption* of a labelled hard negative, not
retrieval presence; eligibility is fixed before running any arm.
"""
import argparse
import math
import sys
import unittest

import custodian_evaluation_runner as l
import custodian_observation_reference as k
import grouped_metric_reference as g
import public_evaluation_result as p
import preregistration_preflight as pre

PARTITIONS=("ja","en","other")
RISKS=("hard_negative","antonym","place_direction")
RETRIEVAL=("recall_at_1","recall_at_5","recall_at_20","hit_at_1","hit_at_5","hit_at_20","mrr")
LANG={"ja":"japanese_japanese_retrieval","en":"japanese_english_retrieval"}
FAMILIES=("component_retrieval",*LANG.values())
METRICS=tuple(f"{f}.{m}" for f in FAMILIES for m in RETRIEVAL)+tuple(f"{r}_confusion" for r in RISKS)
MAX_COMPONENTS=6
MAX_GOLD=10**9
FLAGS=dict(formal_gate_pass=False,freeze_allowed=False,public_release_authorized=False,
           auxiliary_gate_pass=False,expert_authenticity_verified=False)
def require(ok,reason):
    if not ok:raise ValueError(reason)

def integer(n,cap):
    require(type(n) is int and 0<=n<=cap,"invalid count")
    return n

def rank_list(gold,positions):
    require(isinstance(positions,list) and len(positions)<=min(20,gold)
            and all(type(v) is int and 1<=v<=20 for v in positions)
            and positions==sorted(set(positions)),"invalid gold rank positions")
    return positions

def rank_summary(positions):
    return dict(hits_1=sum(v<=1 for v in positions),hits_5=sum(v<=5 for v in positions),
                hits_20=len(positions),first_rank=positions[0] if positions else None)

def stats(s,contract,base,aux_contract,aux):
    # Reuse K's outcome and base retrieval validation rather than trusting a
    # separately defined eligibility or inferring correctness from ranks.
    k.query_stats(s,contract,base)
    pre.exact(aux_contract,{"query_language","gold_language_counts","component_gold_counts","risk_eligible"})
    pre.exact(aux,{"language_gold_positions","component_gold_positions","confusion"})
    require(aux_contract["query_language"]=="ja","Japanese input contract required")
    langs=aux_contract["gold_language_counts"];pre.exact(langs,set(PARTITIONS))
    require(sum(integer(n,MAX_GOLD) for n in langs.values())==contract["gold_count"],"language partition differs from base gold")
    comp=aux_contract["component_gold_counts"]
    require(isinstance(comp,list) and len(comp)<=MAX_COMPONENTS
            and all(integer(n,MAX_GOLD)>=0 for n in comp),"component gold counts")
    risk=aux_contract["risk_eligible"];pre.exact(risk,set(RISKS))
    require(all(type(x) is bool for x in risk.values()) and
            (risk["hard_negative"] or not(risk["antonym"] or risk["place_direction"])),"risk eligibility")
    pos=aux["language_gold_positions"]
    if base["retrieval"] is None:
        require(pos is None,"unobserved base retrieval cannot have language ranks")
        pos={x:None for x in PARTITIONS}
    else:
        pre.exact(pos,set(PARTITIONS))
        all_ranks=[]
        for name in PARTITIONS:all_ranks.extend(rank_list(langs[name],pos[name]))
        require(len(set(all_ranks))==len(all_ranks),"rank assigned to multiple gold languages")
        require(rank_summary(sorted(all_ranks))==base["retrieval"],"language ranks differ from base")
    components=aux["component_gold_positions"]
    require(isinstance(components,list) and len(components)==len(comp),"component unit count")
    for count,ranks in zip(comp,components):
        if ranks is not None:
            require(count>0 and base["outcome"] is not None,"component ranks without gold or execution")
            rank_list(count,ranks)
    result={}
    def retrieval(family,units):
        # Each unit has its own gold denominator; compute Recall before
        # averaging, never divide pooled hits by pooled gold.
        for metric in RETRIEVAL:
            values=[]
            for count,ranks in units:
                if not count:continue
                values.append(None if ranks is None else k.retrieval(count,rank_summary(ranks))[metric])
            result[f"{family}.{metric}"]=dict(eligible=len(values),missing=sum(v is None for v in values),
                numerator=math.fsum(v for v in values if v is not None))
    for name,family in LANG.items():retrieval(family,[(langs[name],pos[name])])
    retrieval("component_retrieval",list(zip(comp,components)))
    conf=aux["confusion"];pre.exact(conf,set(RISKS))
    for name in RISKS:
        v=k.binary(conf[name])
        if not risk[name] or base["outcome"] is None:
            require(v is None,"confusion outside observed eligibility")
        elif base["outcome"]!="existing" or base["false_adoption"]==0:
            require(v==0,"confusion without erroneous existing adoption")
        elif base["false_adoption"] is None:
            require(v is None,"unknown adoption correctness")
        elif v==1:
            require(base["false_adoption"]==1,"confusion without known wrong adoption")
        result[f"{name}_confusion"]=dict(eligible=int(risk[name]),
            missing=int(risk[name] and v is None),numerator=0 if v is None else v)
    for name in ("antonym","place_direction"):
        if risk[name]:
            require(conf[name]!=1 or conf["hard_negative"]==1,"subtype confusion without parent")
            if conf["hard_negative"]==0:require(conf[name]==0,"subtype conflicts with known parent zero")
    result["census"]=dict(component_units=len(comp),component_gold_units=sum(n>0 for n in comp),
        component_goldless_units=sum(n==0 for n in comp),risk_queries={name:dict(
            eligible=int(risk[name]),observed_outcomes=int(risk[name] and base["outcome"] is not None),
            existing_adoptions=int(risk[name] and base["outcome"]=="existing"),
            known_wrong_adoptions=int(risk[name] and base["outcome"]=="existing" and base["false_adoption"]==1))
            for name in RISKS})
    return result

def add_census(rows):
    return dict(**{key:sum(r[key] for r in rows) for key in
        ("component_units","component_gold_units","component_goldless_units")},
        risk_queries={risk:{key:sum(r["risk_queries"][risk][key] for r in rows) for key in
            ("eligible","observed_outcomes","existing_adoptions","known_wrong_adoptions")} for risk in RISKS})

def summarize(group_rows,seed):
    # All groups, including zero eligible groups, remain in resampling.
    # Per-stratum counts are points only; overall intervals use 10000 group
    # draws. Undefined draws are retained as undefined, never retried.
    require(isinstance(group_rows,dict) and 0<len(group_rows)<=144,"group universe")
    overall={}; strata={}
    for metric in METRICS:
        rows=[g.Group(gid,**v["metrics"][metric]) for gid,v in sorted(group_rows.items())]
        r=g.group_bootstrap(rows,seed)
        overall[metric]=r
        for s in sorted({v["stratum"] for v in group_rows.values()}):
            selected=[x for x in rows if group_rows[x.group_id]["stratum"]==s]
            strata.setdefault(s,{})[metric]=g.point(selected)
    return dict(overall=overall,strata=strata,
        census=add_census([v["census"] for v in group_rows.values()]),
        census_by_stratum={s:add_census([v["census"] for v in group_rows.values() if v["stratum"]==s])
                           for s in strata})

def auxiliary(contract,observations,registered_arms,aux_contract,aux_observations,*,aux_contract_sha256,seed):
    pre.digest(aux_contract_sha256)
    require(p.sha(p.canonical(aux_contract))==aux_contract_sha256,"auxiliary contract anchor mismatch")
    pre.exact(contract,pre.STRATA);pre.exact(aux_contract,pre.STRATA)
    pre.exact(observations,set(registered_arms));pre.exact(aux_observations,set(registered_arms))
    summaries={}
    all_rows={arm:{} for arm in registered_arms}
    ids=set();queries=set()
    for s in sorted(pre.STRATA):
        groups=contract[s]
        require(len(groups)==24,"group count")
        pre.exact(aux_contract[s],set(groups))
        for arm in registered_arms:
            pre.exact(observations[arm],pre.STRATA);pre.exact(aux_observations[arm],pre.STRATA)
            pre.exact(observations[arm][s],set(groups));pre.exact(aux_observations[arm][s],set(groups))
        for gid,q in sorted(groups.items()):
            require(gid not in ids and bool(q),"group identity")
            ids.add(gid)
            pre.exact(aux_contract[s][gid],set(q))
            require(not(set(q)&queries),"duplicate query identity");queries.update(q)
            for arm in registered_arms:
                pre.exact(observations[arm][s][gid],set(q));pre.exact(aux_observations[arm][s][gid],set(q))
                items=[stats(s,q[qid],observations[arm][s][gid][qid],
                    aux_contract[s][gid][qid],aux_observations[arm][s][gid][qid]) for qid in sorted(q)]
                all_rows[arm][gid]=dict(stratum=s,census=add_census([v["census"] for v in items]),metrics={metric:{
                    "eligible":sum(v[metric]["eligible"] for v in items),
                    "missing":sum(v[metric]["missing"] for v in items),
                    "numerator":math.fsum(v[metric]["numerator"] for v in items)} for metric in METRICS})
    require(len(ids)==144,"group count")
    for arm,rows in all_rows.items():summaries[arm]=summarize(rows,seed)
    # Both eligibility and arm universe are fixed by the same private
    # contract. Only aggregate objects are returned; no group IDs or anchor.
    return summaries

def evaluate(manifest_raw,registered_arms,contract,observations,resources,overlays,
             aux_contract,aux_observations,*,aux_contract_sha256,**anchors):
    """Call the unchanged L builder, then attach a separate aggregate report.
    Custodian alone authenticates inputs; never return a partial main result
    as a successful auxiliary calculation. CLI accepts synthetic tests only.
    """
    main=l.evaluate(manifest_raw,registered_arms,contract,observations,resources,overlays,**anchors)
    if main["public_bytes"] is None:
        return dict(public_bytes=None,auxiliary_bytes=None,reason=main["reason"],**FLAGS)
    seed=anchors["seed"]
    summary=auxiliary(contract,observations,registered_arms,aux_contract,aux_observations,
                      aux_contract_sha256=aux_contract_sha256,seed=seed)
    doc=dict(schema_version=1,scope="public_auxiliary_only",main_result_sha256=main["result_sha256"],
             manifest_sha256=anchors["manifest_sha256"],registry_sha256=anchors["registry_sha256"],
             seed=seed,mrr_cutoff=20,groups=144,bootstrap_replicates=g.REPLICATES,
             component_denominator="eligible component units",
             language_denominator="queries with at least one gold sense in the named language",
             confusion_denominator="predeclared risk-eligible queries; no adoption counts as no confusion",
             arms=summary,**FLAGS)
    raw=p.canonical(doc)
    return dict(public_bytes=main["public_bytes"],result_sha256=main["result_sha256"],
                auxiliary_bytes=raw,auxiliary_sha256=p.sha(raw),reason=None,**FLAGS)

class Tests(unittest.TestCase):
    def fixture(self):
        contract=dict(gold_count=3,place_items=0,overlay_fixture_queries=0)
        base=dict(outcome="existing",retrieval=dict(hits_1=1,hits_5=2,hits_20=2,first_rank=1),
                  appropriate=0,false_adoption=1,candidates=[],place=None,appropriate_abstention=None,
                  appropriate_paraphrase=None)
        aux_contract=dict(query_language="ja",gold_language_counts=dict(ja=1,en=2,other=0),component_gold_counts=[2,1],
                          risk_eligible=dict(hard_negative=True,antonym=True,place_direction=False))
        aux=dict(language_gold_positions=dict(ja=[1],en=[4],other=[]),component_gold_positions=[[1],None],
                 confusion=dict(hard_negative=1,antonym=1,place_direction=None))
        return contract,base,aux_contract,aux
    def test_partition_and_denominators(self):
        c,b,a,o=self.fixture();r=stats("4",c,b,a,o)
        self.assertEqual(r["japanese_english_retrieval.recall_at_5"],dict(eligible=1,missing=0,numerator=.5))
        self.assertEqual(r["japanese_japanese_retrieval.mrr"]["numerator"],1)
        self.assertEqual(r["component_retrieval.recall_at_5"],dict(eligible=2,missing=1,numerator=.5))
        self.assertEqual(r["hard_negative_confusion"],dict(eligible=1,missing=0,numerator=1))
        self.assertEqual(r["place_direction_confusion"]["eligible"],0)
    def test_false_claims(self):
        import copy
        c,b,a,o=self.fixture()
        for changed in (dict(ja=[1],en=[1],other=[]),dict(ja=[1],en=[6],other=[]),
                        dict(ja=[True],en=[4],other=[])):
            with self.assertRaises(ValueError):stats("4",c,b,a,dict(o,language_gold_positions=changed))
        with self.assertRaises(ValueError):stats("4",c,dict(b,false_adoption=0),a,o)
        with self.assertRaises(ValueError):stats("4",c,b,a,dict(o,confusion=dict(hard_negative=0,antonym=1,place_direction=None)))
        with self.assertRaises(ValueError):stats("4",c,b,a,dict(o,component_gold_positions=[[1]]))
        with self.assertRaises(ValueError):stats("4",c,b,dict(a,gold_language_counts=dict(ja=1,en=1,other=0)),o)
    def test_no_adoption_and_missing(self):
        c,b,a,o=self.fixture()
        b.update(outcome="abstain",false_adoption=None)
        r=stats("4",c,b,a,dict(o,confusion=dict(hard_negative=0,antonym=0,place_direction=None)))
        self.assertEqual(r["hard_negative_confusion"]["numerator"],0)
        b.update(outcome=None,retrieval=None,appropriate=None)
        r=stats("4",c,b,a,dict(o,language_gold_positions=None,component_gold_positions=[None,None],
                confusion=dict(hard_negative=None,antonym=None,place_direction=None)))
        self.assertEqual(r["japanese_english_retrieval.recall_at_5"]["missing"],1)
        self.assertEqual(r["hard_negative_confusion"]["missing"],1)
    def test_goldless_components_and_risk_census(self):
        c,b,a,o=self.fixture()
        a["component_gold_counts"]=[2,0,1];o["component_gold_positions"]=[[1],None,None]
        r=stats("4",c,b,a,o)
        self.assertEqual(r["component_retrieval.recall_at_5"],dict(eligible=2,missing=1,numerator=.5))
        self.assertEqual(r["census"]["component_goldless_units"],1)
        self.assertEqual(r["census"]["risk_queries"]["antonym"]["known_wrong_adoptions"],1)
        with self.assertRaises(ValueError):stats("4",c,b,a,dict(o,component_gold_positions=[[1],[],None]))
        with self.assertRaises(ValueError):stats("4",c,b,dict(a,query_language="en"),o)
    def test_bootstrap_scope(self):
        c,b,a,o=self.fixture();r=stats("4",c,b,a,o)
        rows={x:dict(stratum="4",metrics={m:r[m] for m in METRICS},census=r["census"])
              for x in ("private_a","private_b")}
        s=summarize(rows,20261204)
        v=s["overall"]["hard_negative_confusion"]
        self.assertEqual(v["interval"]["replicates"],10000)
        self.assertEqual(v["value"],1)
        self.assertIsNone(s["overall"]["component_retrieval.recall_at_5"]["value"])
        self.assertNotIn(b"private_a",p.canonical(s))
    def test_wrapper_binding_and_refusal(self):
        from unittest.mock import patch
        raw=p.canonical({"synthetic":"main"})
        args=(b"synthetic",{"A":"a"*64},{},{},{},{},{},{})
        anchors=dict(seed=20261204,manifest_sha256="b"*64,registry_sha256="c"*64)
        with patch.object(l,"evaluate",return_value=dict(public_bytes=None,reason="missing")):
            with patch(__name__+".auxiliary",side_effect=AssertionError("must not run")):
                refused=evaluate(*args,aux_contract_sha256="d"*64,**anchors)
        self.assertIsNone(refused["auxiliary_bytes"])
        with patch.object(l,"evaluate",return_value=dict(public_bytes=raw,result_sha256=p.sha(raw))):
            with patch(__name__+".auxiliary",return_value={"A":{"synthetic":True}}) as run:
                result=evaluate(*args,aux_contract_sha256="d"*64,**anchors)
        run.assert_called_once()
        import json
        side=json.loads(result["auxiliary_bytes"])
        self.assertEqual(side["main_result_sha256"],p.sha(raw))
        self.assertEqual(side["manifest_sha256"],anchors["manifest_sha256"])
        self.assertEqual(side["registry_sha256"],anchors["registry_sha256"])
        self.assertFalse(side["formal_gate_pass"])
        self.assertNotIn(b"d"*64,result["auxiliary_bytes"])

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--self-test",action="store_true",required=True)
    parser.parse_args()
    return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

if __name__=="__main__":
    sys.exit(main())

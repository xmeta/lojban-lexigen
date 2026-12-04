"""T: bind all public main and auxiliary revisions to a custodian-held index.

Only disclosure-authorized public bytes, never private observations or gold.
Index SHA must be independently retained, not generated from incoming data.
This structural replay does not authenticate custody, rights or resampling.
"""
import argparse
import json
import unittest

import public_evaluation_history as s
import public_auxiliary_bundle as q
import public_evaluation_result as p
import preregistration_preflight as pre

SCHEMA="public-evaluation-complete-history-v1"
FLAGS=dict(s.FLAGS,auxiliary_eligibility_independently_verified=False)


def population(aux):
    """Frozen public eligibility census; observation-dependent counts excluded."""
    return {arm:{stratum:{"component_units":c["component_units"],
             "component_gold_units":c["component_gold_units"],
             "component_goldless_units":c["component_goldless_units"],
             "risk_queries":{risk:row["eligible"] for risk,row in c["risk_queries"].items()},
             "metric_eligible":{name:row["eligible"] for name,row in summary["strata"][stratum].items()}}
             for stratum,c in summary["census_by_stratum"].items()}
            for arm,summary in aux["arms"].items()}


def verify(manifest_raw,registry_raw,index_raw,history,*,anchors,index_sha256):
    """Newest-first triples (revision, main result, auxiliary result).

    The custodian holds the index SHA separately from these submitted bytes.
    All historical auxiliary aggregates are required, including the head.
    No old S schema or metric definition is modified.
    """
    pre.digest(index_sha256)
    s.require(type(history) in (tuple,list) and 0<len(history)<=s.MAX_REVISIONS,"bounded history required")
    raws=[manifest_raw,registry_raw,index_raw]
    for triple in history:
        s.require(type(triple) in (tuple,list) and len(triple)==3,"revision/main/auxiliary triple required")
        raws.extend(triple)
    s.require(all(type(raw) is bytes and 0<len(raw)<=2*1024**2 for raw in raws) and
              sum(map(len,raws))<=s.MAX_TOTAL,"public byte budget")
    index=q.anchored(index_raw,index_sha256,pre.MAX_BYTES)
    pre.exact(index,{"schema","manifest_sha256","registry_sha256","entries"})
    s.require(index["schema"]==SCHEMA and index["manifest_sha256"]==anchors["manifest_sha256"] and
              index["registry_sha256"]==anchors["registry_sha256"],"index identity")
    entries=index["entries"]
    s.require(type(entries) is list and len(entries)==len(history),"index census")
    for i,(row,triple) in enumerate(zip(entries,history)):
        pre.exact(row,{"revision","revision_sha256","result_sha256","auxiliary_sha256"})
        pre.integer(row["revision"],len(history)-i)
        for key,raw in zip(("revision_sha256","result_sha256","auxiliary_sha256"),triple):
            pre.digest(row[key]);s.require(p.sha(raw)==row[key],"indexed raw mismatch")
    s.require(entries[0]["auxiliary_sha256"]==anchors["head_auxiliary_sha256"],"head auxiliary pin")
    checked=s.verify(manifest_raw,registry_raw,history[0][2],
                     [(rev,main) for rev,main,_ in history],anchors=anchors)
    registry=q.anchored(registry_raw,anchors["registry_sha256"])
    identity=dict(expected_sha256=anchors["manifest_sha256"],development_sha256=anchors["development_sha256"],
                  exposure_sha256=anchors["exposure_sha256"],eligibility_sha256=anchors["eligibility_sha256"],
                  contract_sha256=anchors["contract_sha256"])
    frozen=None
    for i,(rev,main,aux) in enumerate(history):
        row=entries[i]
        q.validate(manifest_raw,registry,main,aux,[triple[0] for triple in history[i:]],
                   **identity,main_sha256=row["result_sha256"],auxiliary_sha256=row["auxiliary_sha256"],
                   revision_sha256=row["revision_sha256"])
        observed=population(q.anchored(aux,row["auxiliary_sha256"]))
        if frozen is None:frozen=observed
        s.require(p.canonical(observed)==p.canonical(frozen),"auxiliary eligibility changed across revisions")
    return dict(checked,complete_history_index_sha256=index_sha256,auxiliary_revisions_recomputed=len(history),
                auxiliary_population_consistent=True,auxiliary_eligibility_independently_verified=False)


def fixture():
    first,anchors=s.fixture()
    latest,new_anchors=s.append_fixture(first,anchors)
    history=[(*latest[3][0],latest[2]),(*first[3][0],first[2])]
    return latest[0],latest[1],history,new_anchors


def index_fixture(anchors,history):
    # Public synthetic fixture only. Not an operational commitment issuer.
    return p.canonical(dict(schema=SCHEMA,manifest_sha256=anchors["manifest_sha256"],
        registry_sha256=anchors["registry_sha256"],entries=[dict(revision=len(history)-i,
        revision_sha256=p.sha(rev),result_sha256=p.sha(main),auxiliary_sha256=p.sha(aux))
        for i,(rev,main,aux) in enumerate(history)]))


class Tests(unittest.TestCase):
    def test_complete(self):
        m,r,h,a=fixture();idx=index_fixture(a,h)
        result=verify(m,r,idx,h,anchors=a,index_sha256=p.sha(idx))
        self.assertEqual(result["auxiliary_revisions_recomputed"],2)
        self.assertTrue(result["auxiliary_population_consistent"])
        self.assertTrue(all(result[k] is False for k in FLAGS))

    def test_missing_or_wrong_index(self):
        m,r,h,a=fixture();idx=index_fixture(a,h)
        for bad in (h[:1],list(reversed(h)),[h[0],(h[1][0],h[1][1],h[0][2])]):
            with self.assertRaises(ValueError):verify(m,r,idx,bad,anchors=a,index_sha256=p.sha(idx))
        with self.assertRaises(ValueError):verify(m,r,idx,h,anchors=a,index_sha256="f"*64)

    def test_rehashed_historical_auxiliary(self):
        m,r,h,a=fixture()
        old=json.loads(h[1][2]);old["arms"]["L"]["overall"]["component_retrieval.mrr"]["numerator"]=1
        bad=[h[0],(h[1][0],h[1][1],p.canonical(old))];idx=index_fixture(a,bad)
        with self.assertRaises(ValueError):verify(m,r,idx,bad,anchors=a,index_sha256=p.sha(idx))
        old=json.loads(h[1][2]);old["private_groups"]=[]
        bad=[h[0],(h[1][0],h[1][1],p.canonical(old))];idx=index_fixture(a,bad)
        with self.assertRaises(ValueError):verify(m,r,idx,bad,anchors=a,index_sha256=p.sha(idx))

    def test_population(self):
        _,_,h,_=fixture();aux=json.loads(h[0][2]);before=population(aux)
        arm=next(iter(aux["arms"].values()));stratum=next(iter(arm["census_by_stratum"].values()))
        stratum["risk_queries"]["hard_negative"]["observed_outcomes"]=1
        self.assertEqual(population(aux),before)
        stratum["risk_queries"]["hard_negative"]["eligible"]=1
        self.assertNotEqual(population(aux),before)


if __name__=="__main__":
    parser=argparse.ArgumentParser(allow_abbrev=False,description=__doc__)
    parser.add_argument("--self-test",required=True,action="store_true");parser.parse_args()
    raise SystemExit(0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1)

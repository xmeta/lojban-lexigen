"""Synthetic metadata only; no query/measurement or commitment opening."""
import copy
import unittest
from pathlib import Path
import tempfile
import g0_measurement_plan_preflight as v

def h(s):return v.sha(s.encode())

class Tests(unittest.TestCase):
    def setUp(self):
        pre,c=v.source_contract()
        self.reg={"fixture-a":h("a"),"fixture-b":h("b")}
        self.m=pre.Tests().fixture()
        self.m["commitments"]["evaluation_contract_sha256"]=v.PINS["docs/EVALUATION_PROTOCOL.md"][1]
        self.m["commitments"]["model_configuration_sha256"]=v.sha(v.canon(self.reg))
        self.b=dict(schema=1,scope=v.SCOPE,evidence_kind="synthetic",
                    development_sha256=self.m["commitments"]["development_commitment_sha256"],
                    exposure_sha256=self.m["evidence"]["development_exposure_audit"]["sha256"],
                    independent_registration_sha256=h("synthetic independent registration"))
        self.base=dict(schema=1,scope="development baseline claim only",evidence_kind="synthetic",
                       development_sha256=self.b["development_sha256"],dev_strata={k:16 for k in pre.STRATA},
                       arms={a:dict(configuration_sha256=pin,result_sha256=h(a+"result"),
                                  environment_sha256=h(a+"environment"),status="completed-dev-claim") for a,pin in self.reg.items()})
        self.p=dict(schema=1,scope=v.SCOPE,evidence_kind="synthetic",seed=self.m["seed"],bootstrap_resamples=10000,
                    query_batch_size=1,test_query_count=150,query_order_sha256=h("synthetic order"),cold_starts=20,
                    cold_includes_process_start=True,cold_includes_model_load=True,warm_passes=3,
                    warmup_policy_sha256=h("synthetic warmup"),index_build_repetitions=2,index_update_repetitions=2,
                    independent_registration_sha256=self.b["independent_registration_sha256"],
                    quality_gates=copy.deepcopy(c["quality_gates"]),
                    arms={a:dict(configuration_sha256=pin,baseline_result_sha256=self.base["arms"][a]["result_sha256"],
                                 environment_sha256=self.base["arms"][a]["environment_sha256"],
                                 budgets={k:(1000 if k.endswith("_bytes_max") else 1.0)
                                          for k in c["performance_thresholds"] if k.endswith("_max")}) for a,pin in self.reg.items()})
        for k in ("timed_stages","separate_measurements","reported_statistics","environment_fields"):
            self.p[k]=copy.deepcopy(c["performance_measurement_protocol"][k])

    def inputs(self):
        m,reg,base,p,b=map(copy.deepcopy,(self.m,self.reg,self.base,self.p,self.b))
        mr,rr=v.canon(m),v.canon(reg)
        base.setdefault("registry_sha256",v.sha(rr));br=v.canon(base)
        for k,r in (("manifest",mr),("registry",rr),("baseline",br)):
            p.setdefault(k+"_sha256",v.sha(r));b.setdefault(k+"_sha256",v.sha(r))
        pr=v.canon(p);b.setdefault("plan_sha256",v.sha(pr));bu=v.canon(b)
        return dict(bundle_raw=bu,bundle_sha256=v.sha(bu),manifest_raw=mr,registry_raw=rr,baseline_raw=br,plan_raw=pr)

    def check(self,**changes):return v.validate(**dict(self.inputs(),**changes))
    def bad(self):
        with self.assertRaises(ValueError):self.check()

    def test_positive_never_promotes(self):
        r=self.check()
        self.assertTrue(r["metadata_consistent"])
        self.assertEqual(r["declared_warm_samples"],450)
        self.assertEqual(r["source_pins_verified"],3)
        for k in ("baseline_payload_verified","registration_authenticated","query_order_verified","budgets_approved",
                  "test_data_accessed","freeze","freeze_allowed","formal_gate","formal_g0_accepted"):
            self.assertIs(r[k],False)
        self.assertEqual(r["formal_performance_measurements"],0)
        self.assertEqual(r["gold_set_count"],0)

    def test_all_external_byte_pins(self):
        for k,raw in self.inputs().items():
            if k.endswith("_raw"):
                with self.subTest(k=k),self.assertRaises(ValueError):self.check(**{k:raw+b" "})

    def test_distinct_commitments(self):
        self.m["commitments"]["test_commitment_sha256"]=self.b["development_sha256"];self.bad()
    def test_exposure_drift(self):
        self.m["evidence"]["development_exposure_audit"]["sha256"]=h("other");self.bad()
    def test_registry_drift(self):
        self.reg["fixture-b"]=h("changed");self.bad()
    def test_baseline_missing_arm(self):
        self.base["arms"].pop("fixture-a");self.bad()
    def test_baseline_strata(self):
        self.base["dev_strata"]["1"]=15;self.base["dev_strata"]["2"]=17;self.bad()
    def test_baseline_wrong_scope(self):
        self.base["scope"]="test";self.bad()
    def test_baseline_kind_promotion(self):
        self.base["evidence_kind"]="external-claim";self.bad()
    def test_seed_mismatch(self):
        self.p["seed"]+=1;self.bad()
    def test_seed_bool(self):
        self.p["seed"]=True;self.bad()
    def test_resampling(self):
        self.p["bootstrap_resamples"]=9999;self.bad()
    def test_cold_count(self):
        self.p["cold_starts"]=19;self.bad()
    def test_cold_model_load(self):
        self.p["cold_includes_model_load"]=False;self.bad()
    def test_warm_passes(self):
        self.p["warm_passes"]=4;self.bad()
    def test_query_count(self):
        self.p["test_query_count"]=143;self.bad()
    def test_warmup_pin(self):
        self.p["warmup_policy_sha256"]="0"*64;self.bad()
    def test_repetitions(self):
        self.p["index_update_repetitions"]=0;self.bad()
    def test_quality_threshold(self):
        self.p["quality_gates"]["existing_word_recall_at_5_min"]=.90;self.bad()
    def test_measurement_census(self):
        self.p["timed_stages"].remove("fusion");self.bad()
    def test_arm_baseline_drift(self):
        self.p["arms"]["fixture-b"]["baseline_result_sha256"]=h("other");self.bad()
    def test_environment_drift(self):
        self.p["arms"]["fixture-a"]["environment_sha256"]=h("other");self.bad()
    def test_missing_budget(self):
        self.p["arms"]["fixture-a"]["budgets"].pop("index_update_seconds_max");self.bad()
    def test_invalid_budget(self):
        self.p["arms"]["fixture-a"]["budgets"]["peak_ram_bytes_max"]=True;self.bad()
    def test_quantile_order(self):
        self.p["arms"]["fixture-a"]["budgets"]["latency_p50_seconds_max"]=2;self.bad()
    def test_registration_pin(self):
        self.p["independent_registration_sha256"]=h("other");self.bad()
    def test_unknown_fields(self):
        self.p["formal_gate"]=True;self.bad()
    def test_duplicate_json(self):
        raw=b'{"schema":1,"schema":1}'
        with self.assertRaises(ValueError):self.check(bundle_raw=raw,bundle_sha256=v.sha(raw))
    def test_nonfinite_json(self):
        raw=b'{"schema":NaN}'
        with self.assertRaises(ValueError):self.check(bundle_raw=raw,bundle_sha256=v.sha(raw))

if __name__=="__main__":unittest.main()

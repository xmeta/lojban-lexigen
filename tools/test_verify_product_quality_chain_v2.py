"""Public synthetic full chain and prospective quality integration tests."""
import base64
from contextlib import redirect_stdout
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest

import verify_product_quality_chain_v2 as v
import test_verify_product_user_trusted_chain_v2 as live
import test_g0_measurement_plan_preflight as plan_fixture


def make_inputs(result):
    a=result["selected_adoption_binding"];req=a["request"]
    # Independent construction of the documented observable arm projection.
    configuration=dict(scope="public synthetic observable product arm",
        product_elf_sha256=a["product_elf_sha256"],corpus_sha256=a["corpus_sha256"],
        provenance_sha256=a["provenance_sha256"],retrieval=req["retrieval"],
        index_sha256=req["index_sha256"],embedding_sha256=req["embedding_sha256"])
    config_pin=v.sha(v.canon(configuration))
    m=plan_fixture.Tests();m.setUp()
    m.reg["fixture-a"]=config_pin
    m.m["commitments"].update(model_configuration_sha256=v.sha(v.canon(m.reg)),
                             corpus_sha256=a["corpus_sha256"],provenance_sha256=a["provenance_sha256"])
    m.base["arms"]["fixture-a"]["configuration_sha256"]=config_pin
    m.p["arms"]["fixture-a"]["configuration_sha256"]=config_pin
    mi=m.inputs()
    cs=[dict(candidate_id="fixture-c"+str(i),candidate_sha256=v.sha(live.canonical(c)))
        for i,c in enumerate(a["candidates"])]
    chosen=[c for c in cs if c["candidate_sha256"]==v.sha(live.canonical(a["candidate"]))]
    assert len(chosen)==1
    common=dict(schema=1,kind="public-synthetic",query_id="fixture-"+a["request_sha256"])
    obs=dict(outcome="novel",retrieval=None,appropriate=1,false_adoption=None,
             candidates=[dict(meaning=1,morphology=0,unknown_rafsi=0) for c in cs],
             place=dict(query_valid=1,items=[1,1]),appropriate_abstention=None,appropriate_paraphrase=None)
    d=dict(observation=dict(common,stratum="5",observation=obs,candidate_identities=cs),
           eligibility=dict(common,stratum="5",eligibility=dict(gold_count=0,place_items=2,overlay_fixture_queries=0)),
           selection=dict(common,**chosen[0],claimant="fixture-selector",ordered_candidates=copy.deepcopy(cs)),
           semantic=dict(common,**chosen[0],claimant="fixture-semantic",meaning=1,morphology=0,unknown_rafsi=0),
           place=dict(common,**chosen[0],claimant="fixture-place",query_valid=1,items=[1,1]))
    b=dict(schema=1,scope=v.SCOPE,evidence_kind="public-synthetic",
           selected_adoption_binding_sha256=result["selected_adoption_binding_sha256"],
           chain_sha256=result["chain_sha256"],trust_pins_sha256=v.sha(v.canon(result["external_pins"])),
           measurement_bundle_sha256=mi["bundle_sha256"],arm_id="fixture-a",arm_configuration_sha256=config_pin)
    return d,b,mi


def pack(d,b,mi):
    d,b=copy.deepcopy(d),copy.deepcopy(b)
    for key in ("selection","semantic","place"):
        for ref in ("observation","eligibility"):
            d[key].setdefault(ref+"_sha256",v.sha(v.canon(d[ref])))
    raw={k:v.canon(x) for k,x in d.items()}
    b.setdefault("quality_pins",{k:v.sha(x) for k,x in raw.items()})
    bundle=v.canon(b)
    return dict(quality_bytes=raw,quality_bundle_raw=bundle,quality_bundle_sha256=v.sha(bundle),
                measurement_inputs=mi)


def cli_bundle(n,step,p,docs,pins,inputs):
    enc=lambda raw:base64.b64encode(raw).decode("ascii")
    return v.canon(dict(schema=1,scope=v.SCOPE,attempt=n,step=step,chain_pins=p,
        trust_documents={str(i):{k:enc(x) for k,x in row.items()} for i,row in docs.items()},
        trust_pins={str(i):row for i,row in pins.items()},
        quality_documents={k:enc(x) for k,x in inputs["quality_bytes"].items()},
        quality_bundle=enc(inputs["quality_bundle_raw"]),quality_bundle_sha256=inputs["quality_bundle_sha256"],
        measurement_inputs={k:enc(x) if k.endswith("_raw") else x for k,x in inputs["measurement_inputs"].items()}))


class Tests(unittest.TestCase):
    def test_fixed_sources(self):
        self.assertEqual(len(v.sources()),3)
        self.assertEqual(len(v.selected.PINS),6)
        self.assertEqual(len(v.measurement.PINS),3)

    def test_live_product_quality_chain(self):
        def run(n,step,p,docs,pins,result):
            d,b,mi=make_inputs(result)
            inputs=pack(d,b,mi)
            before=live.census(live.a.ROOT)
            with live.readonly():
                out=v.verify(n,step,p,docs,pins,**inputs)
            self.assertEqual(live.census(live.a.ROOT),before)
            self.assertTrue(out["metadata_consistent"])
            self.assertEqual(out["selected_candidate_sha256"],v.sha(live.canonical(result["selected_adoption_binding"]["candidate"])))
            self.assertEqual(out["synthetic_counts"]["metrics"]["appropriate"]["numerator"],1)
            self.assertEqual(out["synthetic_counts"]["metrics"]["appropriate"]["eligible"],1)
            self.assertEqual(out["synthetic_eligibility"]["overlay_fixture_queries"],0)
            self.assertEqual(out["synthetic_lookup_diagnostics"]["active_lookup_checks"],2)
            self.assertEqual(out["synthetic_lookup_diagnostics"]["active_lookup_successes"],2)
            self.assertEqual(out["synthetic_lookup_diagnostics"]["revoked_absence_checks"],1)
            self.assertFalse(out["selected_tip_active"])
            for k in ("mutation_authorized","operational","formal_quality_verified","expert_authenticated",
                      "baseline_payload_verified","synthetic_counts_in_formal_denominator","test_data_accessed",
                      "freeze","freeze_allowed","formal_gate","formal_g0_accepted"):
                self.assertIs(out[k],False)
            self.assertEqual(out["gold_set_count"],0)
            self.assertEqual(out["formal_performance_measurements"],0)

            # Independently reseal changed claims, not merely corrupt the hash.
            def bad(change,why):
                dd,bb,mm=copy.deepcopy((d,b,mi));change(dd,bb,mm)
                with live.readonly(),self.assertRaisesRegex(ValueError,why):
                    v._quality(result,**pack(dd,bb,mm),numeric_source_dir=v.ROOT/"tools")
            for field in ("selected_adoption_binding_sha256","chain_sha256","trust_pins_sha256"):
                bad(lambda d,b,m:b.update({field:"1"*64}),"joint chain identity|joint trust pin")
            bad(lambda d,b,m:b.update(arm_id="fixture-b"),"joint arm configuration")
            bad(lambda d,b,m:b.update(arm_configuration_sha256="1"*64),"joint arm configuration")
            bad(lambda d,b,m:b.update(measurement_bundle_sha256="1"*64),"joint measurement bundle")
            bad(lambda d,b,m:m.update(plan_raw=m["plan_raw"]+b" "),"external metadata pin")
            def wrong_query(d,b,m):
                for row in d.values():row["query_id"]="fixture-other"
            bad(wrong_query,"joint actual request identity")
            def wrong_candidate(d,b,m):
                cs=d["observation"]["candidate_identities"];cs[0]["candidate_sha256"]="f"*64
                d["selection"]["ordered_candidates"]=copy.deepcopy(cs)
                for k in ("selection","semantic","place"):
                    if d[k]["candidate_id"]==cs[0]["candidate_id"]:d[k]["candidate_sha256"]="f"*64
            bad(wrong_candidate,"joint actual candidate order")
            bad(lambda d,b,m:d["observation"]["observation"].update(appropriate=0),"joint appropriate claim")
            bad(lambda d,b,m:d["semantic"].update(meaning=None),"missing semantic judgment")
            bad(lambda d,b,m:d["place"].update(items=[1,0]),"selected place mismatch")
            bad(lambda d,b,m:d["eligibility"]["eligibility"].update(overlay_fixture_queries=1),"joint separate overlay")
            # Exact chain pin change is rejected by the public entrypoint.
            with live.readonly(),self.assertRaises((ValueError,OSError)):
                v.verify(n,step,dict(p,adoption_approval_sha256=p["step1_approval_sha256"]),docs,pins,**inputs)
            self.assertEqual(live.census(live.a.ROOT),before)
            with tempfile.TemporaryDirectory(prefix="joint-public-metadata-") as td:
                path=Path(td)/"bundle.json";raw=cli_bundle(n,step,p,docs,pins,inputs)
                path.write_bytes(raw)
                argv=["--bundle",str(path),"--bundle-sha256",v.sha(raw)]
                with live.readonly(),redirect_stdout(io.StringIO()) as stream:
                    self.assertEqual(v.main(argv),0)
                self.assertEqual(json.loads(stream.getvalue()),out)
                self.assertEqual(path.read_bytes(),raw)
                path.write_bytes(raw+b" ")
                with live.readonly(),redirect_stdout(io.StringIO()) as stream:
                    self.assertEqual(v.main(argv),2)
                self.assertFalse(json.loads(stream.getvalue())["mutation_authorized"])
            self.assertEqual(live.census(live.a.ROOT),before)
        live.exercise_live(run)


if __name__=="__main__":unittest.main()

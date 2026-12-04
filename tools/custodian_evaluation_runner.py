"""Pure numeric custodian pipeline; CLI is synthetic self-test only.

Only public aggregate bytes leave this function. Real private observations
must remain in independent custody. CLI round trips use synthetic data only.
"""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import custodian_observation_reference as k
import custodian_result_builder as j
import public_evaluation_result as p


def evaluate(manifest_raw,registered_arms,contract,observations,resources,overlays,*,
             query_contract_sha256,registry_sha256,contract_sha256,manifest_sha256,
             development_sha256,exposure_sha256,eligibility_sha256,
             group_eligibility_sha256,overlay_fixture_sha256,seed):
    """Return canonical public schema2 bytes or a refusal, without file I/O.

    All anchors are external; do not recompute expected anchors from incoming
    private observations. Registry binding is rechecked by J against manifest.
    MRR is restricted to top20. No formal release or expert gate is certified.
    """
    a=k.adapt(contract,observations,registered_arms,resources,overlays,
              query_contract_sha256=query_contract_sha256,registry_sha256=registry_sha256)
    r=j.build(manifest_raw,registered_arms,a["eligibility"],a["arms"],
              contract_sha256=contract_sha256,manifest_sha256=manifest_sha256,
              development_sha256=development_sha256,exposure_sha256=exposure_sha256,
              eligibility_sha256=eligibility_sha256,group_eligibility_sha256=group_eligibility_sha256,
              overlay_fixture_sha256=overlay_fixture_sha256,seed=seed)
    if r["object"] is None:return dict(public_bytes=None,reason=r["reason"],formal_gate_pass=False)
    raw=p.canonical(r["object"])
    return dict(public_bytes=raw,result_sha256=p.sha(raw),reason=None,mrr_cutoff=20,
                formal_gate_pass=False,public_release_authorized=False)


class Tests(unittest.TestCase):
    def test_marginals(self):
        # Mixed outcomes: cannot identify which query got the success.
        def m(n,missing,v):return dict(eligible=n,missing=missing,numerator=v)
        ms=dict(appropriate=m(4,0,2),false_adoption=m(2,0,1),
                meaning=m(3,0,2),morphology=m(3,0,2),unknown_rafsi=m(3,0,2),
                place=m(2,0,1))
        p.appropriate_consistency(ms,dict(novel_answers=2),4)
        for field,changed in (("appropriate",m(4,0,3)),("false_adoption",m(2,1,1)),
                              ("meaning",m(3,0,0)),("morphology",m(3,1,2)),
                              ("unknown_rafsi",m(3,0,3))):
            x=dict(ms,**{field:changed})
            with self.assertRaises(ValueError):p.appropriate_consistency(x,dict(novel_answers=2),4)
        x=dict(ms,place=m(4,1,1))
        with self.assertRaises(ValueError):p.appropriate_consistency(x,dict(novel_answers=2),4)
        # Marginals do not prove a shared successful candidate: upper bound
        # permits a feasible intersection even if actual intersection is zero.
        p.appropriate_consistency(dict(ms,appropriate=m(4,1,1),false_adoption=m(2,2,0)),
                                  dict(novel_answers=2),4)

    def test_pipeline(self):
        raw,reg,c,o,res,ov,kw=k.Tests().fixture()
        anchors=k.Tests().anchors(c,reg)
        r=evaluate(raw,reg,c,o,res,ov,**anchors,**kw)
        self.assertFalse(r["formal_gate_pass"])
        public=r["public_bytes"]; obj=json.loads(public)
        self.assertEqual(obj["paired_comparisons"][0]["difference"],1)
        self.assertEqual(obj["paired_comparisons"][0]["replicates"],10000)
        self.assertNotIn(anchors["query_contract_sha256"].encode(),public)
        self.assertNotIn(kw["group_eligibility_sha256"].encode(),public)
        self.assertNotIn(b'"q:1:0"',public)
        with tempfile.TemporaryDirectory() as folder:
            d=Path(folder)
            for name,data in (("preregistration-manifest.json",raw),("registered-arms.json",p.canonical(reg)),("public-evaluation-result.json",public)):
                (d/name).write_bytes(data)
            args=["--manifest",str(d/"preregistration-manifest.json"),"--arms",str(d/"registered-arms.json"),
                  "--result",str(d/"public-evaluation-result.json"),"--expected-sha256",kw["manifest_sha256"],
                  "--development-sha256",kw["development_sha256"],"--exposure-sha256",kw["exposure_sha256"],
                  "--eligibility-sha256",kw["eligibility_sha256"]]
            def invoke(script,extra=(),ok=True):
                proc=subprocess.run([sys.executable,"-B","-S",str(Path(p.__file__).with_name(script)),*args,*extra],capture_output=True,timeout=30)
                self.assertEqual(proc.returncode,0 if ok else 1,proc.stdout)
                return json.loads(proc.stdout)
            first=invoke("public_evaluation_result.py")
            self.assertFalse(first["gate_pass"]);self.assertEqual(first["result_sha256"],r["result_sha256"])
            self.assertFalse(first["appropriate_answer_joint_evidence_verified"])
            head=d/"public-evaluation-revision.json"
            rev=invoke("public_evaluation_workflow.py",["--output",str(head)])
            self.assertFalse(rev["formal_gate_pass"]);self.assertEqual(rev["sha256"],p.sha(head.read_bytes()))
            # Invalid public JSON with internally coherent marginal arithmetic.
            for s,kname in (("1","false_adoption"),("5","morphology"),("5","unknown_rafsi"),("5","meaning"),("1","place")):
                bad=copy.deepcopy(obj)
                m=bad["arms"]["A"]["strata"][s]["metrics"][kname]
                v=0 if kname in ("meaning","place") else 1
                m.update(numerator=m["eligible"]*v,value=v)
                m["interval"].update(lower=v,upper=v)
                if kname=="place":
                    bad["arms"]["A"]["strata"][s]["metrics"]["existing_place"]=copy.deepcopy(m)
                (d/"public-evaluation-result.json").write_bytes(p.canonical(bad))
                invoke("public_evaluation_result.py",ok=False)
            for s,kname in (("1","false_adoption"),("5","meaning"),("5","morphology")):
                bad=copy.deepcopy(obj)
                m=bad["arms"]["A"]["strata"][s]["metrics"][kname]
                m.update(missing=1,numerator=0 if kname!="meaning" else m["eligible"]-1,value=None,interval=None)
                (d/"public-evaluation-result.json").write_bytes(p.canonical(bad))
                invoke("public_evaluation_result.py",ok=False)
            # A reporting-only correction can append an actual revision.
            obj["arms"]["A"]["resources"]["cold_total_s"]["reason"]="not_measured"
            changed=p.canonical(obj);(d/"public-evaluation-result.json").write_bytes(changed)
            nxt=d/"revision2";nxt.mkdir();out=nxt/head.name
            v=invoke("public_evaluation_workflow.py",["--output",str(out),"--previous",str(head),
                "--previous-sha256",rev["sha256"],"--reason","corrected_reporting"])
            self.assertEqual(v["revision"],2);self.assertFalse(v["formal_gate_pass"])
            self.assertEqual(v["result_sha256"],p.sha(changed))
            self.assertEqual(v["sha256"],p.sha(out.read_bytes()))

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("--self-test",action="store_true",required=True)
    parser.parse_args()
    return 0 if unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)).wasSuccessful() else 1

if __name__=="__main__":sys.exit(main())

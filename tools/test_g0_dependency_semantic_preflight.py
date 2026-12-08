"""Public-only semantic and structural preflight tests."""
import copy
import json
import io
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest
from g0_dependency_semantic_preflight import marker,specifier,dependency,diagnose,validate,structural,main

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b=structural()
        cls.nodes,cls.meta,cls.profiles=cls.b.load_fixed()

    def target(self,profile="qwen_generation"):
        return dict(schema=1,profile=profile,target="linux-x86_64-cp312",roots=self.profiles[profile][:],extras={},
            environment=dict(implementation_name="cpython",implementation_version="3.12.1",
                os_name="posix",platform_machine="x86_64",platform_python_implementation="CPython",
                platform_release="fixture",platform_system="Linux",platform_version="fixture",
                python_full_version="3.12.1",python_version="3.12",sys_platform="linux"))
    def diag(self,t):
        raw=json.dumps(t).encode();return diagnose(raw,self.b.sha(raw))
    def receipt(self,t,ignore_conditional=False):
        env=dict(t["environment"],extra="")
        todo=list(t["roots"]);seen=set();decisions=[]
        while todo:
            p=todo.pop()
            if p in seen:continue
            seen.add(p)
            for i,req in enumerate(self.meta[p]["requires_dist"]):
                child,sp,active=dependency(req,env)
                if ignore_conditional and ";" in req:active=False
                decisions.append(dict(parent=p,index=i,requirement=req,child=child,
                    marker_decision="active" if active else "inactive",
                    version_decision="compatible-external-claim" if active else "not-applicable"))
                if active:todo.append(child)
        nodes=[dict(name=k,version=self.meta[k]["version"],filename=self.meta[k]["filename"],
            wheel_sha256=self.meta[k]["wheel_sha256"],metadata_sha256=self.meta[k]["metadata_sha256"],
            python_decision="compatible-external-claim") for k in sorted(seen)]
        tb=json.dumps(t).encode()
        return dict(schema=1,evidence_kind="synthetic",target_sha256=self.b.sha(tb),lock_sha256=self.b.LOCK,
                    nodes=nodes,decisions=decisions,native_scope="unverified",runtime_scope="unverified")
    def args(self,t,r):
        tb=json.dumps(t).encode();rb=json.dumps(r).encode()
        return dict(target_bytes=tb,target_sha256=self.b.sha(tb),receipt_bytes=rb,receipt_sha256=self.b.sha(rb))
    def test_fixed_qwen(self):
        t=self.target();d=self.diag(t)
        self.assertTrue(d["bounded_semantic_consistent"])
        self.assertEqual((len(d["nodes"]),len(d["edges"]),sum(e["active"] for e in d["edges"])),(34,706,43))
        r=validate(**self.args(t,self.receipt(t)))
        self.assertTrue(r["bounded_marker_version_consistent"])
        self.assertFalse(r["selected_closure_verified"])
        self.assertFalse(r["formal_g0_accepted"])
    def test_fixed_bekko(self):
        d=self.diag(self.target("bekko_embedding"))
        self.assertEqual(d["missing_roots"],["onnxruntime"])
        self.assertFalse(d["bounded_semantic_consistent"])
    def test_fixed_historical(self):
        d=self.diag(self.target("historical_admission"))
        self.assertEqual(d["missing_roots"],["charset-normalizer","requests","urllib3"])
        self.assertFalse(d["bounded_semantic_consistent"])
    def test_inactive_mandatory_lie(self):
        t=self.target();r=self.receipt(t,True);a=self.args(t,r)
        self.assertTrue(self.b.validate(**a)["structural_metadata_consistent"])
        with self.assertRaisesRegex(ValueError,"independent node mismatch|independent marker"):
            validate(**a)
    def test_inactive_edge_same_nodes(self):
        t=self.target();r=self.receipt(t)
        # typing-extensions also reachable through other roots; one conditional edge can be falsely omitted.
        for e in r["decisions"]:
            if ";" in e["requirement"] and e["marker_decision"]=="active" and e["child"]=="typing-extensions":
                e.update(marker_decision="inactive",version_decision="not-applicable");break
        else:self.fail("expected conditional typing edge")
        a=self.args(t,r);self.b.validate(**a)
        with self.assertRaisesRegex(ValueError,"independent marker"):
            validate(**a)
    def test_versions(self):
        for v,s,expected in [("2.11.0+cpu",">=2.4",True),("2.11.0+cpu",">2.11.0",False),
            ("2.11.0+cpu","==2.11",True),("1.0.9","==1.*",True),("1.0.9","!=1.*",False),
            ("0.1.2","~=0.1",True),("0.2","~=0.1.2",False),("0.22.2","<=0.23.0,>=0.22.0",True),
            ("0.24.0","<=0.23.0,>=0.22.0",False),("3.12.1","!=3.14.1,>=3.11",True),
            ("3.14.1","!=3.14.1,>=3.11",False),("1.0","(>=1,<2)",True)]:
            with self.subTest(v=v,s=s):self.assertIs(specifier(v,s),expected)
    def test_incompatible_fixed_version(self):
        self.assertFalse(specifier(self.meta["rich"]["version"],"<14,>=10"))
        self.assertFalse(specifier(self.meta["torch"]["version"],"<2.0"))
    def test_marker_precedence(self):
        env=dict(self.target()["environment"],extra="")
        self.assertTrue(marker("python_version == '3.12' or os_name == 'nt' and extra == 'test'",env))
        self.assertFalse(marker("(python_version == '3.12' or os_name == 'nt') and extra == 'test'",env))
        self.assertTrue(marker("platform_machine == 'x86_64' or platform_machine == 'arm64'",env))
        self.assertFalse(marker("python_version < '3.11'",env))
    def test_unknown_not_shortcircuited(self):
        with self.assertRaisesRegex(ValueError,"unknown marker"):
            marker("python_version == '3.12' or mystery == 'x'",self.target()["environment"])
    def test_unsupported(self):
        for s in ("===1","==1.0rc1",">=1!2","==1+abc","~=1","<1.*","!=1,,>=0"):
            with self.subTest(s=s),self.assertRaises(ValueError):specifier("1.0",s)
        for expr in ("python_version in '3.12'","'Linux' == platform_system","os_name > 'a'","python_version == '3.12' junk"):
            with self.subTest(expr=expr),self.assertRaises(ValueError):marker(expr,self.target()["environment"])
        for req in ("x[extra]>=1","x @ https://example.invalid/x"):
            with self.assertRaisesRegex(ValueError,"direct URL/extras"):dependency(req,self.target()["environment"])
    def test_target_pin(self):
        raw=json.dumps(self.target()).encode()
        with self.assertRaisesRegex(ValueError,"target pin"):diagnose(raw,"a"*64)
    def test_target_env(self):
        t=self.target();t["environment"]["python_version"]="3.11"
        with self.assertRaisesRegex(ValueError,"target environment"):self.diag(t)
    def test_actual_mandatory_conditionals(self):
        d=self.diag(self.target())
        active=[(e["parent"],self.meta[e["parent"]]["requires_dist"][e["index"]]) for e in d["edges"] if e["active"] and ";" in self.meta[e["parent"]]["requires_dist"][e["index"]]]
        self.assertEqual(len(active),2)
        self.assertTrue(any("python_version <" in r for _,r in active))
        self.assertTrue(any("platform_machine" in r for _,r in active))

    def test_cli_source_and_profiles(self):
        def run(args,code):
            with redirect_stdout(io.StringIO()) as out:self.assertEqual(main(args),code)
            return json.loads(out.getvalue())
        self.assertEqual(run(["--check-source-pins"],0)["fixed_source_pins_verified"],9)
        with tempfile.TemporaryDirectory(prefix="synthetic-dependency-") as folder:
            tp=Path(folder)/"target.json";rp=Path(folder)/"receipt.json"
            t=self.target();r=self.receipt(t);data=self.args(t,r)
            tp.write_bytes(data["target_bytes"]);rp.write_bytes(data["receipt_bytes"])
            ta=["--target",str(tp),"--target-sha256",data["target_sha256"]]
            ra=["--receipt",str(rp),"--receipt-sha256",data["receipt_sha256"]]
            self.assertTrue(run(["--diagnose",*ta],0)["bounded_semantic_consistent"])
            self.assertTrue(run(["--validate",*ta,*ra],0)["bounded_marker_version_consistent"])
            rp.write_bytes(data["receipt_bytes"]+b" ")
            self.assertFalse(run(["--validate",*ta,*ra],2)["formal_g0_accepted"])
            self.assertFalse(run(["--validate",*ta],2)["selected_closure_verified"])
            for profile in ("bekko_embedding","historical_admission"):
                tb=json.dumps(self.target(profile)).encode()
                tp.write_bytes(tb)
                d=run(["--diagnose","--target",str(tp),"--target-sha256",self.b.sha(tb)],2)
                self.assertTrue(d["missing_roots"])
                self.assertFalse(d["actual_install_verified"])

if __name__=="__main__":unittest.main()


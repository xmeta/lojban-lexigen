"""Exercise actual fixed #96 and G0 metadata validators; synthetic inputs only."""
import base64
import copy
from contextlib import ExitStack,redirect_stdout,redirect_stderr
import io
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import product_runtime_admission_v2 as a

FIXTURE="tools/test_g0_model_runtime_rights_receipt.py"
FIXTURE_PIN=("3fbc404a7815a9ccb4a3381b640b2fe39a54f83e",
             "26c44b4ba1df01fd0c1b81941568e1c50f30177a426f7261d3fc9761c4704e3c")


def prior_fixture():
    raw=a.fixed_read(FIXTURE,FIXTURE_PIN)
    model=a.fixed_module(a.MODEL)
    f=types.ModuleType("_fixed_model_runtime_receipt_fixture")
    f.__file__=str(a.ROOT/FIXTURE)
    # The original fixture imports the model verifier. Supply only the
    # already verified isolated module; its own nested loaders stay intact.
    with patch.dict(sys.modules,{"g0_model_runtime_rights_receipt":model}):
        exec(compile(raw,f.__file__,"exec",dont_inherit=True),f.__dict__)
    f.Tests.setUpClass()
    instance=f.Tests();instance.setUp()
    return instance


def reseal_policy(args,**changes):
    p=dict(schema=1,scope=a.SCOPE,evidence_kind=a.parse(args["selection_bytes"])["evidence_kind"],
           model_profile=a.parse(args["selection_bytes"])["profile"],
           dependency_profile=a.parse(args["target_bytes"])["profile"],authorization_state="not-authorized",
           selection_sha256=args["selection_sha256"],claim_pins=dict(args["claim_pins"]),
           target_sha256=args["target_sha256"],receipt_sha256=args["receipt_sha256"],residual_sha256=a.RESIDUAL_SHA)
    p.update(changes)
    args["policy_bytes"]=a.canonical(p);args["policy_sha256"]=a.sha(args["policy_bytes"])
    return args


def fixture_inputs(profile="qwen/0.6b"):
    """Return actual #96 synthetic inputs and separately pinned policy."""
    f=prior_fixture()
    if profile=="qwen/0.6b":
        f.qwen()
    elif profile!="bekko/a8m":
        raise ValueError("fixture profile")
    d=f.dep_inputs()
    if profile=="bekko/a8m":
        # Deliberately incomplete dependency receipt: the fixed root census
        # includes onnxruntime, but the lock does not. No success is claimed.
        target=a.parse(d["target_bytes"])
        runtime=a.fixed_g0()[2]
        target["profile"]="bekko_embedding"
        target["roots"]=sorted(runtime["dependency_source_linkage"]["bekko_embedding"]["runtime_roots"])
        d["target_bytes"]=a.canonical(target);d["target_sha256"]=a.sha(d["target_bytes"])
        receipt=a.parse(d["receipt_bytes"]);receipt["target_sha256"]=d["target_sha256"]
        d["receipt_bytes"]=a.canonical(receipt);d["receipt_sha256"]=a.sha(d["receipt_bytes"])
    return reseal_policy(dict(f.args(),**d))


def replace_doc(args,key,doc):
    args[key+"_bytes"]=a.canonical(doc);args[key+"_sha256"]=a.sha(args[key+"_bytes"])


class Tests(unittest.TestCase):
    def setUp(self):
        self.args=fixture_inputs()
    def check(self,args=None):
        with ExitStack() as stack:
            for owner,name in ((subprocess,"Popen"),(socket,"socket"),(sqlite3,"connect")):
                stack.enter_context(patch.object(owner,name,side_effect=AssertionError("operational access")))
            return a.evaluate(**(self.args if args is None else args))
    def blocked(self,result):
        self.assertEqual(result["status"],"BLOCKED")
        self.assertEqual(set(result["gates"]),set(a.GATES))
        self.assertTrue(all(x["status"]=="blocked" for x in result["gates"].values()))
        self.assertTrue(all(result[k] is False for k in a.FALSE_FLAGS))
        self.assertEqual(result["runtime_input_binding_sha256"],a.sha(a.canonical(result["runtime_input_binding"])))
    def test_actual_joint(self):
        before=copy.deepcopy(self.args)
        out=self.check()
        self.blocked(out)
        self.assertTrue(out["joint_metadata_consistent"])
        self.assertEqual(out["model_profile"],"qwen/0.6b")
        self.assertEqual(out["dependency_profile"],"qwen_generation")
        self.assertEqual(out["evidence_kind"],"synthetic")
        self.assertEqual(len(out["g0_document_sha256"]),14)
        self.assertEqual(out["model_runtime_metadata"]["selected_wheel_metadata_identity_count"],34)
        self.assertEqual(out["model_runtime_metadata"]["provenance_ledger_metadata_identity_count"],35)
        self.assertEqual(out["model_runtime_metadata"]["dependency_semantics"]["marker_checks"],706)
        self.assertEqual(out["model_runtime_metadata"]["selected_wheel_execution_permissions"],0)
        self.assertEqual(self.args,before)
    def test_no_dispatch(self):
        with self.assertRaisesRegex(ValueError,"execution blocked"):
            a.require_execution(**self.args)
        with self.assertRaises(TypeError):
            a.require_execution(**self.args,operation=lambda: self.fail("operation dispatched"))
    def test_policy_adversarial_resealed(self):
        for change in ({"authorization_state":"authorized"},{"evidence_kind":"external-claim"},
                       {"model_profile":"qwen/1.7b"},{"dependency_profile":"bekko_embedding"},
                       {"scope":"production execution"},{"residual_sha256":"1"*64},
                       {"selection_sha256":"2"*64},{"claim_pins":{}},{"schema":True},
                       {"formal_g0_accepted":True}):
            with self.subTest(change=change):
                args=reseal_policy(copy.deepcopy(self.args),**change)
                with self.assertRaises(ValueError):self.check(args)
    def test_claim_mutations_resealed(self):
        key=next(k for k in self.args["claim_bytes"] if k.endswith("|execute"))
        for change in ({"decision":"deny"},{"decision":"unknown"},{"profile":"qwen/1.7b"},
                       {"selection_sha256":"1"*64},{"purpose":"redistribute"}):
            with self.subTest(change=change):
                args=copy.deepcopy(self.args);c=a.parse(args["claim_bytes"][key]);c.update(change)
                args["claim_bytes"][key]=a.canonical(c);args["claim_pins"][key]=a.sha(args["claim_bytes"][key])
                reseal_policy(args)
                with self.assertRaises(ValueError):self.check(args)
    def test_coherent_external_label_never_promotes(self):
        args=copy.deepcopy(self.args);selection=a.parse(args["selection_bytes"])
        selection["evidence_kind"]="external-claim";replace_doc(args,"selection",selection)
        receipt=a.parse(args["receipt_bytes"]);receipt["evidence_kind"]="external-claim"
        replace_doc(args,"receipt",receipt)
        for key,data in args["claim_bytes"].items():
            c=a.parse(data);c["evidence_kind"]="external-claim";c["selection_sha256"]=args["selection_sha256"]
            if c.get("decision") is not None:c["decision"]="allow"
            args["claim_bytes"][key]=a.canonical(c);args["claim_pins"][key]=a.sha(args["claim_bytes"][key])
        out=self.check(reseal_policy(args));self.blocked(out)
        self.assertTrue(out["joint_metadata_consistent"])
        self.assertEqual(out["evidence_kind"],"external-claim")
        self.assertIs(out["synthetic_origin_excluded"],False)
    def test_dependency_mutations_resealed(self):
        for change in ("target_sha256","wheel_sha256","version"):
            with self.subTest(change=change):
                args=copy.deepcopy(self.args);r=a.parse(args["receipt_bytes"])
                if change=="target_sha256":r[change]="1"*64
                else:r["nodes"][0][change]="1"*64 if change=="wheel_sha256" else "99.0"
                replace_doc(args,"receipt",r);reseal_policy(args)
                with self.assertRaises(ValueError):self.check(args)
    def test_bekko_missing_root(self):
        out=self.check(fixture_inputs("bekko/a8m"));self.blocked(out)
        self.assertFalse(out["joint_metadata_consistent"]);self.assertIsNone(out["model_runtime_metadata"])
        self.assertEqual(out["dependency_rejection"],"missing_profile_roots")
        self.assertIn("onnxruntime_missing_from_fixed_lock",{x["code"] for x in out["blockers"]})
    def test_preexecution_pin(self):
        for name in a.SOURCE_PINS:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();(root/"tools").mkdir()
                (root/name).write_bytes(b'raise AssertionError("untrusted source executed")\n')
                with patch.object(a,"ROOT",root),patch("builtins.compile",side_effect=AssertionError("compile")) as comp,patch("builtins.exec",side_effect=AssertionError("exec")) as exe:
                    with self.assertRaisesRegex(ValueError,"fixed source/evidence pin"):a.fixed_module(name)
                    comp.assert_not_called();exe.assert_not_called()
    def test_shadowed_modules(self):
        fake=types.ModuleType("g0_model_runtime_rights_receipt")
        fake.runtime_profile_check=lambda **kwargs:self.fail("shadowed verifier")
        with patch.dict(sys.modules,{"g0_model_runtime_rights_receipt":fake,
                    "_fixed_g0_model_runtime_rights_receipt":fake,
                    "verify_g0_runtime_acceptance":fake,"_fixed_verify_g0_runtime_acceptance":fake}):
            self.blocked(self.check())
    def test_residual_source_tamper(self):
        # Fixed verifier must reject a changed residual file before using it;
        # only temporary metadata, never alter the actual fixed evidence.
        raw=a.fixed_read(a.RESIDUAL,(a.DOC_BLOBS["residual"],a.RESIDUAL_SHA))
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();p=root/a.RESIDUAL;p.parent.mkdir(parents=True)
            p.write_bytes(raw+b" ")
            with patch.object(a,"ROOT",root):
                with self.assertRaisesRegex(ValueError,"fixed source/evidence pin"):
                    a.fixed_read(a.RESIDUAL,(a.DOC_BLOBS["residual"],a.RESIDUAL_SHA))
    def test_cli(self):
        args=self.args
        enc=lambda b:base64.b64encode(b).decode("ascii")
        d={key:enc(args[key+"_bytes"]) for key in ("policy","selection","target","receipt")}
        d.update({key:args[key] for key in ("policy_sha256","selection_sha256","target_sha256","receipt_sha256","claim_pins")})
        d["claims"]={k:enc(v) for k,v in args["claim_bytes"].items()}
        raw=a.canonical(d)
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"bundle.json";path.write_bytes(raw)
            argv=["--bundle",str(path),"--bundle-sha256",a.sha(raw)]
            with redirect_stdout(io.StringIO()) as buf:self.assertEqual(a.main(argv),2)
            self.blocked(json.loads(buf.getvalue()))
            self.assertEqual(path.read_bytes(),raw)
            with redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                a.main(argv+["--operation","execute"])
            path.write_bytes(raw+b" ")
            with redirect_stdout(io.StringIO()) as buf:self.assertEqual(a.main(argv),1)
            result=json.loads(buf.getvalue());self.assertEqual(result["status"],"REJECTED")
            self.assertTrue(all(result[k] is False for k in a.FALSE_FLAGS))


if __name__=="__main__":unittest.main()

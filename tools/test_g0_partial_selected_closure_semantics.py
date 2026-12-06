"""Use exact existing joint admission Bekko fixture, no operational access."""
import copy
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from contextlib import ExitStack
from unittest.mock import patch

import g0_partial_selected_closure_semantics as p

RUNTIME="tools/product_runtime_admission_v2.py"
FIXTURE="tools/test_product_runtime_admission_v2.py"
RUNTIME_PIN=("a5df3586a0d577d22a0e27b4d766e6326708e6e6",
             "6a951423f993063213c620281f5e4f0964db1b09f77fe4560e9d7e8ba8a547bc")
FIXTURE_PIN=("eeb5a5650738e673a32ea3fabed3bf4c330a821f",
             "2a8f7af0a81a80fb2a01286d42f97fd65b5ac3b9b646b0f372d6651be25fe9bb")


def actual_fixture():
    # Both fixed source bytes checked before either is executed. The exact
    # #97 fixture has its own fixed #96/#95 nested fixture loaders.
    sources={n:p.read_pinned(p.ROOT/n,h) for n,h in ((RUNTIME,RUNTIME_PIN),(FIXTURE,FIXTURE_PIN))}
    runtime=types.ModuleType("_fixed_partial_runtime")
    runtime.__file__=str(p.ROOT/RUNTIME)
    exec(compile(sources[RUNTIME],runtime.__file__,"exec",dont_inherit=True),runtime.__dict__)
    f=types.ModuleType("_fixed_partial_runtime_fixture");f.__file__=str(p.ROOT/FIXTURE)
    with patch.dict(sys.modules,{"product_runtime_admission_v2":runtime}):
        exec(compile(sources[FIXTURE],f.__file__,"exec",dont_inherit=True),f.__dict__)
    return f


def only_receipts(args):
    return {k:v for k,v in args.items() if k in
            ("receipt_bytes","receipt_sha256","target_bytes","target_sha256")}


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f=actual_fixture()
        cls.bekko=only_receipts(cls.f.fixture_inputs("bekko/a8m"))
        cls.qwen=only_receipts(cls.f.fixture_inputs())
    def setUp(self):self.args=copy.deepcopy(self.bekko)
    def check(self,args=None):
        with ExitStack() as st:
            for owner,name in ((subprocess,"Popen"),(socket,"socket"),(sqlite3,"connect")):
                st.enter_context(patch.object(owner,name,side_effect=AssertionError("operational access")))
            return p.validate(**(self.args if args is None else args))
    def changed(self,change):
        a=copy.deepcopy(self.args);r=json.loads(a["receipt_bytes"]);change(r)
        self.f.replace_doc(a,"receipt",r)
        return a
    def reject(self,change,reason):
        with self.assertRaisesRegex(ValueError,reason):self.check(self.changed(change))
    def test_actual_bekko_partial(self):
        out=self.check()
        self.assertEqual(out["profile"],"bekko_embedding")
        self.assertTrue(out["supplied_metadata_consistent"])
        self.assertTrue(out["bounded_marker_version_consistent"])
        self.assertEqual(out["missing_fixed_roots"],["onnxruntime"])
        self.assertIn("onnxruntime",out["missing_selected_roots"])
        self.assertGreater(len(out["unreachable_supplied_nodes"]),0)
        self.assertEqual(len(out["reachable_supplied_nodes"])+len(out["unreachable_supplied_nodes"]),34)
        self.assertEqual(out["selected_nodes"],34)
        self.assertEqual(out["requires_python_checks"],34)
        self.assertEqual(out["marker_checks"],706)
        self.assertEqual(out["active_version_checks"],43)
        self.assertEqual(out["inactive_version_not_evaluated"],663)
        self.assertEqual(out["inactive_dependency_extras_not_evaluated"],29)
        self.assertEqual(out["inactive_prerelease_constraints_not_evaluated"],5)
        self.assertTrue(all(out[k] is False for k in p.FLAGS))
        self.assertEqual(len(out["source_sha256"]),10)
        self.assertEqual(self.args,self.bekko)
        print("partial fixture census:",json.dumps({k:out[k] for k in (
            "missing_fixed_roots","missing_selected_roots","reachable_supplied_nodes",
            "unreachable_supplied_nodes","selected_nodes","marker_checks","active_version_checks")},sort_keys=True))
    def test_full_profile_not_partial(self):
        with self.assertRaisesRegex(ValueError,"requires missing fixed profile roots"):self.check(self.qwen)
    def test_edge_census_and_binding(self):
        self.reject(lambda r:r["decisions"].pop(),"edge census")
        self.reject(lambda r:r["decisions"].append(copy.deepcopy(r["decisions"][0])),"edge census")
        self.reject(lambda r:r["decisions"].__setitem__(1,copy.deepcopy(r["decisions"][0])),"unknown/duplicate edge")
        self.reject(lambda r:r["decisions"][0].update(index=True),"edge identity")
        self.reject(lambda r:r["decisions"][0].update(child="fabricated"),"semantic child mismatch")
        self.reject(lambda r:r["decisions"][0].update(requirement="numpy @ https://invalid.example/x"),"unknown/duplicate edge")
    def test_coherent_marker_mutations(self):
        def false_inactive(r):
            e=next(e for e in r["decisions"] if e["parent"]=="anyio" and e["child"]=="typing-extensions")
            e.update(marker_decision="inactive",version_decision="not-applicable")
        def false_active(r):
            e=next(e for e in r["decisions"] if e["marker_decision"]=="inactive" and e["child"]=="numpy"
                   and "[" not in e["requirement"].split(";",1)[0])
            e.update(marker_decision="active",version_decision="compatible-external-claim")
        self.reject(false_inactive,"marker decision mismatch")
        self.reject(false_active,"marker decision mismatch")
    def test_version_and_missing_active_child(self):
        self.reject(lambda r:next(e for e in r["decisions"] if e["marker_decision"]=="active").update(
            version_decision="verified"),"unresolved version")
        self.reject(lambda r:next(e for e in r["decisions"] if e["marker_decision"]=="inactive").update(
            version_decision="compatible-external-claim"),"inactive version")
        self.reject(lambda r:r["nodes"][0].update(version="99.0"),"artifact identity")
        def missing(r):
            child=next(e["child"] for e in r["decisions"] if e["marker_decision"]=="active" and e["child"]!=e["parent"])
            r["nodes"]=[n for n in r["nodes"] if n["name"]!=child]
            r["decisions"]=[e for e in r["decisions"] if e["parent"]!=child]
        self.reject(missing,"missing active child")
    def test_claims_and_target_mutations(self):
        for key,val,reason in (("native_scope","verified","native/runtime promotion"),
            ("runtime_scope","verified","native/runtime promotion"),("schema",True,"receipt binding"),
            ("evidence_kind","real","receipt binding"),("execution_permission",True,"schema")):
            with self.subTest(key=key):self.reject(lambda r:r.update({key:val}),reason)
        self.reject(lambda r:r["nodes"][0].update(python_decision="verified"),"Requires-Python unresolved")
        self.reject(lambda r:r["nodes"].append(copy.deepcopy(r["nodes"][0])),"unknown/duplicate node")
        def retarget(change):
            a=copy.deepcopy(self.args);t=json.loads(a["target_bytes"]);change(t)
            self.f.replace_doc(a,"target",t)
            r=json.loads(a["receipt_bytes"]);r["target_sha256"]=a["target_sha256"]
            self.f.replace_doc(a,"receipt",r)
            return a
        for change,reason in ((lambda t:t.update(extras={"onnxruntime":["x"]}),"extras unsupported"),
                             (lambda t:t["roots"].remove("onnxruntime"),"root census"),
                             (lambda t:t["environment"].update(python_full_version="3.12.9999999999",
                                  implementation_version="3.12.9999999999"),"unsupported release version")):
            with self.assertRaisesRegex(ValueError,reason):self.check(retarget(change))
        a=copy.deepcopy(self.args);a["receipt_sha256"]="1"*64
        with self.assertRaisesRegex(ValueError,"external pin"):self.check(a)
    def test_unsupported_fixed_semantic_primitives(self):
        s=p.load_semantics();env=json.loads(self.args["target_bytes"])["environment"]
        for req in ("numpy @ https://invalid.example/x","numpy[foo]>=1",
                    "numpy>=1.0a1","numpy===1","numpy; python_version in '3.12'",
                    "numpy; extra == 'x' and nonexistent == 'y'"):
            with self.subTest(req=req),self.assertRaises(ValueError):s.declaration(req,env)
        self.assertFalse(s.matches_version("1.2",s.parse_specs(">=2.0")))
        # A changed literal cannot be injected by repinning a receipt.
        self.reject(lambda r:r["decisions"][0].update(requirement="numpy>=9999"),"unknown/duplicate edge")
    def test_source_preexecution_and_shadow(self):
        for damaged in p.PINS:
            with self.subTest(path=damaged),tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();(root/"tools").mkdir()
                for path,pin in p.PINS.items():
                    data=p.read_pinned(p.ROOT/path,pin)
                    (root/path).write_bytes(data if path!=damaged else b'raise AssertionError("tampered source executed")\n')
                with patch.object(p,"ROOT",root),patch("builtins.compile",side_effect=AssertionError("compiled")) as comp, \
                    patch("builtins.exec",side_effect=AssertionError("executed")) as exe:
                    with self.assertRaisesRegex(ValueError,"partial source pin"):p.load_semantics()
                    comp.assert_not_called();exe.assert_not_called()
        fake=types.ModuleType("g0_selected_closure_semantics")
        fake.validate=lambda **kw:self.fail("shadow verifier")
        with patch.dict(sys.modules,{"g0_selected_closure_semantics":fake,
                    "_fixed_partial_receipt_semantics":fake,"g0_selected_closure_receipt":fake}):
            self.assertTrue(self.check()["supplied_metadata_consistent"])


if __name__=="__main__":unittest.main()

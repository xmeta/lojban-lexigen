"""Fixed public metadata + original synthetic structural receipt fixture."""
import copy
import io
import json
from contextlib import redirect_stdout,redirect_stderr
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

import g0_selected_closure_semantics as s

b=s.base
# Reuse the exact old fixture without executing a second unpinned import of
# the structural validator. The temporary module binding is test-only.
fixture_path=s.ROOT/"tools/test_g0_selected_closure_receipt.py"
fixture_bytes=s.pinned_source(fixture_path,(
    "0882bde20ac96e39358ff26cef610f945282a0bf",
    "67c3bbe8eb5985e431ff6248598de20e05527afbb707579e7dc1f4a149047cb9"))
original=types.ModuleType("_fixed_closure_receipt_fixture")
original.__file__=str(fixture_path)
with patch.dict(sys.modules,{"g0_selected_closure_receipt":b}):
    exec(compile(fixture_bytes,str(fixture_path),"exec",dont_inherit=True),original.__dict__)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        original.Tests.setUpClass()

    def setUp(self):
        self.f=original.Tests()
        self.f.setUp()

    def positive(self):
        # Preserve the frozen structural fixture; independently enumerate the
        # only active conditional declarations for this specific target.
        f=self.f
        selected={n["name"] for n in f.r["nodes"]}
        active={"anyio":'typing_extensions>=4.5; python_version < "3.13"',
                "huggingface-hub":'hf-xet<2.0.0,>=1.4.3; platform_machine == "x86_64" or platform_machine == "amd64" or platform_machine == "AMD64" or platform_machine == "arm64" or platform_machine == "aarch64"'}
        for parent,req in active.items():
            edge=next(e for e in f.r["decisions"] if e["parent"]==parent and e["requirement"]==req)
            edge.update(marker_decision="active",version_decision="compatible-external-claim")
            child=edge["child"]
            if child not in selected:
                m=f.meta[child]
                f.r["nodes"].append(dict(name=child,version=m["version"],filename=m["filename"],
                    wheel_sha256=m["wheel_sha256"],metadata_sha256=m["metadata_sha256"],
                    python_decision="compatible-external-claim"))
                # hf-xet's sole declaration is a test extra; independent of
                # the semantic evaluator and checked against the literal.
                self.assertEqual(m["requires_dist"],["pytest ; extra == 'tests'"])
                f.r["decisions"].append(dict(parent=child,index=0,requirement=m["requires_dist"][0],
                    child="pytest",marker_decision="inactive",version_decision="not-applicable"))
                selected.add(child)
        return f.args()

    def test_fixed_full_receipt(self):
        args=self.positive()
        with patch.object(b,"validate",wraps=b.validate) as actual:
            result=s.validate(**args)
            actual.assert_called_once_with(**args)
        self.assertTrue(result["bounded_marker_version_consistent"])
        self.assertEqual(result["requires_python_checks"],result["selected_nodes"])
        self.assertEqual(result["marker_checks"],result["declaration_edges"])
        self.assertEqual(result["active_version_checks"],result["active_declaration_edges"])
        self.assertGreater(result["inactive_dependency_extras_not_evaluated"],0)
        self.assertGreater(result["inactive_prerelease_constraints_not_evaluated"],0)
        for k,v in result.items():
            if type(v) is bool and k not in ("structural_metadata_consistent","bounded_marker_version_consistent"):
                self.assertFalse(v,k)
        print("fixed fixture census:",json.dumps({k:v for k,v in result.items() if type(v) is int},sort_keys=True))

    def test_pinned_loader_never_executes_tampered_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();tools=root/"tools";tools.mkdir()
            path=tools/"g0_selected_closure_receipt.py"
            # A valid Python source with an observable exception if executed.
            path.write_bytes(b'raise AssertionError("tampered source executed")\n')
            with patch("builtins.compile",side_effect=AssertionError("compiled unpinned source")) as compiled, \
                 patch("builtins.exec",side_effect=AssertionError("executed unpinned source")) as executed:
                with self.assertRaisesRegex(ValueError,"semantic validator source pin"):
                    s.load_base(root)
                compiled.assert_not_called();executed.assert_not_called()
            path.write_bytes(b"x"*(s.SOURCE_LIMIT+1))
            with self.assertRaisesRegex(ValueError,"source path/size"):s.load_base(root)

    def test_pinned_loader_isolated_and_postcheck(self):
        fake=types.ModuleType("g0_selected_closure_receipt")
        fake.validate=lambda **kw: self.fail("shadowed validator executed")
        # Neither the public import name nor the isolated module name may
        # redirect the loader. It must execute the verified source bytes.
        with patch.dict(sys.modules,{"g0_selected_closure_receipt":fake,
                                     "_fixed_g0_selected_closure_receipt":fake}):
            loaded=s.load_base(s.ROOT)
            self.assertIsNot(loaded,fake)
            self.assertEqual(loaded.ROOT,s.ROOT)
            self.assertTrue(loaded.validate(**self.positive())["structural_metadata_consistent"])
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();tools=root/"tools";tools.mkdir()
            path=tools/"g0_selected_closure_receipt.py"
            path.write_bytes(s.pinned_source(s.ROOT/"tools/g0_selected_closure_receipt.py",s.FIXED_VALIDATOR))
            loaded=s.load_base(root)
            with patch.object(s,"ROOT",root),patch.object(s,"base",loaded):
                s.source_pin()
                path.write_bytes(b'raise AssertionError("replacement executed")\n')
                with self.assertRaisesRegex(ValueError,"semantic validator source pin"):s.source_pin()

    def test_fixed_loader_path_census(self):
        with patch.object(b,"fixed_read",wraps=b.fixed_read) as read:
            b.load_fixed()
        self.assertEqual([call.args[0] for call in read.call_args_list],list(b.PINS))
        self.assertEqual(len(b.PINS),8)

    def test_structural_positive_semantic_negative(self):
        args=self.f.args()
        self.assertTrue(b.validate(**args)["structural_metadata_consistent"])
        with self.assertRaisesRegex(ValueError,"marker decision mismatch"):s.validate(**args)

    def test_false_active_claim(self):
        self.positive()
        # Existing selected numpy appears in inactive optional dependencies:
        # flip one without introducing any unreachable/missing node.
        e=next(e for e in self.f.r["decisions"] if e["child"]=="numpy" and e["marker_decision"]=="inactive"
               and "[" not in e["requirement"].split(";")[0])
        e.update(marker_decision="active",version_decision="compatible-external-claim")
        args=self.f.args()
        self.assertTrue(b.validate(**args)["structural_metadata_consistent"])
        with self.assertRaisesRegex(ValueError,"marker decision mismatch"):s.validate(**args)

    def test_false_inactive_claim(self):
        self.positive()
        e=next(e for e in self.f.r["decisions"] if e["parent"]=="anyio" and e["child"]=="typing-extensions")
        e.update(marker_decision="inactive",version_decision="not-applicable")
        args=self.f.args()
        self.assertTrue(b.validate(**args)["structural_metadata_consistent"])
        with self.assertRaisesRegex(ValueError,"marker decision mismatch"):s.validate(**args)

    def test_version_and_python_mismatch(self):
        args=self.positive()
        nodes,meta,profiles=b.load_fixed()
        # Synthetic adversarial semantic unit: keep original structural
        # validator and original fixed evidence check on the first load.
        # Alter only the second load to exercise independent decisions.
        # This is NOT a positive result or a substitute for fixed-pin checks.
        for kind in ("python","edge"):
            bad=copy.deepcopy(meta)
            if kind=="python":
                bad["torch"]["requires_python"]=">=3.13"
                expected="Requires-Python mismatch"
                second=(nodes,bad,profiles)
            else:
                changed=copy.deepcopy(nodes)
                changed["idna"]["version"]="2.7"
                expected="version decision mismatch"
                second=(changed,meta,profiles)
            with patch.object(b,"load_fixed",side_effect=[(nodes,meta,profiles),second]):
                with self.assertRaisesRegex(ValueError,expected):s.validate(**args)
        # Actual external receipt tampering is rejected by the fixed identity
        # gate, before a semantic comparison can use the altered version.
        self.f.r["nodes"][0]["version"]="999.0"
        with self.assertRaisesRegex(ValueError,"artifact identity"):s.validate(**self.f.args())

    def test_numeric_versions(self):
        for version,spec,expected in (
            ("1.0.0","==1",True),("1.0","!=1.0.0",False),("1.10","<1.9",False),
            ("0.1.2","~=0.1",True),("0.2","~=0.1.0",False),("1.2.3","==1.2.*",True),
            ("1.3","!=1.2.*",True),("1.2","==1.2.0.*",True),("1.0.9","==1.*",True),
            ("3.12.1",">=3.11,!=3.14.1",True),("3.12.1","(>=3.12,<3.12.1)",False),
            ("2.11.0+cpu","",True)):
            with self.subTest(version=version,spec=spec):
                self.assertEqual(s.matches_version(version,s.parse_specs(spec)),expected)
        for version,spec in (("1.0a1",">=1"),("1.0","!=1.0a1"),("1.0.post1",">=1"),
                             ("1!1.0",">=1"),("1.0.dev1",""),("2.11.0+cpu",">=2"),
                             ("1.0","===1.0"),("1.0",">=1.*"),("1.0","~=1"),("1.0","==1*")):
            with self.subTest(version=version,spec=spec),self.assertRaises(ValueError):
                s.matches_version(version,s.parse_specs(spec))

    def test_marker_grammar_and_dormant_constraints(self):
        env=self.f.t["environment"]
        for expression,value in (
            ('python_version < "3.13" and extra == "test"',False),
            ('platform_machine == "x86_64" or platform_system == "Windows" and extra == "x"',True),
            ('(platform_machine == "x86_64" or platform_system == "Windows") and extra == "x"',False),
            ('python_full_version >= "3.12.1" and python_version == "3.12.0"',True),
            ('extra == ""',True)):
            self.assertEqual(s.Marker(expression,env).evaluate(),value)
        for req in ("pkg[extra]",'pkg[extra]; extra == ""',"pkg @ https://example.invalid/x",
                    'pkg @ https://example.invalid/x; extra == "x"',"pkg>=1.0a1",
                    'pkg; extra == "x" and unknown == "x"','pkg; platform_system == "Linux" or unknown == "x"',
                    'pkg; python_version in "3.12"','pkg; "3.12" == python_version',
                    'pkg; platform_system > "Linux"','pkg; platform_release == "fixture"',
                    'pkg; python_version == "3.12" garbage','pkg; (python_version == "3.12"',
                    'pkg===1; extra == "x"','pkg[foo,,bar]; extra == "x"'):
            with self.subTest(req=req),self.assertRaises(ValueError):s.declaration(req,env)
        self.assertEqual(s.declaration("pkg[extra]>=1.0a1; extra == 'test'",env)[1],False)

    def test_pin_and_cli(self):
        args=self.positive()
        with self.assertRaisesRegex(ValueError,"external pin"):
            s.validate(**dict(args,target_sha256="1"*64))
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp)/"receipt.json";t=Path(tmp)/"target.json"
            r.write_bytes(args["receipt_bytes"]);t.write_bytes(args["target_bytes"])
            cmd=["--receipt",str(r),"--receipt-sha256",args["receipt_sha256"],
                 "--target",str(t),"--target-sha256",args["target_sha256"]]
            with redirect_stdout(io.StringIO()) as out:self.assertEqual(s.main(cmd),0)
            self.assertTrue(json.loads(out.getvalue())["bounded_marker_version_consistent"])
            self.assertEqual(r.read_bytes(),args["receipt_bytes"]);self.assertEqual(t.read_bytes(),args["target_bytes"])
            t.write_bytes(t.read_bytes()+b" ")
            with redirect_stdout(io.StringIO()) as out,redirect_stderr(io.StringIO()):
                self.assertEqual(s.main(cmd),1)
            self.assertEqual(out.getvalue(),"")


if __name__=="__main__":unittest.main()

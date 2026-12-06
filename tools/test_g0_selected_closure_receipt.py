"""Synthetic resolution claims over fixed public declarations, not a solver."""
import copy
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import stat
from g0_selected_closure_receipt import validate, load_fixed, sha, norm, LIMIT, bounded_read, fixed_read

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nodes,cls.meta,cls.profiles=load_fixed()

    def setUp(self):
        self.t=dict(schema=1,profile="qwen_generation",target="linux-x86_64-cp312",
            environment=dict(implementation_name="cpython",implementation_version="3.12.1",
            os_name="posix",platform_machine="x86_64",platform_python_implementation="CPython",
            platform_release="fixture",platform_system="Linux",platform_version="fixture",
            python_full_version="3.12.1",python_version="3.12",sys_platform="linux"),
            roots=self.profiles["qwen_generation"][:],extras={})
        # Deliberately synthetic: conditional declarations are not evaluated.
        # Traverse unconditional dependencies only; this is NOT a real solution.
        seen=set(self.t["roots"]); todo=list(seen);edges=[]
        while todo:
            p=todo.pop()
            for i,req in enumerate(self.meta[p]["requires_dist"]):
                child=norm(re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)",req).group(1))
                active=";" not in req
                edges.append(dict(parent=p,index=i,requirement=req,child=child,
                    marker_decision="active" if active else "inactive",
                    version_decision="compatible-external-claim" if active else "not-applicable"))
                if active and child not in seen:
                    seen.add(child);todo.append(child)
        self.r=dict(schema=1,evidence_kind="synthetic",lock_sha256="22728ba50b9cc6dc0f359742b024feacac251678e1e42660240b5c5d66c1d8ab",
            nodes=[dict(name=k,version=self.meta[k]["version"],filename=self.meta[k]["filename"],
            wheel_sha256=self.meta[k]["wheel_sha256"],metadata_sha256=self.meta[k]["metadata_sha256"],
            python_decision="compatible-external-claim") for k in sorted(seen)],
            decisions=edges,native_scope="unverified",runtime_scope="unverified")
    def args(self):
        tb=json.dumps(self.t).encode()
        r=copy.deepcopy(self.r);r.setdefault("target_sha256",sha(tb))
        rb=json.dumps(r).encode()
        return dict(receipt_bytes=rb,receipt_sha256=sha(rb),target_bytes=tb,target_sha256=sha(tb))
    def check(self,**kw):
        args=self.args();args.update(kw);return validate(**args)
    def bad(self,reason):
        with self.assertRaisesRegex(ValueError,reason):self.check()
    def test_positive(self):
        x=self.check()
        self.assertTrue(x["structural_metadata_consistent"])
        self.assertEqual(x["evidence_kind"],"synthetic")
        for k,v in x.items():
            if type(v) is bool and k!="structural_metadata_consistent":self.assertIs(v,False)
        self.assertEqual(x["selected_nodes"],len(self.r["nodes"]))
        self.assertEqual(x["declaration_edges"],len(self.r["decisions"]))
    def test_external_pin(self):
        with self.assertRaisesRegex(ValueError,"external pin"):self.check(target_sha256="1"*64)
    def test_profile(self):
        self.t["profile"]="unknown";self.bad("target/profile")
    def test_target(self):
        self.t["environment"]["python_version"]="3.13";self.bad("target environment")
    def test_missing_roots(self):
        self.t["roots"].pop();self.bad("root census")
    def test_bekko_gap(self):
        self.t["profile"]="bekko_embedding";self.t["roots"]=self.profiles["bekko_embedding"];self.bad("missing profile roots")
    def test_historical_gap(self):
        self.t["profile"]="historical_admission";self.t["roots"]=self.profiles["historical_admission"];self.bad("missing profile roots")
    def test_extras(self):
        self.t["extras"]={"torch":["fixture"]};self.bad("extras unsupported")
    def test_artifact(self):
        self.r["nodes"][0]["wheel_sha256"]="1"*64;self.bad("artifact identity")
    def test_metadata(self):
        self.r["nodes"][0]["metadata_sha256"]="1"*64;self.bad("artifact identity")
    def test_python(self):
        self.r["nodes"][0]["python_decision"]="unknown";self.bad("Requires-Python")
    def test_duplicate_node(self):
        self.r["nodes"][1]=self.r["nodes"][0];self.bad("unknown/duplicate node")
    def test_missing_edge(self):
        self.r["decisions"].pop();self.bad("edge census")
    def test_duplicate_edge(self):
        self.r["decisions"][1]=self.r["decisions"][0];self.bad("unknown/duplicate edge")
    def test_unknown_edge(self):
        self.r["decisions"][0]["index"]=999999;self.bad("unknown/duplicate edge")
    def test_destination(self):
        self.r["decisions"][0]["child"]="unknown";self.bad("edge destination")
    def test_marker_unknown(self):
        self.r["decisions"][0]["marker_decision"]="unknown";self.bad("unresolved marker")
    def test_version_unknown(self):
        next(e for e in self.r["decisions"] if e["marker_decision"]=="active")["version_decision"]="unknown";self.bad("unresolved version")
    def test_unconditional_inactive(self):
        next(e for e in self.r["decisions"] if ";" not in e["requirement"])["marker_decision"]="inactive";self.bad("unconditional edge inactive")
    def test_native(self):
        self.r["native_scope"]="verified";self.bad("native/runtime promotion")
    def test_unknown_claim(self):
        self.r["formal_g0_accepted"]=True;self.bad("schema")
    def test_extraneous_node(self):
        selected={n["name"] for n in self.r["nodes"]}
        k=next(k for k in self.meta if k not in selected and all(";" in req for req in self.meta[k]["requires_dist"]))
        m=self.meta[k];self.r["nodes"].append(dict(name=k,version=m["version"],filename=m["filename"],wheel_sha256=m["wheel_sha256"],metadata_sha256=m["metadata_sha256"],python_decision="compatible-external-claim"))
        for i,req in enumerate(m["requires_dist"]):
            child=norm(re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9_.-]*)",req).group(1))
            self.r["decisions"].append(dict(parent=k,index=i,requirement=req,child=child,
                marker_decision="inactive",version_decision="not-applicable"))
        self.bad("extraneous unreachable nodes")
    def test_duplicate_json(self):
        b=b'{"schema":1,"schema":1}'
        with self.assertRaisesRegex(ValueError,"duplicate JSON key"):self.check(receipt_bytes=b,receipt_sha256=sha(b))

    def test_input_type_size(self):
        for key in ("receipt_bytes","target_bytes"):
            for value in ("{}",bytearray(b"{}"),b"",b"x"*(LIMIT+1)):
                with self.subTest(key=key,value_type=type(value)):
                    with self.assertRaisesRegex(ValueError,"metadata size/type"):
                        self.check(**{key:value})

    def test_fixed_path(self):
        for path in ("../outside.json","tools/unknown.json"):
            with self.assertRaisesRegex(ValueError,"fixed source path"):
                fixed_read(path)

    def test_bounded_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture.json"
            for raw in (b"",b"x"*(LIMIT+1)):
                p.write_bytes(raw)
                with self.assertRaisesRegex(ValueError,"metadata file size/type"):
                    bounded_read(p)
            with self.assertRaisesRegex(ValueError,"metadata file size/type"):
                bounded_read(Path(tmp))

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture.json";p.write_bytes(b"{}")
            link=Path(tmp)/"link.json"
            try: link.symlink_to(p)
            except (OSError,NotImplementedError):
                self.skipTest("symlink creation unavailable")
            with self.assertRaisesRegex(ValueError,"symlink/reparse"):
                bounded_read(link)

    def test_symlink_and_reparse_rejection_without_privilege(self):
        # Exercise the real pre-open check even on hosts that prohibit link creation.
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"fixture.json"
            for mode,attrs in ((stat.S_IFLNK,0),(stat.S_IFDIR,0x400)):
                with patch.object(Path,"lstat",return_value=SimpleNamespace(st_mode=mode,st_file_attributes=attrs)), patch("os.open",side_effect=AssertionError("must not open link")):
                    with self.assertRaisesRegex(ValueError,"symlink/reparse"):
                        bounded_read(p)

    def cli(self,*args):
        script=Path(__file__).with_name("g0_selected_closure_receipt.py")
        return subprocess.run([sys.executable,"-B","-S",str(script),*map(str,args)],
                              capture_output=True,text=True,timeout=30)

    def test_cli_source_pins(self):
        r=self.cli("--check-source-pins")
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout)["fixed_source_pins_verified"],8)
        self.assertNotEqual(self.cli("--check-source-pins","--receipt","unused.json").returncode,0)

    def test_cli_metadata(self):
        a=self.args()
        with tempfile.TemporaryDirectory() as tmp:
            r=Path(tmp)/"receipt.json";t=Path(tmp)/"target.json"
            r.write_bytes(a["receipt_bytes"]);t.write_bytes(a["target_bytes"])
            cmd=["--receipt",r,"--receipt-sha256",a["receipt_sha256"],
                 "--target",t,"--target-sha256",a["target_sha256"]]
            out=self.cli(*cmd)
            self.assertEqual(out.returncode,0,out.stderr)
            self.assertEqual(json.loads(out.stdout)["evidence_kind"],"synthetic")
            self.assertNotEqual(self.cli(*cmd[:-2]).returncode,0)
            r.write_bytes(a["receipt_bytes"]+b" ")
            out=self.cli(*cmd)
            self.assertNotEqual(out.returncode,0)
            self.assertEqual(out.stdout,"")
            self.assertNotEqual(r.read_bytes(),a["receipt_bytes"])

if __name__=="__main__":unittest.main()


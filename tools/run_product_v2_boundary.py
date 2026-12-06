"""Pinned entrypoint for v2 admission denial, review preparation and public tests.

Run with python -I -B -S. The interpreter and this entrypoint are the trust
boundary; CI pins the entrypoint itself. Never dispatches operational code.
"""
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
GUARD_PIN = ("16db20d4ab25bbdff2392c1d029705aeac17a1f3",
             "12bfd8099b1dc2262fe7327e8a5a4c82a0d5b2e9190218e43143a637bf633b1f")
NEW = {
    "product_runtime_admission_v2": ("a5df3586a0d577d22a0e27b4d766e6326708e6e6","6a951423f993063213c620281f5e4f0964db1b09f77fe4560e9d7e8ba8a547bc"),
    "test_product_runtime_admission_v2": ("eeb5a5650738e673a32ea3fabed3bf4c330a821f","2a8f7af0a81a80fb2a01286d42f97fd65b5ac3b9b646b0f372d6651be25fe9bb"),
    "product_user_session_v2": ("7ba3da11b1a9d8b4314c53f74cc6694a5cc8c9ac","c1c51fb692b3c133779f5811460776dbfddd002437682e677d9de9111974dd15"),
    "test_product_user_session_v2": ("086ce1549f7cec17b4cac5a24442d67722975c3f","01a4a213699adfee7b0d8876aa34de971642da472c5e7199e9d98a5815bdad43"),
    "product_v2_execution_boundary": ("77a7436f22fb0f8f9e35ea310c5017fd473992dc","30f1a9572b6485e10feebf2e2311a63e04b33ef9b862dff08d8ebb3b63cf0bd5"),
    "test_product_v2_execution_boundary": ("024619bd4a4d90753cf49561e02510603940d38f","6d85b14124afa4d48c5e736e024132ccd36d76c4fa7827b28ca9a5f51b20f9a9"),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def load_guard():
    """Verify the exact existing launcher before executing its source."""
    path = ROOT/"tools/run_pinned_public_quality_v2.py"
    for part in (*reversed(path.parents),path):
        s = part.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not (getattr(s,"st_file_attributes",0)&0x400),
                "guard link/reparse")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 2**20 and path.resolve()==path,
            "guard regular file")
    identity = lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,"st_file_attributes",0))
    flags = os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as stream:
        opened = os.fstat(stream.fileno())
        require(identity(opened)==identity(before),"guard changed")
        raw = stream.read(2**20+1)
        after = os.fstat(stream.fileno())
        require(identity(opened)==identity(after) and opened.st_ctime_ns==after.st_ctime_ns
                and len(raw)==opened.st_size,"guard changed")
    final=path.lstat()
    require(identity(final)==identity(before) and before.st_ctime_ns==final.st_ctime_ns,"guard changed")
    require((hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
             hashlib.sha256(raw).hexdigest())==GUARD_PIN,"guard source pin")
    mod=types.ModuleType("_fixed_public_quality_guard")
    mod.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),mod.__dict__)
    require(mod.ROOT==ROOT,"guard origin")
    return mod


class Once(argparse.Action):
    def __call__(self,parser,namespace,values,option_string=None):
        if getattr(namespace,self.dest,None) is not None:
            parser.error("duplicate option")
        setattr(namespace,self.dest,values)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    modes=p.add_mutually_exclusive_group(required=True)
    modes.add_argument("--self-test",action="store_true")
    modes.add_argument("--preflight",action="store_true",help="validate action/runtime metadata; always deny")
    modes.add_argument("--review-session",action="store_true",help="Japanese review and explicit consent preparation; no writes")
    p.add_argument("--bundle",type=Path,action=Once)
    p.add_argument("--bundle-sha256",action=Once)
    p.add_argument("--packet",type=Path,action=Once)
    p.add_argument("--packet-sha256",action=Once)
    a=p.parse_args(argv)
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use python -I -B -S")
    if a.self_test:
        require(all(x is None for x in (a.bundle,a.bundle_sha256,a.packet,a.packet_sha256)),
                "self-test takes no evidence arguments")
    else:
        require(a.bundle is not None and a.bundle_sha256 is not None,"bundle and independent pin required")
        require((a.packet is not None and a.packet_sha256 is not None) if a.review_session
                else (a.packet is None and a.packet_sha256 is None),"packet arguments")
    try:
        g=load_guard()
        if a.preflight:
            pins={k:NEW[k] for k in ("product_runtime_admission_v2","product_v2_execution_boundary")}
        else:
            pins=dict(g.PINS,**g.REVIEW_PINS,**NEW)
        finder=g.install(ROOT,pins)
        try:
            if a.self_test:
                tests=unittest.TestSuite()
                for name in ("test_product_runtime_admission_v2","test_product_user_session_v2",
                             "test_product_v2_execution_boundary"):
                    tests.addTests(unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(name)))
                print(json.dumps(dict(captured_public_python_sources=len(pins),formal_g0_accepted=False)),flush=True)
                return 0 if unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful() else 1
            v=importlib.import_module("product_v2_execution_boundary")
            r=importlib.import_module("product_runtime_admission_v2")
            raw=r.bounded_read(a.bundle,r.BUNDLE_LIMIT)
            if a.preflight:
                return v.cli(raw,a.bundle_sha256)
            inputs=r.bundle_args(raw,a.bundle_sha256)
            require(r.bounded_read(a.bundle,r.BUNDLE_LIMIT)==raw,"bundle changed")
            return v.review_cli(a.packet,a.packet_sha256,inputs)
        finally:
            sys.meta_path.remove(finder)
    except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError,OverflowError) as exc:
        print(json.dumps(dict(execution_authorized=False,mutation_authorized=False,
                              operation_capability=False,formal_g0_accepted=False,error=type(exc).__name__)))
        return 2


if __name__=="__main__":
    sys.exit(main())

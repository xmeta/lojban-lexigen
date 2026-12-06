"""Pinned v2 service entrypoint. Production routes always deny; synthetic demo only.

Use python -I -B -S. This launcher and trusted interpreter form the source
trust boundary. No legacy execution, arbitrary database path or callback.
"""
import argparse
import importlib
import hashlib
import json
from pathlib import Path
import os
import stat
import sys
import types
import unittest

ROOT=Path(__file__).resolve().parents[1]
PRIOR=("12f558c4fabdb4548509eff01a802851048c1d42","a86f8f00a0a57bb769bfdb6958dabfb5ecf55bb480ef2d9cd1656512191e10c3")
NEW={
    "product_synthetic_transaction_v2":("cae6d54e822d07426e1c0f2cee98ccdf06263717","722f824f02cc12905d4218ef7eb9d5d0c352527a85e9932b2e2a42f25abf1856"),
    "test_product_synthetic_transaction_v2":("dd78bf171cfdeab8274fece5e91520e5b74fa623","7ddcd852e573d36266bdf9835115ac5cbd0e1ffba3d345b98103e23529b82e9f"),
    "product_v2_route_gate":("1475cde634e4b6f12548629967f3c323f0ddb1c9","4fe5d9eae88494dd75e7720a2b0dfaefcec8e00e18703d7e4ec9a9a69b84db53"),
    "test_product_v2_route_gate":("f2d9ddbc1058d16e36aa7535674c037470ec5732","2a378f764507b9ccfb21f13b09dcd6c69c0565951a69f8a6fc6051b2f25a38ae"),
    "product_v2_authorized_service":("b4a30e92279898bc2c1fa634be97ced184eb1490","7aeb0d4725cae6341c1595d99e1ff193bb421d8fb5a417e245aa7e9fa85d6f51"),
    "test_product_v2_authorized_service":("6cbeea7c7a4334401646a673c453041fb6de55a2","2c74e2633788aeecafd717cc9a7030f44d03a118bafd83ed47c335f0c695a5ab"),
}


def require(ok,reason):
    if not ok:raise ValueError(reason)


def fixed_prior():
    path=ROOT/"tools/run_product_v2_boundary.py"
    for part in (*reversed(path.parents),path):
        s=part.lstat()
        require(not stat.S_ISLNK(s.st_mode) and not(getattr(s,"st_file_attributes",0)&0x400),"prior link/reparse")
    before=path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=2**20 and path.resolve()==path,"prior regular file")
    identity=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,getattr(s,"st_file_attributes",0))
    flags=os.O_RDONLY|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    with os.fdopen(os.open(path,flags),"rb") as stream:
        opened=os.fstat(stream.fileno())
        require(identity(opened)==identity(before),"prior changed")
        raw=stream.read(2**20+1)
        after=os.fstat(stream.fileno())
        require(identity(opened)==identity(after) and opened.st_ctime_ns==after.st_ctime_ns and len(raw)==opened.st_size,"prior changed")
    final=path.lstat()
    require(identity(before)==identity(final) and before.st_ctime_ns==final.st_ctime_ns,"prior changed")
    require((hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),hashlib.sha256(raw).hexdigest())==PRIOR,"prior source pin")
    mod=types.ModuleType("_fixed_product_v2_boundary_launcher")
    mod.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),mod.__dict__)
    require(mod.ROOT==ROOT,"prior origin")
    return mod


class Once(argparse.Action):
    def __call__(self,parser,namespace,values,option_string=None):
        if getattr(namespace,self.dest,None) is not None:parser.error("duplicate option")
        setattr(namespace,self.dest,values)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--self-test",action="store_true")
    modes.add_argument("--synthetic-demo",action="store_true",help="fixed public fixture, separate consent, temporary SQLite only")
    modes.add_argument("--route",choices=("resolve","adopt","edit","revoke"),action=Once)
    parser.add_argument("--bundle",type=Path,action=Once)
    parser.add_argument("--bundle-sha256",action=Once)
    args=parser.parse_args(argv)
    try:
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"use python -I -B -S")
        require((args.bundle is not None and args.bundle_sha256 is not None) if args.route else
                (args.bundle is None and args.bundle_sha256 is None),"route bundle arguments")
        prior=fixed_prior()
        g=prior.load_guard()
        pins=dict(g.PINS,**g.REVIEW_PINS,**prior.NEW,**NEW)
        finder=g.install(ROOT,pins)
        try:
            if args.self_test:
                suite=unittest.TestSuite()
                for name in ("test_product_synthetic_transaction_v2","test_product_v2_route_gate","test_product_v2_authorized_service"):
                    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(name)))
                print(json.dumps(dict(captured_public_python_sources=len(pins),formal_g0_accepted=False)),flush=True)
                return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
            if args.synthetic_demo:
                fixture=importlib.import_module("test_product_v2_authorized_service")
                print("公開合成fixture専用。本番操作・利用者認証ではありません。")
                def confirm(i,display,proposal):
                    print(display);print(proposal)
                    return input("合成操作に限り実行する場合は「同意」と入力: ")=="同意"
                def observe(i,result):
                    if result is None:print("拒否。以降の合成操作は実行しません。")
                    else:print("合成操作完了: "+result["operation"]+" / 版 "+str(result["revision"]))
                completed=fixture.demo(confirm,observe)
                print("一時fixture終了。本番DB変更なし。")
                return 0 if completed==3 else 2
            runtime=importlib.import_module("product_runtime_admission_v2")
            raw=runtime.bounded_read(args.bundle,4*2**20)
            if args.route=="resolve":
                gate=importlib.import_module("product_v2_route_gate")
                return gate.route_bundle(args.route,raw,args.bundle_sha256)
            service=importlib.import_module("product_v2_authorized_service")
            service.production_route(args.route,raw,args.bundle_sha256)
            raise PermissionError("unexpected return denied")
        finally:
            sys.meta_path.remove(finder)
    except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError,OverflowError,EOFError,KeyboardInterrupt) as exc:
        print(json.dumps(dict(production_authorized=False,execution_authorized=False,mutation_authorized=False,
            formal_g0_accepted=False,dispatched=False,error=type(exc).__name__)))
        return 2


if __name__=="__main__":
    sys.exit(main())

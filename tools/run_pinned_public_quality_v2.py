"""Isolated launcher for the existing public-synthetic v2 quality regression.

Trust boundary: Python standard library and this launcher (pinned in CI).
Capture exact public project source bytes before any project import, and
compile only the captured bytes. No wheel, runtime, dictionary or model
access, no new operational entry point. This is not a Python sandbox.
Run with python -I -B -S; the existing regression creates only fixtures.
"""
import argparse
import hashlib
import importlib.abc
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE = "bda2675a1f63341d378ea9e8c2f60e98bec27938"
ROOT = Path(__file__).resolve().parents[1]
LIMIT = 2**20
PINS = {
    "bekko_reference": ("f2384a27b275efda22cda94be0992b6c4882cdfa", "8b75aec7c32e9a0ea66aa672708f6bcf6b0e773a1b7690efb7765379c492b081"),
    "custodian_aggregate_reference": ("cb9276281171bf5d547778519d2e895866879d3d", "14820414abe71e6e061bf550fa514876bb5e66db034a787f284609905fda849a"),
    "custodian_observation_reference": ("9b630202a72909c171a50a3678e59a73206543fd", "22136141e2e4dc9625967ebea511c0a257695ac42de6f8a38e009404df3a9302"),
    "custodian_result_builder": ("01538e8c2748e842926bb9a8bac9807479fd19c2", "75d084af61df7e92abb6363dab2285605c851cf23286ca50fb3d6cc98779bcb8"),
    "eval_exposure_audit": ("f19d70c19da59dec031dd214ea0fd5d64b1e9d57", "e3647f208de06d8da34e21f922ca58b81c35c4621e857337ca8162e4d2651c7e"),
    "g0_measurement_plan_preflight": ("38c76d4164038dee40b35ec54a2a1464d6bb81db", "365b49f2bc469fbb8dbb83b26f4c07f5d0b4063ba34ad0306eab6c7e4f7950a2"),
    "g0_selected_answer_preflight": ("d79a3c0c654ac74ceec7060ccc2028d3515b9763", "f13117658e8efddc86ca7b4e0a1fd0acef54304d56434fcf0513cd0162a94368"),
    "grouped_metric_reference": ("4c4186b1eee6034f170a41265da6f046d1e56f95", "efd2e1ddc9eb0559e69281dffa6035004382f7ff1027f0e2637573abfa286da5"),
    "lexical_latency": ("887c35b624a49a0138f0e9ddc2aac1416a45d624", "b201d1b2d5ea36a1087d315948fc4460d3ed371dd987c03e75b03f56f368308d"),
    "local_semantic": ("ca02d72960266b93b66e19ab04487259b1b3d87d", "3020bb26132370b5ee7e391810ea8eff2693c971282d5bfba83e818f1bc97da1"),
    "native_lexical_cold_v4": ("ca51733e74f5354f019b8ccc850020981bd23ca2", "63d71f5c5600bfd85d97a7164c534a684b39d226c205749a2e7acd612831148d"),
    "native_product_build": ("0d3ee8d720e8bc7effbe975f0bb4b221fc1f3732", "e1ac46e9cd5ceac1fc813ce114da213dd0f8f5cd9289b4a701355da0a1a929da"),
    "native_product_lookup_measure": ("39a134e4230e8ced6c8f945fb83145b85f7c9bad", "43b563153a11ffb3dfa1c14c3f08eabe3c6e8747d95b3795811592638d09e473"),
    "native_runtime_acquire": ("f10c4a0ded8520e5da3864f0878e6b9ba5bfd4d7", "7c29bc2b158b1b5124e0b4ffb94285153fc20275303e86082b19887674795eb3"),
    "native_runtime_admitted_inference": ("a66beaa2439bfc1d9b7641fcf5b53eb93bef0bfb", "855cd581b6fb14a1e6da02c1c8473cf394c358b00cc0fbb1db27ed3190a62496"),
    "native_runtime_admitted_install": ("aaef896f515ff6900c0f63f72a32fd98dcf7470d", "ef656e019927d2d831220e924c04743038fd75e59906a8d95eaba489a52d2a4d"),
    "native_runtime_audit_receipt": ("5854b0777bcf9bf5cc9baf79a02768680599532e", "ff86b340dc93860e3718cb8eed3a0a833cb3731cda4b7c9d00a105b9f60629bf"),
    "native_runtime_audit_receipt_v2": ("e3f662d779153628b4a4ae7062a1f0e63b2fca21", "49135e203ff4e7a521e82bf038110d7ff8717c143c0d1ad7758d76de318f1364"),
    "native_runtime_audit_resume": ("7ca88f46f7321521c5d3c9de45cdc9859d2fa4a4", "9d27027917a3655a7c808c4df328cc0e98b94d62e23731f4fa086527b395d60a"),
    "native_runtime_audit_v4": ("9ab5c93f20e8413f9fb08b56cf783c987bd68cdd", "195ffcb99749a930e138a0e1e32464a64ee7318297ae9a0e63cb31cdd8a0f88e"),
    "native_runtime_closure": ("432cb20dd5c04c3edefabb63845b55a0dc70dd50", "9465d899c4082f893dab9ce2810047028ef58edaeae07d090a24878151f2ac3c"),
    "native_runtime_closure_v2": ("19f9f8fc93710fa36029f287809b543ea461832d", "1941a6a2653fc992c84dc518a777f5224ca488093412ce2609b403ad286c9a3c"),
    "native_runtime_closure_v3": ("2d79723869492e132901928b226a678d170b9980", "cb7bbb27df2dffed465116985ebf0fa7a61114e8f8282c880386e1d5d3e7d1fc"),
    "native_runtime_current_q_install": ("4663333de0baac81ffebce00002ffe0a013240fe", "74215f59242deecf5410dd588091fd2772ecb05c246d02aebf40f67e2eaac1d8"),
    "native_runtime_inference_acceptance": ("c482b023987d9996de9352ea7f043a0475e6dced", "4d6780096046c772b9f150ea0a1c9d9bb01e022c3db6961316bd3682a3b09545"),
    "native_runtime_install": ("dfa48e17f0aa9d54e92e6b5031ae91e4a3619979", "e10e9059958d3349c5e1bdcf650c564432f0e56acc669796848bbdfc7a758e6f"),
    "native_runtime_raw_inference": ("16e5ff4c3f3d14a15876bb58f1103ed6cb4be36c", "94344cdd22670e8bd9e16d850f18aa9368dee70b937d390fa2936edc84151770"),
    "native_runtime_rights_handoff": ("4eec656d9293ce1a57ae2907b0f9de65e5ab2cdf", "a72e19799d8f8727602ad820a532b0e10b901c1b5728ae037ef45bf0b07f87ac"),
    "native_runtime_supply": ("72f967b552372694f9b0a1510342af992a93683a", "efd550ed0ff2ea33d35dcc70d83793d8855178a184413fdedbc697c3aa398ccd"),
    "native_runtime_supply_v2": ("36628dcdb61df6e606fc08ad9edd4e3a8b08c050", "e2edc2189d77d43a41c220fec100842997ed432e9d160397635e128666c1f3da"),
    "native_runtime_venv": ("767cce9ac8ce6ccc2c0fb5781922c86447a5f574", "5b066acbf463a7de684be70f262e18af43f709a86d8464a9b7b80edbba80e5d3"),
    "native_runtime_venv_v2": ("991f8a31b17c697d58c194e34e4cc721c85b1177", "2bb289d9d6fb1955c39af24e2e72aa06eace199f3a805bede94411c89829d2fc"),
    "native_runtime_venv_v3": ("506f539c73e02c8723c27baecc89275bb6b78201", "1598785bfaef1ad55125fd5042818ddb97d539e0a26ebf4a8233ca3bf94a16d0"),
    "native_runtime_wheelhouse": ("69b39e31e65558a5af7dfb240648673681584811", "33d1c946c07596260568e2c3a443f5f2fcc3ff2653e62f832cafcb51cb642d3e"),
    "native_worker_raw": ("ae2d52ba13bf0048305e0f4cadffad6d93aa1422", "d6065e540f68e1fcf9e8b4437c9ca63335d1d52970757674e4fd0f8d4afa1933"),
    "offline_qwen_native": ("8dd4715f6a6dfed47d178f28a9f85b6122eb275b", "0073ad55189f34c7881b745cc00d0524f506c4d170dff6ae87b7ac6cc5a20193"),
    "offline_slice_k_semantic": ("e83d5c8c2f1e70ca95d8aafdad89a3a00f0e292a", "7aa86a4a66cbf54eebf5e8a84a9cffc010381d3efa95661ce9bc2fa062704641"),
    "offline_slice_m_replay": ("41b074e6085aa9b51d9080dafe052896b383b77b", "624197d31c215a7d908a7a3bd4a8bcba25366227ff3254f13742a8640774c17e"),
    "openvino_reference": ("e5dbd893da92d2bdf62b044e54e09c337f26d1f4", "386a4fbf174cee92cfb835244b7d113b3b6247819a8c615e24de72115c1a90fa"),
    "preflight_approval_trust_v2": ("7598ed19fdf48dccc3d75d94fb72386bb8f173b7", "ef03ef5ce23d5d190e7320365797da375e62a92b94c7cabc385ef742e4ce0e96"),
    "preregistration_preflight": ("adddff21e0f45918c19bf6a1a1ccaa22c6d06a9b", "3320e0c432f3b08bdd0dc2848346f7e92269acc7c93e905c89a1e4aea5e9ae6e"),
    "product_native_decision_replay": ("0bc0ea431d12a91de365e7d0f33c3209cb513b78", "daa9936fe88bbc318343c7cf852796f64fe2ded065dbee4f8b409073539669c0"),
    "product_native_user_adoption": ("f1784b1a1852dbb59f9494c2a4b38e1c7858608c", "4fadc953ae4a435d27e7bb1bd4f6f6f6e43299943856bdb7889f2efa3c4880c9"),
    "product_native_user_lifecycle": ("59f496446a4d2e063dafd833c03e1a07ac47b8b3", "21275818c90b9d1a67149060ab0380c92d9d0fd49c81323f64d0e6aaa8969d1f"),
    "product_user_adoption_v2": ("858acdbefdc1fa344657f7f2ec760917d715cf76", "974ec54e38dae59bf4d36159ad237f8f8e7169d1529c64e5b4259da038ca231b"),
    "product_user_lifecycle_v2": ("6875428f73e50e4064eb05cf1d03bd23a7609e82", "dd814258ffd832bc6f3c5b8397f7390377fb07e90fea4dd91324390165329656"),
    "product_user_query": ("f33e18fe4dd2b85e5cfbe56cbfac04a16cee527c", "8d65d8b8d985f033740450f0870f2dfc981b337aa94694ea480822c214f5cad3"),
    "product_user_query_dismissal_v2": ("a4278d62097d66b0d3e1285f339f5bd6e0871367", "a113216f750d905cd6a4d896aef9d0c859c606133d8b294df1b35f73997808a3"),
    "product_user_query_resolve_v2": ("f3a3f5191e31d175a696bffb6d1db2ec06735912", "cf78a8f016a8929917beb231311e4b2dc604669ae783610b51fe840c191f5e5d"),
    "product_workflow_admission": ("baf1692979b917ae5c65576ad72720a80f06d439", "84b18805a16e925fe714a3fff06040639db5f04af55259be34a89a86fb16c1c1"),
    "product_workflow_checkpointed": ("3cb6a14575df88893f72f99ecb08b8f767a1df97", "c259ec41e6789d1e56a2e6f14b737bc10e01da24ba3839b7b1cc50a532cabdcb"),
    "product_workflow_checkpoints": ("c5f783cd28693944516aed2d73e11e81a6980b23", "dd8b08d4abfca277776cc740b9dcd2833cbcca8ddd4b89df3c21d9ce47fc40af"),
    "product_workflow_regression": ("36b5af08b69ddb38db7d8be1649f48c6060682c4", "bf727e56c3ed3dd36bc0c8208145281a2f552ef36099cb021f5f8feaeceb02f2"),
    "product_workflow_replay": ("1eca0d3e7de9228ea00e511e72e00b1757381010", "8b3cfdd28985c5b4cb92d675160348c80d87f90a5f300e462aca6d1f1e529dde"),
    "public_evaluation_result": ("78860d30609546d4a5d1b295903fd36131a20384", "5c41c50a09443d4acdc14caaa61096fa882946e8c81c87540c262bddd33b3ea7"),
    "test_full_receipt_approval_trust_v2": ("b4f89b1dde9763c275bbc214cf0f27bcbf17c279", "01259b74c212c767e379a8ff55725a0681b4710f014c90d435c38ef3ab6abdac"),
    "test_g0_measurement_plan_preflight": ("492df10e9a85579aaf12a81247825943cbf7560c", "26cdf260b8aef8a9c12b566bc4b41eec4e9f7e3609cf55211d282e2fd90da24e"),
    "test_preflight_approval_trust_v2": ("4f84605a1c4b543e289e23985d17ccd47454abb1", "1a31dd404b39911d0f35144e0df6db55b07584cf33e491e5d928d0d61c788de4"),
    "test_product_user_adoption_v2": ("f1e2e4965b1a3ae115756db93e9c561e038d67ad", "5e3cc2593d294fea1c29c95c934bbaeded42b53d29a28c9bcbce4d3b9fd82be4"),
    "test_product_user_lifecycle_v2": ("103feed237cc6465a2e32a23ded25029f9e9974c", "8137473468f980c2b7b5442b3a129f698d552839ab353c1df6f6ab7c285bba0f"),
    "test_product_user_query_dismissal_v2": ("124ab22ae198ec0abe2d761b65b62288059c3026", "4dd6c98fd0a1ff131e63a59b7eea7bde59f2621cc65f00eae8a813d1b094f89f"),
    "test_product_user_query_resolve_v2": ("3d9dac27dd184d207db47eeaeba814a94345a1c7", "13e88b4e7380048d845412750ab00166c72f035adcd2a1e93e106d6404b94376"),
    "test_verify_product_quality_chain_v2": ("93b284527d86822dca50f415966f7a97c80293ed", "0741b6d80bcb081d11e5d1a8bd18b93f2a944613b8af69653c9582b4291746c0"),
    "test_verify_product_user_chain_v2": ("d2465d7e0387f07702c1d616e6fb8f1f8b5d599b", "337b66865bb2994b341556b0b790554d6babcd8f6888500532b33aa9a3ffda43"),
    "test_verify_product_user_trusted_chain_v2": ("a523b97c4ad820258ee58a31209f89381149cabc", "223b02919870ae2fbcecb12f8e991b9cd63bd59bd6c1f7337962a9d7124473f8"),
    "verify_product_quality_chain_v2": ("d506fec99f2cb69955c59adb3ec1f2749a27aeb6", "1dbe3658799e580679efe0e718ff748349baac0a72f7d3af7531908dc105dde3"),
    "verify_product_user_chain_v2": ("42d35b5e1a6b013610e36cbea8469897717fb1fd", "6e84f0ed0ba2c8df7e95bcda2bf947aad81763db16501b11e89934c026c3b98e"),
    "verify_product_user_trusted_chain_v2": ("4df9b58f7aa8f91fe9842a89baaa654eb100332c", "33d18fdb153f04ee7dd0fc3ce1cb468e241147c4e07c2f08add9454ec24c64a5"),
}


REVIEW_PINS = {
    "product_user_review_view_v2": ("69aed7502baf2c9481e4e8e0a064e1d81e58a696", "54dd2a1953a2e880319c1f97faf540a38a8952ffacd707c8b542197c5c76d321"),
    "test_product_user_review_view_v2": ("101f9a67f9314532944aeafdef49c22ed511575c", "d34be77db619678ce26d7baddf058ff313832faa9a688ac9a8fe71439d75bb2f"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return (hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest(),
            hashlib.sha256(raw).hexdigest())


def read_fixed(path, pin):
    path = Path(os.path.abspath(path))
    for p in (*reversed(path.parents), path):
        info = p.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not
                (getattr(info, "st_file_attributes", 0) & 0x400), "source link/reparse")
    before = path.stat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and 0 < before.st_size <= LIMIT, "source path/type/size")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        require(stat.S_ISREG(opened.st_mode) and os.path.samestat(before, opened),
                "source identity changed")
        raw = stream.read(LIMIT + 1)
        after = os.fstat(stream.fileno())
        require(opened.st_size == after.st_size == len(raw) and
                opened.st_mtime_ns == after.st_mtime_ns and opened.st_ctime_ns == after.st_ctime_ns,
                "source changed while reading")
    final = path.stat()
    require(os.path.samestat(before, final) and before.st_size == final.st_size and
            before.st_mtime_ns == final.st_mtime_ns, "source changed after reading")
    require(digest(raw) == pin, "source pin: " + path.name)
    return raw


def capture(root, pins):
    return {name: read_fixed(root / "tools" / (name + ".py"), pin)
            for name, pin in sorted(pins.items())}


class CapturedSources(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, root, sources):
        self.root = root
        self.sources = dict(sources)

    def find_spec(self, fullname, path=None, target=None):
        if fullname in self.sources:
            require(target is None, "project reload rejected")
            origin = str(self.root / "tools" / (fullname + ".py"))
            spec = importlib.util.spec_from_loader(fullname, self, origin=origin)
            spec.has_location = True
            return spec
        if fullname.split(".")[0] in sys.stdlib_module_names:
            return None
        raise ImportError("unlisted import: " + fullname)

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        name = module.__spec__.name
        raw = self.sources[name]
        exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)


def install(root, pins):
    require(not set(pins).intersection(sys.modules), "preloaded project module")
    sources = capture(root, pins)
    # No compile/exec of any project file before the entire census passes.
    finder = CapturedSources(root, sources)
    sys.meta_path.insert(0, finder)
    return finder


class GuardTests(unittest.TestCase):
    def test_tamper_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "tools").mkdir()
            good = b"raise AssertionError('not yet executed')\n"
            (root / "tools/a.py").write_bytes(good)
            (root / "tools/b.py").write_bytes(b"changed")
            with patch("builtins.compile", side_effect=AssertionError("compiled before all pins")), \
                 patch("builtins.exec", side_effect=AssertionError("executed before all pins")):
                with self.assertRaisesRegex(ValueError, "source pin"):
                    install(root, {"a": digest(good), "b": digest(b"expected")})

    def test_captured_bytes_and_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "tools").mkdir()
            name = "_lexigen_public_guard_fixture"
            path = root / "tools" / (name + ".py")
            raw = b"value = 7\n"
            path.write_bytes(raw)
            finder = install(root, {name: digest(raw)})
            try:
                path.write_bytes(b"raise AssertionError('replacement executed')\n")
                module = importlib.import_module(name)
                self.assertEqual(module.value, 7)
                self.assertEqual(Path(module.__file__), path)
                with self.assertRaisesRegex(ImportError, "unlisted import"):
                    importlib.import_module("_lexigen_unknown_fixture")
                with self.assertRaisesRegex(ValueError, "preloaded project module"):
                    install(root, {name: digest(raw)})
            finally:
                sys.modules.pop(name, None)
                sys.meta_path.remove(finder)

    def test_nonregular_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "tools").mkdir()
            path = root / "tools/a.py"
            path.mkdir()
            with self.assertRaisesRegex(ValueError, "source path/type/size"):
                capture(root, {"a": digest(b"")})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check-source-pins", action="store_true")
    group.add_argument("--self-test", action="store_true")
    group.add_argument("--review-self-test", action="store_true")
    group.add_argument("--quality-help", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use python -I -B -S")
    if args.check_source_pins:
        capture(ROOT, PINS)
        print(json.dumps({"fixed_public_python_sources_verified": len(PINS),
                          "source_revision": BASE, "formal_g0_accepted": False}))
        return 0
    if args.self_test:
        guard = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(GuardTests))
        if not guard.wasSuccessful():
            return 1
    pins = dict(PINS, **REVIEW_PINS) if args.review_self_test else PINS
    finder = install(ROOT, pins)
    try:
        if args.quality_help:
            # Display the existing verifier's CLI, not a misleading usage
            # line suggesting that this bounded regression launcher accepts
            # operational bundle arguments.
            old = sys.argv[0]
            try:
                sys.argv[0] = "verify_product_quality_chain_v2.py"
                return importlib.import_module("verify_product_quality_chain_v2").main(["--help"])
            finally:
                sys.argv[0] = old
        name = "test_product_user_review_view_v2" if args.review_self_test else "test_verify_product_quality_chain_v2"
        tests = importlib.import_module(name)
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(tests))
        return 0 if result.wasSuccessful() else 1
    finally:
        sys.meta_path.remove(finder)


if __name__ == "__main__":
    sys.exit(main())

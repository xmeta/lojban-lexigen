"""Portable synthetic path-policy tests for the unchanged closure v3."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import native_runtime_closure_v3 as v3


def forbidden_parser(*args, **kwargs):
    raise AssertionError("synthetic path fixture must not load the bootstrap parser")


class Tests(unittest.TestCase):
    def test_exact_scope(self):
        v3.Tests("test_exact_scope").test_exact_scope()

    def test_archive_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "setuptools-80.10.2-py3-none-any.whl"
            prefix = "setuptools-80.10.2.dist-info/"
            def check(paths, allow_fixture=False):
                with zipfile.ZipFile(path, "w") as z:
                    z.writestr(prefix+"METADATA", "Metadata-Version: 2.4\nName: setuptools\nVersion: 80.10.2\n\n")
                    z.writestr(prefix+"WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n")
                    for name in paths:
                        z.writestr(name, "fixture")
                raw = path.read_bytes()
                row = dict(name="setuptools", version="80.10.2", filename=path.name,
                           size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
                budget = dict(central_bytes=0, entries=0, declared_unpacked_bytes=0,
                              metadata_bytes=0, requirements=0)
                if allow_fixture:
                    # Test-only seam: simulate the exact authenticated wheel
                    # identity while retaining real ZIP checks and path policy.
                    with patch.object(v3, "pinned_setuptools", return_value=True):
                        return v3.metadata(path,row,budget,forbidden_parser,forbidden_parser)
                return v3.metadata(path,row,budget,forbidden_parser,forbidden_parser)

            self.assertEqual(check([])[0], [])
            paths = sorted(v3.VENDOR_PATHS)
            self.assertEqual(check(paths, True)[0], [])
            with self.assertRaisesRegex(ValueError, "vendor metadata census mismatch"):
                check(paths[:-1], True)
            with self.assertRaisesRegex(ValueError, "foreign distribution metadata"):
                check(paths)
            for foreign in ("other-1.0.dist-info/METADATA",
                            "other-1.0.dist-info/WHEEL",
                            "setuptools/_vendor/unknown-1.0.dist-info/METADATA",
                            "other/_vendor/packaging-26.0.dist-info/WHEEL"):
                with self.subTest(foreign=foreign):
                    with self.assertRaisesRegex(ValueError, "foreign distribution metadata"):
                        check(paths+[foreign], True)
            with self.assertRaisesRegex(ValueError, "unsafe ZIP path"):
                check(paths+["setuptools/_vendor/../other-1.0.dist-info/METADATA"], True)


if __name__ == "__main__":
    unittest.main()

import tempfile
import sys
import os
import shutil
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import g0_numpy_reference_wheel_v3 as n


class Tests(unittest.TestCase):
    def test_unselected_fetch_rejected(self):
        with self.assertRaises(ValueError):
            n.fetch("https://example.invalid/wheel", n.SIZE)

    def test_wrong_metadata(self):
        with self.assertRaises(ValueError):
            n.check_metadata(b"wrong")

    def test_wrong_filename(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "other.whl"
            p.write_bytes(b"x")
            with self.assertRaises(ValueError):
                n.check_archive(p, b"")

    def test_wrong_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / n.FILENAME
            with p.open("wb") as f:
                f.truncate(n.SIZE)
            with self.assertRaisesRegex(ValueError, "wheel digest"):
                n.check_archive(p, b"")

    def test_invalid_operation_and_existing_output_before_fetch(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(n, "fetch", side_effect=AssertionError("fetch")):
            with self.assertRaises(ValueError):
                n.execute("redistribute", Path(tmp) / "new")
            with self.assertRaises(ValueError):
                n.execute("prepare", Path(tmp))

    def test_isolated_numpy_preparation_loads_pinned_rights(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            script = folder / "g0_numpy_reference_wheel_v3.py"
            rights = folder / "g0_selected_rights_v3.py"
            source = Path(__file__).resolve().parent
            shutil.copyfile(source / script.name, script)
            shutil.copyfile(source / rights.name, rights)
            marker = folder / "shadow-executed"
            package = folder / rights.stem
            package.mkdir()
            payload = "from pathlib import Path; Path(" + repr(str(marker)) + ").touch()"
            (package / "__init__.py").write_text(payload, encoding="utf8")
            env = dict(os.environ, PYTHONPATH=str(folder))
            args = [sys.executable, "-I", "-B", "-S", str(script), "--help"]
            result = subprocess.run(args, env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists())
            rights.write_text(payload, encoding="utf8")
            result = subprocess.run(args, env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(marker.exists())

    def test_no_redistribution(self):
        # This is a synthetic policy test, not evidence of real artifact rights.
        with patch.object(n, "check_metadata", return_value=n.LICENSES):
            with self.assertRaisesRegex(ValueError, "outside local-use"):
                n.assessment(b"", "redistribute")


if __name__ == "__main__":
    unittest.main()

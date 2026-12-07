import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_wrong_stage_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "new"
            with patch("sys.argv", ["test", "prepare", str(p), "--authorize", n.ACK["verify"]]):
                with self.assertRaisesRegex(ValueError, "operator authorization"):
                    n.main()
            self.assertFalse(p.exists())

    def test_no_redistribution(self):
        # This is a synthetic policy test, not evidence of real artifact rights.
        with patch.object(n, "check_metadata", return_value=n.LICENSES):
            with self.assertRaisesRegex(ValueError, "outside local-use"):
                n.assessment(b"", "redistribute")


if __name__ == "__main__":
    unittest.main()

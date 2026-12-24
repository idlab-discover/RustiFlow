import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

with patch.dict(os.environ, CAP="test-cap", SEND="test-send", SINK="test-sink"):
    import run


class CampaignTest(unittest.TestCase):
    def test_create_once_inside_report(self):
        with TemporaryDirectory() as root, patch.object(run, "ROOT", Path(root)):
            dest = run.campaign("trace-1")
            self.assertEqual(dest, Path(root) / "report/profiling/accounting/trace-1")
            self.assertTrue(dest.is_dir())
            with self.assertRaises(FileExistsError):
                run.campaign("trace-1")

    def test_reject_paths(self):
        with TemporaryDirectory() as root, patch.object(run, "ROOT", Path(root)):
            for name in ("", ".", "..", "a/b", "../trial", str(Path(root) / "untracked")):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    run.campaign(name)
            self.assertEqual(list(Path(root).iterdir()), [])

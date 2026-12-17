"""Offline checks for Tier 2 selection and measurement sequencing."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from benchmark import campaign, parse_args, prepare


class BenchmarkTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.args = parse_args(["--sender", "sender", "--receiver", "receiver",
                                "--tx", "eth1", "--rx", "eth2", "--workdir", "lab",
                                "--out", str(Path(tmp.name) / "results"), "--rate", "800"])

    @patch("benchmark.query")
    def test_selects_sender_workers_on_a_capable_pair(self, query):
        query.side_effect = ["1 800000 02:00:00:00:00:01", "1 800000 02:00:00:00:00:02", "[2,4]"]
        case = prepare(self.args)
        self.assertEqual((case["cpus"], case["size"], case["burst"], case["repeat"]),
                         ([2, 4], "caida-b", 1, 3))
        self.assertFalse(case["calibrate_only"])

    @patch("benchmark.query")
    def test_rejects_slower_receiver_before_sending(self, query):
        query.side_effect = ["1 800000 02:00:00:00:00:01", "1 200000 02:00:00:00:00:02"]
        with self.assertRaisesRegex(ValueError, "eth2"):
            prepare(self.args)

    @patch("benchmark.prepare")
    @patch("benchmark.trial")
    def test_underload_skips_capture_then_rechecks_live_offer(self, trial, prepare_case):
        self.args.repeat = 2
        trial.side_effect = [dict(qualified=False), dict(qualified=True),
                             dict(qualified=False, reconciled=True)]
        self.assertEqual(campaign(self.args), 2)
        self.assertEqual([call.kwargs["live"] for call in trial.call_args_list],
                         [False, False, True])
        self.assertEqual(prepare_case.call_count, 2)

    @patch("benchmark.prepare")
    @patch("benchmark.trial")
    def test_mismatched_submission_and_export_counts_fail(self, trial, _prepare):
        self.args.repeat = 1
        trial.side_effect = [dict(qualified=True), dict(qualified=True, reconciled=False)]
        self.assertEqual(campaign(self.args), 3)

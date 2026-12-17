"""Offline checks for Tier 2 selection and measurement sequencing."""
from pathlib import Path
from contextlib import nullcontext
import tempfile
import unittest
from unittest.mock import patch

from benchmark import campaign, latency_summary, parse_args, prepare, trial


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

    def test_feature_update_counts_and_age_histogram(self):
        log = ("[INFO] Realtime feature updates before_detach=3100 during_shutdown=5 "
               "stride=1021 samples=3 max_age_us=6 age_us_log2=[0, 1, 2]\n")
        self.assertEqual(latency_summary(log),
                         dict(before_detach=3100, during_shutdown=5, stride=1021,
                              samples=3, max_age_us=6, age_us_log2=[0, 1, 2]))
        for bad in ["", log.replace("samples=3", "samples=4")]:
            with self.assertRaises(RuntimeError):
                latency_summary(bad)

    @patch("benchmark.assess")
    @patch("benchmark.query")
    @patch("benchmark.capture")
    def test_complete_requires_delivery_even_if_reconciled(self, capture, query, assess):
        case = dict(prime=None, receiver="r", sender="s", rx="eth1", worker="helper",
                    seconds=1)
        for sent, missed, dropped, qualified, expected in [
            (100, 0, 0, True, True), (101, 0, 0, True, False), (100, 1, 0, True, False),
            (100, 0, 1, True, False), (100, 0, 0, False, False),
        ]:
            with self.subTest(sent=sent, missed=missed, dropped=dropped, qualified=qualified):
                query.side_effect = ["", f'{{"sent": {sent}}}', ""]
                capture.return_value = nullcontext(dict(exported=100, csv_packets=102,
                                                        matched=102 + dropped, submitted=102,
                                                        ring_dropped=dropped))
                assess.return_value = dict(qualified=qualified, buffer_misses=missed)
                with patch("builtins.print"):
                    result = trial(case, self.args.out.with_name(f"{sent}-{missed}-{dropped}-{qualified}"), live=True)
                self.assertTrue(result["reconciled"])
                self.assertEqual(result["complete"], expected)

    @patch("benchmark.query")
    def test_jumbo_requires_mtu_on_both_ports(self, query):
        self.args.size = "jumbo"
        query.side_effect = ["1 800000 02:00:00:00:00:01", "9000",
                             "1 800000 02:00:00:00:00:02", "1500"]
        with self.assertRaisesRegex(ValueError, "eth2 requires MTU 9000"):
            prepare(self.args)

from contextlib import nullcontext, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from parallel import aggregate, lanes, trial
from benchmark import refresh_during


class ParallelTests(unittest.TestCase):
    def setUp(self):
        self.shared = ("--sender a --receiver b --workdir w --out run --rate 1 --size 1518 "
                       "--verbs-flows 100 --lane a0 b0 - 0,1 0,2 1").split()

    def test_disjoint_lane_masks(self):
        settings = lanes(self.shared + "--rotate-mib 64 --lane a1 b1 fe80::1 2,3 3,4 5".split())
        self.assertEqual([a.rotate_mib for a in settings], [64, 64])
        self.assertEqual([(a.cpus, a.receiver_mask, a.prime) for a in settings],
                         [([0, 1], [0, 2, 1], None), ([2, 3], [3, 4, 5], "fe80::1")])

    def test_reverse_refresh_requires_every_lane_to_have_a_prime(self):
        opts = self.shared + "--refresh-prime-at 2".split()
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            lanes(opts)
        opts[opts.index("-")] = "fe80::1"
        settings = lanes(opts + "--lane a1 b1 fe80::2 2,3 3,4 5".split())
        self.assertEqual([a.refresh_prime_at for a in settings], [2, 2])

    @patch("benchmark.refresh_prime")
    def test_refresh_evidence_follows_lane_order_and_skips_calibration(self, ping):
        ping.side_effect = lambda case, stop, start: dict(ok=case["rx"] == "b0")
        cases = [dict(refresh_prime_at=1, rx=f"b{i}", capture=i != 1) for i in range(3)]
        with refresh_during(cases) as records:
            pass
        self.assertEqual((ping.call_count, records), (2, [dict(ok=True), None, dict(ok=False)]))

    def test_reject_conflicts_before_contacting_hosts(self):
        for lane in ["a0 b1 - 2 3 4", "a1 b0 - 2 3 4", "a1 b1 - 1 3 4",
                     "a1 b1 - 2 1 3", "a1 b1 - 2 4 4", "a1 b1 - 2 3 0"]:
            with self.subTest(lane=lane), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                lanes(self.shared + ["--lane"] + lane.split())

    def test_span_includes_skew_and_rejects_nonoverlap(self):
        tx = dict(sent=100, completed=100, generated=100, post_batch=10,
                  completion_events=10, start_ns=0, finish_ns=1000000000,
                  counters=dict(tx_packets_phy=100))
        rx = dict(rx_packets_phy=100, rx_bytes_phy=6400)
        live = dict(qualified=True, complete=True, reconciled=True, exported=100)
        other = dict(tx, start_ns=1000000000, finish_ns=2000000000)
        result = aggregate([tx, other], [rx, rx], [live, live], 1)
        self.assertEqual(result, dict(aggregate_gbps=16800 * 8e-9 / 2, mpps=.0001,
                                     seconds=2, overlap_s=0, start_skew_ns=1000000000,
                                     qualified=False, sent=200, completed=200, physical_tx=200,
                                     physical_rx=200, complete=False, exact_stage_counts=False, exported=200, reconciled=True))

    @patch("parallel.bench.summarize", side_effect=ValueError("invalid projection"))
    @patch("parallel.bench.query", return_value="rx_packets_phy: 23")
    @patch("parallel.bench.synchronized_senders", return_value=([{}, {}], .25))
    @patch("parallel.bench.capture")
    def test_bad_first_readback_retains_both_receivers(self, capture, *_):
        cases = [dict(rx=k, receiver="r", prime=None, wire_samples=False) for k in ("a", "b")]
        metrics = [dict(remote_dir=k, processed_packets=n) for n, k in enumerate(("trial-x", "trial-y"))]
        capture.side_effect = [nullcontext(m) for m in metrics]
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "trial"
            with self.assertRaisesRegex(ValueError, "invalid projection"):
                trial(cases, path, live=True)
            self.assertEqual([json.loads((path / f"lane{i}/capture.json").read_text())
                              for i in range(2)], metrics)
            self.assertFalse((path / "summary.json").exists())

    def test_no_cancellation_between_lanes(self):
        tx = dict(sent=100, completed=100, generated=100, post_batch=10,
                  completion_events=10, start_ns=0, finish_ns=1000000000,
                  counters=dict(tx_packets_phy=100))
        rx = dict(rx_packets_phy=100, rx_bytes_phy=6400)
        bad = dict(qualified=True, complete=False, reconciled=True, exported=99)
        result = aggregate([tx, tx], [rx, rx], [bad, dict(bad, exported=101)], 1)
        self.assertTrue(result["qualified"])
        self.assertFalse(result["complete"])

    def test_exact_counts_require_vports_and_completed_batches(self):
        tx = dict(sent=100, completed=100, generated=100, post_batch=10,
                  completion_events=10, start_ns=0, finish_ns=1000000000,
                  counters=dict(tx_packets_phy=100, tx_vport_unicast_packets=100))
        rx = dict(rx_packets_phy=100, rx_bytes_phy=6400, rx_vport_unicast_packets=100)
        live = dict(qualified=True, complete=True, reconciled=True, exported=100,
                    received_frames=100, processed_packets=100)
        self.assertTrue(aggregate([tx], [rx], [live], 1)["exact_stage_counts"])
        del rx["rx_vport_unicast_packets"]
        self.assertFalse(aggregate([tx], [rx], [live], 1)["exact_stage_counts"])
        with self.assertRaises(ValueError):
            aggregate([dict(tx, completion_events=9)], [rx], [live], 1)

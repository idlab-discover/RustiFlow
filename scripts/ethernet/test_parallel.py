from contextlib import redirect_stderr
from io import StringIO
import unittest

from parallel import aggregate, lanes


class ParallelTests(unittest.TestCase):
    def setUp(self):
        self.shared = ("--sender a --receiver b --workdir w --out run --rate 1 --size 1518 "
                       "--verbs-flows 100 --lane a0 b0 - 0,1 0,2 1").split()

    def test_disjoint_lane_masks(self):
        settings = lanes(self.shared + "--lane a1 b1 fe80::1 2,3 3,4 5".split())
        self.assertEqual([(a.cpus, a.receiver_mask, a.prime) for a in settings],
                         [([0, 1], [0, 2, 1], None), ([2, 3], [3, 4, 5], "fe80::1")])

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

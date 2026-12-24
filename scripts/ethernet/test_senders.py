import tempfile
import unittest
from pathlib import Path

from calibrate import counters, sender_lock


class SenderTests(unittest.TestCase):
    def test_only_disjoint_verbs_senders_can_overlap(self):
        verbs = dict(tx="test0", verbs_flows=1)
        pktgen = dict(tx="test1")
        with tempfile.TemporaryDirectory() as root:
            with sender_lock(verbs, Path(root)):
                with sender_lock(dict(verbs, tx="test1"), Path(root)):
                    with self.assertRaises(BlockingIOError), sender_lock(verbs, Path(root)):
                        self.fail()
                with self.assertRaises(BlockingIOError), sender_lock(pktgen, Path(root)):
                    self.fail()
            with sender_lock(pktgen, Path(root)):
                for case in (verbs, pktgen):
                    with self.assertRaises(BlockingIOError), sender_lock(case, Path(root)):
                        self.fail()

    def test_lock_path_is_confined(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(ValueError), sender_lock(dict(tx="../test", verbs_flows=1), Path(root)):
                self.fail()

    def test_physical_and_virtual_port_boundaries(self):
        stats = dict(tx_vport_unicast_packets=4100, tx_packets_phy=4096,
                     rx_vport_unicast_packets=4094, rx_packets_phy=4096,
                     rx_vport_unicast_bytes=6200000, rx_global_pause_duration=104,
                     outbound_pci_stalled_rd_events=2, rx_prio0_discards=1)
        raw = "".join(f"     {key}: {value}\n" for key, value in stats.items())
        self.assertEqual(counters(raw + "     rx1_packets: 14\n"), stats)

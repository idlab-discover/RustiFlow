"""Offline checks for the split-host pktgen calibration gate."""
import unittest
from unittest.mock import patch
from contextlib import ExitStack

from calibrate import assess, check_histogram, default_cpus, delivery_shortfalls, delta
from gauntlet import configure_pktgen, frame_mix, target_pps


class CalibrationTest(unittest.TestCase):
    @staticmethod
    def workers(flags="UDPDST_RND SHARED"):
        return {
            f"test@{cpu}": (
                f"ifname: test@{cpu}\nqueue_map_min: {i}  queue_map_max: {i}\n"
                f"Flags:  {flags}  \nCurrent:\npkts-sofar: 500000  errors: 0\n"
                "started: 100000us  stopped: 142560us\n"
            )
            for i, cpu in enumerate([1, 3])
        }

    def setUp(self):
        self.case = dict(rate=100, size="512", tx="test", burst=1, cpus=[1, 3])
        self.sent = 1000000
        self.tx = dict(seconds=.04256, sent=self.sent, errors=0, reports=self.workers(),
                       counters={"tx_packets_phy": self.sent})
        self.rx = dict(rx_packets_phy=self.sent, rx_bytes_phy=512*self.sent,
                       rx_packets=self.sent, rx_out_of_buffer=0, rx_512_to_1023_bytes_phy=self.sent)

    def test_multi_packet_mode_must_match_the_actual_sender(self):
        case = dict(self.case, verbs_flows=1000)
        for requested, frames, expected in [(False, None, True), (False, 1, True),
                                            (True, None, False), (True, 1, False),
                                            (True, 16, True), (False, 16, False)]:
            with self.subTest(requested=requested, frames=frames):
                tx = self.tx if frames is None else dict(self.tx, frames_per_wqe=frames)
                result = assess(dict(case, verbs_empw=requested), tx, self.rx)
                self.assertEqual(result["qualified"], expected)

    def test_seed_and_skew_require_matching_sender_evidence(self):
        case = dict(self.case, verbs_flows=1000)
        settings = dict(verbs_seed=42, verbs_hot_percent=90)
        tx = dict(self.tx, seed=42, hot_percent=90)
        self.assertTrue(assess(dict(case, **settings), tx, self.rx)["qualified"])
        for requested, reported in [(case, tx), (dict(case, **settings), self.tx),
                                    (dict(case, **settings), dict(tx, seed=41)),
                                    (dict(case, **settings), dict(tx, hot_percent=89))]:
            with self.subTest(requested=requested, reported=reported):
                self.assertFalse(assess(requested, reported, self.rx)["qualified"])

    def test_tagged_mode_rejects_missing_or_inconsistent_sender_evidence(self):
        for requested, reported, expected in [(False, None, True), (False, False, True),
                                              (True, None, False), (True, False, False),
                                              (True, True, True), (False, True, False)]:
            with self.subTest(requested=requested, reported=reported):
                case = dict(self.case, verbs_flows=1000, verbs_profile="mixed-streams",
                            verbs_tagged=requested)
                tx = self.tx if reported is None else dict(self.tx, tagged=reported)
                result = assess(case, tx, self.rx)
                self.assertEqual(result["qualified"], expected)
                self.assertEqual(result["issues"], [] if expected else ["unexpected payload mode"])

    def test_delivery_floor_rejects_small_localized_deficits(self):
        for key, observed in (
            ("tx_packets_phy", self.sent - 1), ("rx_packets_phy", self.sent - 1),
            ("tx_bytes_phy", self.sent * 512 - 1), ("rx_bytes_phy", self.sent * 512 - 1),
            ("tx_vport_unicast_packets", self.sent - 1), ("rx_vport_unicast_packets", self.sent - 1),
            ("tx_vport_unicast_bytes", self.sent * 508 - 1), ("rx_vport_unicast_bytes", self.sent * 508 - 1),
            ("rx_512_to_1023_bytes_phy", self.sent - 1),
        ):
            with self.subTest(key=key):
                rx, tx = self.rx.copy(), dict(self.tx, counters=self.tx["counters"].copy())
                (rx if key.startswith("rx_") else tx["counters"])[key] = observed
                if key == "rx_packets_phy":
                    rx["rx_512_to_1023_bytes_phy"] -= 1
                if key == "rx_512_to_1023_bytes_phy":
                    rx["rx_256_to_511_bytes_phy"] = 1
                result = assess(self.case, tx, rx)
                self.assertFalse(result["qualified"])
                expected = {key: 1}
                if key == "rx_packets_phy":
                    expected["rx_512_to_1023_bytes_phy"] = 1
                self.assertEqual(result["delivery_shortfalls"], expected)

    def test_delivery_floor_allows_unrelated_surplus(self):
        rx = dict(self.rx, rx_packets_phy=self.sent + 1, rx_bytes_phy=512*self.sent + 64,
                  rx_64_bytes_phy=1, rx_vport_unicast_packets=self.sent,
                  rx_vport_unicast_bytes=self.sent*508)
        result = assess(self.case, self.tx, rx)
        self.assertEqual((result["qualified"], result["delivery_shortfalls"]), (True, {}))

    def test_mixed_lengths_still_require_delivery_of_each_packet(self):
        rx = dict(self.rx, rx_bytes_phy=300*self.sent, rx_512_to_1023_bytes_phy=0,
                  rx_vport_unicast_packets=self.sent - 2)
        for size, controls in (("mix-364", []), ("512", [(64, .5)])):
            self.assertEqual(delivery_shortfalls(size, self.tx, rx, controls),
                             {"rx_vport_unicast_packets": 2})

    def test_wire_overhead_and_host_loss_are_separate(self):
        self.rx.update(rx_packets=900000, rx_out_of_buffer=100000)
        result = assess(self.case, self.tx, self.rx)
        self.assertAlmostEqual(result["gbps"], 100)
        self.assertEqual((result["qualified"], result["host_gap"], result["buffer_misses"]),
                         (True, 100000, 100000))

    def test_udp_tagged_metadata_must_match_size_and_profile(self):
        case = dict(self.case, verbs_flows=1, verbs_profile="udp", verbs_tagged=True)
        sender = dict(self.tx, tagged=True, frame_bytes=512, udp_worker_tags=True)
        for change in [{}, dict(frame_bytes=64), dict(udp_worker_tags=False)]:
            with self.subTest(change=change):
                result = assess(case, dict(sender, **change), self.rx)
                self.assertEqual(result["qualified"], not change)

    def test_exact_lengths_include_fcs_and_wire_overhead(self):
        self.assertEqual(frame_mix("64"), frame_mix("min"))
        self.assertEqual(frame_mix("9018"), frame_mix("jumbo"))
        self.assertEqual(target_pps(200, "230"), 100_000_000)
        self.assertTrue(check_histogram("230", {"rx_packets_phy": 17, "rx_128_to_255_bytes_phy": 17}))
        for size in ["63", "9019", "-1", "230.0", "230x100", "123456789"]:
            with self.subTest(size=size), self.assertRaises(ValueError):
                frame_mix(size)

    @patch("gauntlet.pg_set")
    def test_pktgen_excludes_fcs_for_exact_lengths(self, write):
        case = dict(self.case, rate=200, size="230", burst=1, tx="test",
                    rx_mac="02:00:00:00:00:01", cpus=[1], seconds=5)
        with ExitStack() as stack:
            configure_pktgen(case, 1, 0, stack, port_min=10000)
        commands = [c.args[1] for c in write.call_args_list]
        self.assertIn("pkt_size 226", commands)
        self.assertIn("ratep 100000000", commands)

    def test_pktgen_worker_flags_and_capture_off_evidence(self):
        for unshared, unstamped in [(False, False), (False, True), (True, False), (True, True)]:
            case = dict(self.case, burst=1, tx="test", rx_mac="02:00:00:00:00:01", cpus=[1, 3],
                        seconds=5, pktgen_unshared=unshared, pktgen_no_timestamp=unstamped)
            flags = ["UDPDST_RND"]
            if not unshared:
                flags.append("SHARED")
            if unstamped:
                flags.append("NO_TIMESTAMP")
            reports = self.workers("  ".join(flags))
            with patch("gauntlet.pg_set") as write, ExitStack() as stack:
                for queue, cpu in enumerate(case["cpus"]):
                    configure_pktgen(case, cpu, queue, stack, port_min=10000)
            commands = [c.args[1] for c in write.call_args_list]
            self.assertEqual((commands.count("flag !SHARED"), commands.count("flag NO_TIMESTAMP")),
                             (2 * unshared, 2 * unstamped))
            self.assertTrue(assess(case, dict(self.tx, reports=reports), self.rx)["qualified"])
            report = reports["test@3"]
            toggled = set(flags)
            for other in ["", report * 2, report.replace("UDPDST_RND", "UDPSRC_RND"),
                          self.workers(" ".join(sorted(toggled ^ {"SHARED"})))["test@3"],
                          self.workers(" ".join(sorted(toggled ^ {"NO_TIMESTAMP"})))["test@3"]]:
                tx = dict(self.tx, reports={**reports, "test@3": other})
                self.assertEqual(assess(case, tx, self.rx)["issues"], ["inconsistent pktgen worker evidence"])
            for missing in [{}, {"test@3": report}, {"test@1": report, "test@4": report}]:
                self.assertFalse(assess(case, dict(self.tx, reports=missing), self.rx)["qualified"])

    def test_pktgen_totals_require_matching_workers_even_at_the_requested_rate(self):
        reports = self.tx["reports"]
        second = reports["test@3"]
        for change in [
            reports["test@1"], second.replace("queue_map_min: 1", "queue_map_min: 0"),
            second.replace("500000", "499999"), second.replace("errors: 0", "errors: 1"),
            second.replace("100000us", "142560us"), second.replace("142560us", "142561us"),
            second + "started: 1us stopped: 2us\n", second + "burst: 4\n", None,
        ]:
            with self.subTest(change=change):
                tx = dict(self.tx, reports={**reports, "test@3": change})
                self.assertEqual(assess(self.case, tx, self.rx)["issues"],
                                 ["inconsistent pktgen worker evidence"])
        grouped = {k: v + "burst: 4\n" for k, v in reports.items()}
        case = dict(self.case, burst=4)
        self.assertTrue(assess(case, dict(self.tx, reports=grouped), self.rx)["qualified"])
        self.assertFalse(assess(case, self.tx, self.rx)["qualified"])

    def test_pktgen_workers_need_a_common_window(self):
        from gauntlet import worker_totals

        left, right = self.workers().values()
        with self.assertRaisesRegex(RuntimeError, "invalid pktgen window"):
            worker_totals({"test@1": left.replace("142560us", "120000us"),
                           "test@3": right.replace("100000us", "120000us")})

    def test_priority_drops_are_separate_from_host_queue_misses(self):
        from calibrate import counters
        self.rx.update(counters(" rx_prio0_buf_discard: 3\n rx_prio1_cong_discard: 7\n"
                                " rx_prio0_packets: 42\n tx_prio2_buf_discard: 20\n"))
        result = assess(self.case, self.tx, self.rx)
        self.assertEqual((result["qualified"], result["priority_discards"],
                          result["buffer_misses"]), (True, 10, 0))

    def test_pktgen_success_does_not_establish_delivery(self):
        self.tx["counters"]["tx_packets_phy"] = 500000
        self.rx.update(rx_packets_phy=500000, rx_512_to_1023_bytes_phy=500000, rx_bytes_phy=256000000, rx_packets=500000)
        self.assertEqual(assess(self.case, self.tx, self.rx)["issues"],
                         ["pktgen to TX gap", "wire rate", "packet rate",
                          "test traffic exceeds observed counters"])

    def test_wrong_profile_at_correct_wire_rate(self):
        self.rx.update(rx_packets_phy=500000, rx_bytes_phy=522000000)
        self.assertEqual(assess(self.case, self.tx, self.rx)["issues"],
                         ["frame histogram", "TX to RX gap", "packet rate", "mean frame size",
                          "test traffic exceeds observed counters"])

    def test_histogram_requires_consistent_totals_and_checks_unexpected_buckets(self):
        mix = dict(rx_packets_phy=10000, rx_65_to_127_bytes_phy=5000, rx_128_to_255_bytes_phy=2000,
                   rx_256_to_511_bytes_phy=1000, rx_512_to_1023_bytes_phy=1000,
                   rx_1024_to_1518_bytes_phy=1000)
        self.assertTrue(check_histogram("mix-364", mix))
        self.assertFalse(check_histogram("mix-364", dict(mix, rx_64_bytes_phy=1)))
        # All five expected buckets still match within 0.5 percentage points.
        mix.update(rx_65_to_127_bytes_phy=4975, rx_128_to_255_bytes_phy=1975, rx_64_bytes_phy=50)
        self.assertTrue(check_histogram("mix-364", mix))
        mix.update(rx_64_bytes_phy=51, rx_256_to_511_bytes_phy=999)
        self.assertFalse(check_histogram("mix-364", mix))
        self.assertFalse(check_histogram("512", {"rx_packets_phy": 1}))

    def test_default_workers_respect_cpu_affinity_queues_and_calibrated_limit(self):
        self.assertEqual(default_cpus({2, 4, 7}, 8), [2, 4, 7])
        self.assertEqual(default_cpus({2, 4, 7}, 2), [2, 4])
        self.assertEqual(default_cpus(range(64), 64), list(range(32)))
        with self.assertRaises(ValueError):
            default_cpus(range(8), 0)

    def test_reset(self):
        with self.assertRaises(ValueError):
            delta({"rx_packets": 123}, {"rx_packets": 0})

    @patch("gauntlet.pg_set")
    def test_pacing_and_bounded_cleanup(self, write):
        case = dict(self.case, burst=4, tx="test", rx_mac="02:00:00:00:00:01",
                    cpus=[1, 3], seconds=5)
        with ExitStack() as stack:
            for index, cpu in enumerate(case["cpus"]):
                configure_pktgen(case, cpu, index, stack, port_min=10000)
        commands = [c.args[1] for c in write.call_args_list]
        groups = sum(int(c.split()[1]) for c in commands if c.startswith("ratep "))
        self.assertAlmostEqual(groups * 4, 1e11 / (532 * 8), delta=2)
        self.assertNotIn("count 0", commands)
        self.assertEqual(commands[-2:], ["rem_device_all"] * 2)

    def test_histogram_rejects_mismatched_bins_even_when_mean_is_correct(self):
        self.rx["rx_512_to_1023_bytes_phy"] = self.sent // 2
        self.assertEqual(assess(self.case, self.tx, self.rx)["issues"],
                         ["frame histogram", "test traffic exceeds observed counters"])

    def test_mixed_profile_merges_large_frame_bins(self):
        histogram = dict(rx_packets_phy=100, rx_65_to_127_bytes_phy=43,
                         rx_128_to_255_bytes_phy=13, rx_512_to_1023_bytes_phy=4,
                         rx_1024_to_1518_bytes_phy=40)
        self.assertTrue(check_histogram("caida-b", histogram))

    def test_variable_packet_rate_probe_matches_fixed_mean_across_five_buckets(self):
        histogram = dict(rx_packets_phy=100, rx_65_to_127_bytes_phy=50,
                         rx_128_to_255_bytes_phy=20, rx_256_to_511_bytes_phy=10,
                         rx_512_to_1023_bytes_phy=10, rx_1024_to_1518_bytes_phy=10)
        self.assertEqual(target_pps(200, "mix-364"), target_pps(200, "364"))
        self.assertTrue(check_histogram("mix-364", histogram))
        self.assertFalse(check_histogram("364", histogram))
        fixed = {name: 0 for name in histogram}
        fixed.update(rx_packets_phy=100, rx_256_to_511_bytes_phy=100)
        self.assertFalse(check_histogram("mix-364", fixed))

    def test_packet_rate_and_jumbo_profiles(self):
        from gauntlet import target_pps
        self.assertEqual(target_pps(200, "364"), 65_104_167)
        self.assertEqual(target_pps(200, "jumbo"), 2_766_099)
        self.assertTrue(check_histogram("364", dict(rx_packets_phy=42, rx_256_to_511_bytes_phy=42)))
        self.assertTrue(check_histogram("jumbo", dict(rx_packets_phy=42, rx_8192_to_10239_bytes_phy=42)))

    def test_wire_intervals_use_elapsed_time_and_reject_counter_resets(self):
        from calibrate import wire_intervals
        first = dict(seconds=1.0, probe_s=.003, packets=500, bytes=125000, pauses=1, discards=2)
        second = dict(seconds=1.5, probe_s=.004, packets=1000500, bytes=1518125000,
                      pauses=3, discards=5)
        window, = wire_intervals([first, second])
        self.assertAlmostEqual(window.pop("gbps"), 24.608)
        self.assertEqual(window, dict(end_s=1.5, period_s=.5, probe_s=.004, packets=1000000,
                                      bytes=1518000000, pauses=2, discards=3, mpps=2.0))
        with self.assertRaisesRegex(ValueError, "counter reset"):
            wire_intervals([first, dict(second, discards=1)])
        with self.assertRaisesRegex(ValueError, "sample time"):
            wire_intervals([first, first])
        for key in ["netdev_buffer_misses", "port_buffer_misses"]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "counter wrap"):
                wire_intervals([{**first, key: 0}, {**second, "packets": 500 + 2**32, key: 0}])

    @patch("calibrate.subprocess.check_output")
    def test_wire_intervals_check_each_priority_before_summing(self, read_stats):
        from calibrate import port_sample, wire_intervals
        prefix = ("rx_packets_phy: 900\nrx_bytes_phy: 81000\ntx_pause_ctrl_phy: 0\n"
                  "rx_discards_phy: 1\n")
        read_stats.side_effect = [
            prefix, prefix,
            prefix + "rx_prio0_buf_discard: 8\nrx_prio7_cong_discard: 2\n",
            prefix + "rx_prio0_buf_discard: 11\nrx_prio7_cong_discard: 3\n",
            prefix + "rx_prio0_buf_discard: 0\nrx_prio7_cong_discard: 50\n",
        ]
        a, b, first, second, reset = [port_sample("eth0", 0) for _ in range(5)]
        self.assertNotIn("priority_discards", wire_intervals([a, b])[0])
        delta, = wire_intervals([first, second])
        self.assertEqual((delta["priority_discards"], delta["discards"]), (4, 0))
        self.assertNotIn("rx_prio0_buf_discard", delta)
        with self.assertRaisesRegex(ValueError, "rx_prio0_buf_discard"):
            wire_intervals([second, reset])

    @patch("calibrate.subprocess.check_output")
    def test_wire_intervals_retain_vport_and_reverse_traffic(self, read_stats):
        from calibrate import port_sample, wire_intervals
        rx = "rx_packets_phy: 13\nrx_bytes_phy: 1400\ntx_pause_ctrl_phy: 1\nrx_discards_phy: 0\n"
        read_stats.side_effect = [
            rx + f"rx_vport_unicast_packets: {n}\ntx_packets_phy: {n+2}\ntx_vport_multicast_packets: {n+5}\n"
            for n in (4, 7)]
        interval, = wire_intervals([port_sample("eth0", 0), port_sample("eth0", 0)])
        self.assertEqual({key: interval[key] for key in ("rx_vport_unicast_packets", "tx_packets_phy",
                                                         "tx_vport_multicast_packets")},
                         dict(rx_vport_unicast_packets=3, tx_packets_phy=3, tx_vport_multicast_packets=3))

    @patch("calibrate.subprocess.check_output")
    def test_wire_intervals_follow_raw_queue_misses_on_the_selected_port(self, read_stats):
        import tempfile
        from pathlib import Path
        from calibrate import port_sample, verbs_device, wire_intervals
        read_stats.return_value = ("rx_packets_phy: 13\nrx_bytes_phy: 1400\ntx_pause_ctrl_phy: 1\n"
                                   "rx_discards_phy: 0\nrx_out_of_buffer: 1234\n")
        with tempfile.TemporaryDirectory() as root, patch("calibrate.NET", Path(root)):
            port = Path(root) / "eth0/device/infiniband/lab/ports/1"
            ndev = port / "gid_attrs/ndevs/0"
            ndev.parent.mkdir(parents=True)
            ndev.write_text("eth0\n")
            misses = verbs_device("eth0") / "ports/1/hw_counters/out_of_buffer"
            misses.parent.mkdir()
            misses.write_text("10\n")
            one = port_sample("eth0", 0, misses)
            misses.write_text("14\n")
            two = port_sample("eth0", 0, misses)
            interval, = wire_intervals([one, two])
            self.assertEqual(interval["port_buffer_misses"], 4)
            self.assertEqual(interval["netdev_buffer_misses"], 0)
            self.assertNotIn("port_buffer_misses", port_sample("eth0", 0))
            ndev.write_text("eth1\n")
            with self.assertRaisesRegex(ValueError, "unexpected verbs port"):
                verbs_device("eth0")

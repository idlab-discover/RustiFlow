"""Offline checks for Tier 2 selection and measurement sequencing."""
from pathlib import Path
from contextlib import nullcontext
import hashlib
import json
import subprocess
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import MagicMock, call, patch

from benchmark import (FULL_HEADER_SHA256, age_summary, campaign, csv_visibility, latency_summary, ordering_summary, parse_args,
                       place_receiver, prepare, refresh_prime, sample_csv, send_load, striding_summary,
                       summarize, synchronized_senders, trial, watch_csv)


def checked_export(**metrics):
    return dict(export_schema_sha256=FULL_HEADER_SHA256, export_rows=1, test_rows=1, direction_errors=0,
                duplicate_shutdown_rows=0, **metrics)


class BenchmarkTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.args = parse_args(["--sender", "sender", "--receiver", "receiver",
                                "--tx", "eth1", "--rx", "eth2", "--workdir", "lab",
                                "--out", str(Path(tmp.name) / "results"), "--rate", "800"])

    def test_udp_payload_totals_include_every_expiration(self):
        from benchmark import csv_summary
        from calibrate import tuple_digest
        path = self.args.out.with_suffix(".csv")
        header = ("source_ip,destination_ip,protocol,source_port,destination_port,packet_count,"
                  "payload_len_total,header_len_total,packet_len_total\n")
        key = "198.18.0.1,198.19.0.1,17,9,10000,"
        path.write_text(header + key + "2,36,16,92\n" + key + "1,18,8,46\n")
        expected = dict(csv_packets=3, exported=3, counts_sha256=tuple_digest([3, 0]),
                        payload_bytes=54, payload_sha256=tuple_digest([54, 0]),
                        invalid_rows=0, active_tuples=1)
        self.assertEqual(csv_summary(path, 2, udp_frame=64), expected)
        path.write_text(header + key + "2,35,16,92\n" + key + "1,19,8,46\n")
        self.assertEqual(csv_summary(path, 2, udp_frame=64), dict(expected, invalid_rows=2))

    def test_partial_csv_cannot_certify_a_full_export(self):
        from benchmark import export_summary
        path = self.args.out.with_suffix(".csv")
        path.write_text("source_ip,destination_ip,protocol,source_port,destination_port,packet_count\n"
                        "198.18.0.1,198.19.0.1,17,9,10000,1\n")
        with self.assertRaisesRegex(ValueError, "schema"):
            export_summary(path, dict(verbs_flows=1, projection="csv"))

    def test_validate_all_csv_fields_and_keep_repeated_expirations(self):
        from benchmark import export_summary
        paths = [self.args.out.with_suffix(f".{i}.csv") for i in (1, 2)]
        header = ("source_ip,destination_ip,protocol,source_port,destination_port,packet_count,"
                  "timestamp_first,flow_expire_cause,fwd_packet_count,bwd_packet_count"
                  + "".join(f",x{i}" for i in range(193)))
        fingerprint = hashlib.sha256(header.encode()).hexdigest()
        row = ["198.18.0.1", "198.19.0.1", "17", "9", "10000", "2",
               "2026-01-03 03:04:05.000001 UTC", "Active Timeout", "2", "0", *(["0"] * 193)]
        case = dict(verbs_flows=1, active_timeout=3, projection="csv")
        for path in paths:
            path.write_text(header + "\n" + ",".join(row) + "\n")
        with self.assertRaisesRegex(ValueError, "schema"):
            export_summary(paths, case)
        with patch("benchmark.FULL_HEADER_SHA256", fingerprint):
            report = export_summary(paths, case)
            self.assertEqual((report["export_rows"], report["active_rows"], report["exported"]), (2, 2, 4))
            paths[1].write_text(header + "\n" + ",".join(row))
            with self.assertRaisesRegex(ValueError, "unfinished"):
                export_summary(paths, case)
            inconsistent = row.copy()
            inconsistent[8] = "0"
            paths[1].write_text(header + "\n" + ",".join(inconsistent) + "\n")
            self.assertEqual(export_summary(paths, case)["direction_errors"], 1)
            shutdown = row.copy()
            shutdown[7] = "Exporter Shutdown"
            paths[0].write_text(header + "\n" + ",".join(shutdown) + "\n")
            for tail, errors in [
                (["2", row[6], "Exporter Shutdown", "2", "0"], (1, 0)),
                (["2", row[6], "Active Timeout", "2", "0"], (0, 0)),
                (["2", row[6], "Idle Timeout", "1", "1"], (0, 1)),
                (["0", row[6], "Idle Timeout", "0", "0"], (0, 1)),
            ]:
                other = row.copy()
                other[5:10] = tail
                paths[1].write_text(header + "\n" + ",".join(other) + "\n")
                for flows in (1, None):
                    with self.subTest(tail=tail, flows=flows):
                        result = export_summary(paths, dict(case, verbs_flows=flows, active_timeout=None))
                        self.assertEqual((result["duplicate_shutdown_rows"], result["direction_errors"]), errors)
                        self.assertEqual((result["test_rows"], result["export_rows"]), (2, 2))
            for index, value in [(0, ""), (5, "1.5"), (5, str(1 << 63)), (6, "2024-02-31 00:00:00 UTC"),
                                 (-1, ""), (-1, "bad"), (-1, "NaN"), (-1, "inf")]:
                damaged = row.copy()
                damaged[index] = value
                paths[1].write_text(header + "\n" + ",".join(damaged) + "\n")
                with self.subTest(index=index, value=value), self.assertRaisesRegex(ValueError, "CSV row"):
                    export_summary(paths, case)

    def test_csv_visibility_requires_live_verbs_and_csv(self):
        argv = ["--sender", "s", "--receiver", "r", "--tx", "t", "--rx", "r",
                "--workdir", "dir", "--out", "out", "--rate", "200", "--csv-visibility-ms"]
        verbs = ["--verbs-queues", "2"]
        self.assertEqual(parse_args(argv + ["5"] + verbs).csv_visibility_ms, 5)
        for options in (["5"], ["5", "--calibrate-only"] + verbs, ["5", "--export", "parquet"] + verbs,
                        ["0"] + verbs, ["1001"] + verbs):
            with patch("sys.stderr"), self.assertRaises(SystemExit):
                parse_args(argv + options)

    @patch("benchmark.time.clock_gettime_ns")
    def test_clock_brackets_cover_only_monotonic_file_growth(self, read):
        path = self.args.out.with_suffix(".csv")
        path.write_bytes(b"abc")
        read.side_effect = [1000, 2999, 3000, 4999, 5000, 4000, 3000, 5000, 6000, 7000]
        samples = []
        sample_csv(samples, path, -29)
        sample_csv(samples, path, -29)
        with self.assertRaisesRegex(RuntimeError, "decreased"):
            sample_csv(samples, path, -29)
        with self.assertRaisesRegex(RuntimeError, "decreased"):
            sample_csv(samples, path, -29)
        path.write_bytes(b"ab")
        with self.assertRaisesRegex(RuntimeError, "decreased"):
            sample_csv(samples, path, -29)
        self.assertEqual(samples, [[1, 2, 3], [3, 4, 3]])
        self.assertEqual(read.call_args_list, [call(-29)] * 10)

    def test_csv_visibility_uses_the_receivers_calibration_and_final_size(self):
        rows = [[10, 11, 0], [20, 21, 100]]
        log = "Hardware clock offset_us=-19 read_window_us=3\n"
        self.assertEqual(csv_visibility(rows, log, 100),
                         dict(offset_us=-19, read_window_us=3, samples=rows))
        for data, text, size in [(rows, "", 100), (rows, log * 2, 100), (rows, log, 90), ([], log, 100)]:
            with self.assertRaises(RuntimeError):
                csv_visibility(data, text, size)

    @patch("benchmark.time.clock_gettime_ns", return_value=42000)
    def test_csv_probe_stays_open_during_flush(self, read):
        path = self.args.out.with_suffix(".csv")
        path.touch()
        with patch("benchmark.NET") as net, patch.object(Path, "open") as device:
            net.__truediv__.return_value.__truediv__.return_value.iterdir.return_value = [Path("ptp0")]
            device.return_value.__enter__.return_value.fileno.return_value = 3
            with watch_csv("rx", path, 1000) as samples:
                with open(path, "wb") as stream:
                    stream.write(b"row\n")
        self.assertEqual((samples[0], samples[-1]), ([42, 42, 0], [42, 42, 4]))
        read.assert_called_with(-29)

    @patch("benchmark.query")
    def test_selects_sender_workers_on_a_capable_pair(self, query):
        query.side_effect = ["1 800000 02:00:00:00:00:01", "1 800000 02:00:00:00:00:02",
                             '{"ipv4":"off","ipv6":"off"}',
                             '{"ipv4":"blackhole","ipv6":"off"}', "[2,4]"]
        case = prepare(self.args)
        self.assertEqual((case["cpus"], case["size"], case["burst"], case["repeat"]),
                         ([2, 4], "caida-b", 1, 3))
        self.assertEqual(query.call_args_list[2:4], [
            call("sender", "python3", "-B", "lab/calibrate.py", "--check-isolation", "eth1"),
            call("receiver", "python3", "-B", "lab/calibrate.py", "--check-isolation", "eth2"),
        ])
        self.assertEqual(case["rx_isolation"], dict(ipv4="blackhole", ipv6="off"))
        self.assertFalse(case["calibrate_only"])
        self.assertIsNone(case["csv_queue_capacity"])

    @patch("benchmark.trial")
    @patch("benchmark.query")
    def test_no_calibration_without_explicit_receiver_isolation(self, query, trial):
        query.side_effect = ["1 800000 02:00:00:00:00:01", "1 800000 02:00:00:00:00:02",
                             '{"ipv4":"off","ipv6":"off"}', '{"ipv4":"off"}']
        with self.assertRaisesRegex(ValueError, "receiver.*eth2"):
            campaign(self.args)
        trial.assert_not_called()

    @patch("sys.stderr")
    def test_reverse_refresh_requires_one_way_live_prime_and_an_interior_time(self, _stderr):
        args = ["--sender", "s", "--receiver", "r", "--tx", "tx", "--rx", "rx",
                "--workdir", "lab", "--out", str(self.args.out), "--rate", "200", "--seconds", "300"]
        prime = ["--prime", "fe80::1"]
        refresh = ["--refresh-prime-at", "150"]
        repeat = ["--refresh-prime-every", "60"]
        self.assertIsNone(parse_args([*args, *prime]).refresh_prime_at)
        self.assertEqual(parse_args([*args, *prime, *refresh]).refresh_prime_at, 150)
        self.assertEqual(parse_args([*args, *prime, *repeat]).refresh_prime_every, 60)
        for extra in [refresh, repeat, [*prime, *refresh, *repeat], [*prime, *refresh, "--calibrate-only"],
                      [*prime, "--refresh-prime-every", "300"], [*prime, "--refresh-prime-every", "-1"],
                      [*prime, *refresh, "--duplex", "--verbs-flows", "5", "--cpus", "0"],
                      [*prime, "--refresh-prime-at", "0"], [*prime, "--refresh-prime-at", "300"]]:
            with self.subTest(extra=extra), self.assertRaises(SystemExit):
                parse_args([*args, *extra])

    @patch("benchmark.time.monotonic", return_value=100)
    @patch("benchmark.reverse_probe")
    def test_reverse_refresh_keeps_absolute_deadlines_and_disqualifies_misses(self, probe, clock):
        case = dict(refresh_prime_every=60, seconds=240)
        probe.side_effect = lambda _case, _stop, _start, offset: dict(ok=True, scheduled=offset)
        result = refresh_prime(case, Event(), 100)
        self.assertEqual(result, dict(ok=True, probes=[dict(ok=True, scheduled=i) for i in [60, 120, 180]]))
        clock.side_effect = [100, 221]
        result = refresh_prime(case, Event(), 100)
        self.assertEqual(result, dict(ok=False, probes=[dict(ok=True, scheduled=60),
                         dict(ok=False, scheduled=120, error="missed reverse probe deadline")]))

    @patch("benchmark.subprocess.run")
    def test_reverse_refresh_requires_a_transmission_but_allows_a_diverted_reply(self, run):
        case = dict(refresh_prime_at=0, receiver="r", rx="rx", prime="fe80::1")
        for code, count, ok in [(0, 1, True), (1, 1, True), (1, 0, False), (2, 1, False), (255, 0, False)]:
            with self.subTest(code=code, count=count):
                run.return_value = subprocess.CompletedProcess([], code, f"ping\n{count} packets transmitted,", "")
                result = refresh_prime(case, Event(), 0)
                self.assertEqual((result["ok"], result["code"]), (ok, code))
                self.assertEqual(run.call_args.args[0][-2:], ["r", "env LC_ALL=C ping -6 -I rx -c1 -W2 fe80::1"])
        run.side_effect = subprocess.TimeoutExpired("ssh", 10)
        self.assertFalse(refresh_prime(case, Event(), 0)["ok"])

    @patch("benchmark.subprocess.run")
    @patch("benchmark.query", return_value='{"sent": 10}')
    def test_reverse_refresh_skips_calibration_and_cancels_when_sender_stops(self, _query, run):
        case = dict(refresh_prime_at=150, sender="s", worker="helper", seconds=300, capture=False)
        out = self.args.out.parent
        self.assertEqual(send_load(case, out), (dict(sent=10), None))
        self.assertFalse((out / "refresh.json").exists())
        tx, refresh = send_load(dict(case, capture=True), out)
        self.assertEqual((tx, refresh["ok"]), (dict(sent=10), False))
        self.assertEqual(json.loads((out / "refresh.json").read_text()), refresh)
        run.assert_not_called()

    @patch("benchmark.capture")
    @patch("benchmark.query", side_effect=["", "", '{"sent": 10}', ""])
    @patch("benchmark.assess", return_value=dict(qualified=True, issues=[], buffer_misses=0))
    def test_late_refresh_disqualifies_without_discarding_packet_accounting(self, _assess, _query, capture):
        case = dict(prime="fe80::1", refresh_prime_at=150, sender="s", receiver="r",
                    worker="helper", rx="rx", seconds=300)
        capture.return_value = nullcontext(checked_export(exported=10, csv_packets=10, matched=10,
                                                submitted=10, ring_dropped=0, grouped_skbs=0, extra_segments=0))
        with patch("builtins.print"):
            result = trial(case, self.args.out, live=True)
        self.assertEqual((result["qualified"], result["complete"], result["reconciled"]), (False, False, True))
        self.assertEqual(result["issues"], ["reverse prime refresh failed or finished late"])

    def test_pktgen_options_are_independent_and_require_a_compatible_sender(self):
        from contextlib import redirect_stderr
        import io
        args = ["--sender", "sender", "--receiver", "receiver", "--tx", "eth1", "--rx", "eth2",
                "--workdir", "lab", "--out", str(self.args.out), "--rate", "200"]
        for flags, settings in [([], (False, False)), (["--pktgen-unshared"], (True, False)),
                                (["--pktgen-no-timestamp", "--burst", "4"], (False, True)),
                                (["--pktgen-unshared", "--pktgen-no-timestamp"], (True, True))]:
            parsed = parse_args([*args, *flags])
            self.assertEqual((parsed.pktgen_unshared, parsed.pktgen_no_timestamp), settings)
        for flags in [["--pktgen-unshared", "--burst", "4"], ["--pktgen-unshared", "--verbs-flows", "50"],
                      ["--pktgen-no-timestamp", "--verbs-flows", "50"]]:
            with self.subTest(flags=flags), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args([*args, *flags])

    def test_csv_encoder_queue_bound(self):
        from contextlib import redirect_stderr
        import io
        args = ["--sender", "sender", "--receiver", "receiver", "--tx", "eth1", "--rx", "eth2",
                "--workdir", "lab", "--out", str(self.args.out), "--rate", "200", "--csv-queue-capacity"]
        self.assertEqual(parse_args([*args, "4096"]).csv_queue_capacity, 4096)
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit):
            parse_args([*args, "0"])
        self.assertIn("--csv-queue-capacity must be positive", err.getvalue())

    def test_receive_window_requires_verbs_and_is_bounded(self):
        from contextlib import redirect_stderr
        import io
        args = ["--sender", "sender", "--receiver", "receiver", "--tx", "eth1", "--rx", "eth2",
                "--workdir", "lab", "--out", str(self.args.out), "--rate", "200", "--reorder-ns"]
        queues = ["--verbs-queues", "2"]
        self.assertEqual(self.args.reorder_ns, 0)
        self.assertEqual(parse_args([*args, "1024", *queues]).reorder_ns, 1024)
        for invalid in [["32"], ["-1", *queues], ["1000001", *queues]]:
            with self.subTest(invalid=invalid), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args([*args, *invalid])

    def test_bounds_imply_sampling_and_require_direct_ingress(self):
        from contextlib import redirect_stderr
        import io
        args = ["--sender", "sender", "--receiver", "receiver", "--tx", "eth1", "--rx", "eth2",
                "--workdir", "lab", "--out", str(self.args.out), "--rate", "200", "--age-bound"]
        self.assertFalse(self.args.age_bound)
        self.assertTrue(parse_args([*args, "--verbs-queues", "2"]).latency)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse_args(args)

    def test_striding_requires_supported_layout_and_direct_ingress(self):
        from contextlib import redirect_stderr
        import io
        args = ["--sender", "sender", "--receiver", "receiver", "--tx", "eth1", "--rx", "eth2",
                "--workdir", "lab", "--out", str(self.args.out), "--rate", "200", "--verbs-striding"]
        queues = ["--verbs-queues", "2"]
        self.assertIsNone(self.args.verbs_striding)
        for value in ["32768x64", "131072x256", "1048576x64", "1048576x256", "2097152x64"]:
            self.assertEqual(parse_args([*args, value, *queues]).verbs_striding, value)
        for invalid in [["32768x64"], ["65536x128", *queues], ["65537x64", *queues],
                        ["2097152x256", *queues], ["4194304x64", *queues],
                        ["16384x64", *queues], ["", *queues]]:
            with self.subTest(invalid=invalid), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args([*args, *invalid])

    def test_striding_layout_must_match_the_actual_receiver(self):
        line = "INFO Verbs striding queues=2 strides=131072 bytes=64\n"
        self.assertEqual(striding_summary(line, 2, "131072x64"), dict(strides=131072, stride_bytes=64))
        for log in ["", line * 2, line.replace("2 strides", "3 strides"),
                    line.replace("131072", "32768"), line.replace("64", "640")]:
            with self.subTest(log=log), self.assertRaises(RuntimeError):
                striding_summary(log, 2, "131072x64")

    def test_striding_verifies_each_input_in_capture_order(self):
        def reported(name, queues):
            return f"Verbs striding queues={queues} strides=65536 bytes=64 interface={name}\n"

        a, b = reported("a", 3), reported("b", 2)
        inputs = [("a", 3), ("b", 2)]
        self.assertEqual(striding_summary(a + b, inputs, "65536x64"),
                         dict(strides=65536, stride_bytes=64))
        self.assertEqual(striding_summary(a, 3, "65536x64"),
                         dict(strides=65536, stride_bytes=64))
        for log in [a, b + a, a + b + b, a + reported("a", 2), a + reported("b", 3),
                    a + b.replace("64 ", "256 "), a + b.replace(" interface=b", ""),
                    a + b + "Verbs striding queues=broken"]:
            with self.subTest(log=log), self.assertRaises(RuntimeError):
                striding_summary(log, inputs, "65536x64")

    def test_multi_packet_transmit_requires_verbs_sender_only(self):
        from contextlib import redirect_stderr
        import io
        args = ["--sender", "sender", "--receiver", "receiver", "--tx", "eth1", "--rx", "eth2",
                "--workdir", "lab", "--out", str(self.args.out), "--rate", "200", "--verbs-empw"]
        self.assertFalse(self.args.verbs_empw)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse_args(args)
        tx = parse_args([*args, "--verbs-flows", "10000", "--size", "364"])
        self.assertEqual((tx.verbs_empw, tx.verbs_queues), (True, None))

    def test_bounds_cover_every_update_exactly_once(self):
        def log(queue, packets, groups, maximum, counts):
            return (f"Verbs age queue={queue} packets={packets} groups={groups} "
                    f"upper_us={maximum} packets_by_bound={counts}\n")
        first = log(0, 3, 2, 15, [0, 2, 0, 1] + [0] * 28)
        last = log(1, 2, 1, 2, [0, 2] + [0] * 30)
        idle = log(2, 0, 0, 0, [0] * 32)
        self.assertEqual(age_summary(last + idle + first, 3, 5),
                         dict(packets=5, groups=3, upper_us=15,
                              packets_by_bound=[0, 4, 0, 1] + [0] * 28))
        for bad in [first + last, first + first + idle, (last + first + idle).replace("15", "16"),
                    first + last + log(2, 0, 1, 0, [0] * 32), first + last + log(2, 0, 0, 0, [0])]:
            with self.assertRaises(RuntimeError):
                age_summary(bad, 3, 5)
        with self.assertRaises(RuntimeError):
            age_summary(first + last + idle, 3, 6)

    def test_ordering_metrics_require_each_drained_queue_once(self):
        one = "Verbs ordering queue=1 window_ns=1024 late=3 forced=2 remaining=0\n"
        zero = "Verbs ordering queue=0 window_ns=1024 late=1 forced=6 remaining=0\n"
        self.assertEqual(ordering_summary(one + zero, 2, 1024),
                         dict(window_ns=1024, late=4, forced=8))
        for bad in [one, zero + zero, one + zero.replace("1024", "2"),
                    one + zero.replace("remaining=0", "remaining=1")]:
            with self.assertRaises(RuntimeError):
                ordering_summary(bad, 2, 1024)

    @patch("benchmark.time.monotonic_ns", return_value=1234)
    @patch("benchmark.os.sched_setaffinity")
    @patch("benchmark.os.sched_getaffinity")
    @patch("benchmark.Path.iterdir")
    def test_select_receiver_domains_and_separate_other_threads(self, tasks, get, set_mask, _time):
        tasks.return_value = [Path(str(t)) for t in (111, 105, 312, 77)]
        allowed = {2, 4, 6, 8}
        get.side_effect = [allowed, {4}, allowed, {2}, allowed]
        self.assertEqual(place_receiver(77, 2, [8, 2], True),
                         dict(polling_cpus=[8, 2], auxiliary_cpus=[4, 6], auxiliary_threads=2,
                              capture_pid=77, polling_tids=[312, 111], auxiliary_tids=[77, 105],
                              placement_monotonic_ns=1234))
        self.assertEqual(set_mask.call_args_list, [call(312, {8}), call(111, {2}),
                                                   call(105, {4, 6}), call(77, {4, 6})])

    @patch("benchmark.time.monotonic_ns", return_value=4567)
    @patch("benchmark.os.getpriority")
    @patch("benchmark.os.setpriority")
    @patch("benchmark.os.sched_getaffinity")
    @patch("benchmark.Path.iterdir")
    def test_only_poller_threads_change_nice_and_verify_it(self, tasks, get, set_nice, get_nice, _time):
        import os
        tasks.return_value = [Path("77"), Path("110"), Path("101"), Path("112")]
        masks = [{0, 1}, {0, 1}, {0}, {0, 1}, {1}]
        get.side_effect = masks * 2
        get_nice.side_effect = [-5, -5, 0]
        self.assertEqual(place_receiver(77, 2, None, False, -5),
                         dict(polling_cpus=[0, 1], auxiliary_cpus=[0, 1],
                              auxiliary_threads=2, poll_nice=-5, capture_pid=77,
                              polling_tids=[110, 112], auxiliary_tids=[77, 101],
                              placement_monotonic_ns=4567))
        self.assertEqual(set_nice.call_args_list,
                         [call(os.PRIO_PROCESS, 110, -5), call(os.PRIO_PROCESS, 112, -5)])
        with self.assertRaisesRegex(RuntimeError, "thread 110"):
            place_receiver(77, 2, None, False, -5)

    @patch("benchmark.os.sched_setaffinity")
    @patch("benchmark.os.sched_getaffinity")
    @patch("benchmark.Path.iterdir")
    def test_invalid_placement_makes_no_affinity_changes(self, tasks, get, set_mask):
        tasks.return_value = [Path("77"), Path("99")]
        get.side_effect = [{0, 1}, {0, 1}, {0, 1, 2}, {0, 1, 2}, {1}]
        with self.assertRaises(ValueError):
            place_receiver(77, 2, None, True)
        with self.assertRaises(ValueError):
            place_receiver(77, 1, [4], False)
        with self.assertRaises(RuntimeError):
            place_receiver(77, 1, [2], True)
        set_mask.assert_not_called()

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
        self.assertEqual(prepare_case.call_count, 3)

    @patch("benchmark.prepare")
    @patch("benchmark.trial", return_value=dict(qualified=True))
    def test_change_after_calibration_cancels_live_trial(self, trial, prepare_case):
        prepare_case.side_effect = [dict(rx_mac="a"), dict(rx_mac="b")]
        with self.assertRaisesRegex(RuntimeError, "changed after calibration"):
            campaign(self.args)
        trial.assert_called_once_with(dict(rx_mac="a"), self.args.out / "1-baseline", live=False)

    @patch("benchmark.prepare")
    @patch("benchmark.trial")
    def test_shorter_calibration_still_gates_each_full_length_capture(self, trial, prepare_case):
        self.args.repeat = 3
        self.args.seconds = 300
        self.args.calibration_seconds = 20
        settings = dict(seconds=300, rate=200, duplex=True, wire_samples=True)
        prepare_case.return_value = settings.copy()
        ready = dict(qualified=True)
        captured = dict(ready, reconciled=True, complete=True)
        trial.side_effect = [ready, captured, dict(qualified=False), ready, captured]
        self.assertEqual(campaign(self.args), 2)
        self.assertEqual(prepare_case.return_value, settings)
        off = dict(settings, seconds=20, capture_seconds=300)
        self.assertEqual(trial.call_args_list, [
            call(off, self.args.out / "1-baseline", live=False),
            call(settings, self.args.out / "1-capture", live=True),
            call(off, self.args.out / "2-baseline", live=False),
            call(off, self.args.out / "3-baseline", live=False),
            call(settings, self.args.out / "3-capture", live=True),
        ])

    @patch("sys.stderr")
    def test_calibration_duration_requires_two_windows_and_valid_bounds(self, _stderr):
        args = ["--sender", "s", "--receiver", "r", "--tx", "tx", "--rx", "rx",
                "--workdir", "lab", "--out", "test", "--rate", "1"]
        self.assertIsNone(parse_args(args).calibration_seconds)
        for seconds in (1, 300):
            self.assertEqual(parse_args([*args, "--calibration-seconds", str(seconds)]).calibration_seconds,
                             seconds)
        for options in (["0"], ["301"], ["10", "--calibrate-only"]):
            with self.subTest(options=options), self.assertRaises(SystemExit):
                parse_args([*args, "--calibration-seconds", *options])

    @patch("benchmark.prepare")
    @patch("benchmark.trial")
    def test_mismatched_submission_and_export_counts_fail(self, trial, _prepare):
        self.args.repeat = 1
        trial.side_effect = [dict(qualified=True), dict(qualified=True, reconciled=False)]
        self.assertEqual(campaign(self.args), 3)

    @patch("benchmark.prepare")
    @patch("benchmark.trial")
    def test_require_complete_checks_every_capture_without_masking_failures(self, trial, _prepare):
        baseline = dict(qualified=True)
        passed = dict(qualified=True, reconciled=True, complete=True)
        lost = dict(passed, complete=False)
        self.args.repeat = 2
        for index, (strict, first, last, expected) in enumerate([
            (False, lost, passed, 0), (True, passed, passed, 0),
            (True, lost, passed, 4), (True, passed, lost, 4),
            (True, lost, dict(lost, qualified=False), 2),
            (True, dict(lost, reconciled=False), lost, 3),
        ]):
            with self.subTest(strict=strict, first=first, last=last):
                self.args.out = self.args.out.with_name(f"check-{index}")
                self.args.require_complete = strict
                trial.side_effect = [baseline, first, baseline, last]
                self.assertEqual(campaign(self.args), expected)
                self.assertEqual(trial.call_count, 4)
                trial.reset_mock()

    @patch("sys.stderr")
    def test_calibration_has_no_completeness_check(self, _stderr):
        with self.assertRaises(SystemExit):
            parse_args(["--sender", "s", "--receiver", "r", "--tx", "tx", "--rx", "rx",
                        "--workdir", "lab", "--out", "test", "--rate", "1",
                        "--calibrate-only", "--require-complete"])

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
                capture.return_value = nullcontext(checked_export(exported=100, csv_packets=102,
                                                        matched=102 + dropped, submitted=102,
                                                        ring_dropped=dropped, grouped_skbs=0,
                                                        extra_segments=0))
                assess.return_value = dict(qualified=qualified, buffer_misses=missed)
                with patch("builtins.print"):
                    result = trial(case, self.args.out.with_name(f"{sent}-{missed}-{dropped}-{qualified}"), live=True)
                self.assertTrue(result["reconciled"])
                self.assertEqual(result["complete"], expected)

    @patch("benchmark.query")
    def test_baseline_preserves_both_readings_when_a_counter_decreases(self, query):
        case = dict(prime=None, receiver="r", sender="s", rx="eth1", worker="helper", seconds=1)
        before = dict(rx_packets_phy=50, rx_out_of_buffer=2**32 - 1)
        after = dict(rx_packets_phy=250, rx_out_of_buffer=6)
        query.side_effect = ["rx_packets_phy: 50\nrx_out_of_buffer: 4294967295", '{"sent": 200}',
                             "rx_packets_phy: 250\nrx_out_of_buffer: 6"]
        with self.assertRaisesRegex(ValueError, "counter reset or wrap.*rx_out_of_buffer"):
            trial(case, self.args.out, live=False)
        self.assertEqual(json.loads((self.args.out / "rx-counters.json").read_text()),
                         dict(before=before, after=after))
        self.assertFalse((self.args.out / "summary.json").exists())

    @patch("benchmark.query")
    def test_jumbo_requires_mtu_on_both_ports(self, query):
        self.args.size = "jumbo"
        query.side_effect = ["1 800000 02:00:00:00:00:01", "9000",
                             "1 800000 02:00:00:00:00:02", "1500"]
        with self.assertRaisesRegex(ValueError, "eth2 requires MTU 9000"):
            prepare(self.args)

    @patch("benchmark.query")
    def test_numeric_frame_size_checks_actual_jumbo_mtu(self, query):
        self.args.size = "4018"
        query.side_effect = ["1 800000 02:00:00:00:00:01", "4000",
                             "1 800000 02:00:00:00:00:02", "3999"]
        with self.assertRaisesRegex(ValueError, "eth2 requires MTU 4000"):
            prepare(self.args)

    @patch("sys.stderr")
    def test_verbs_tuple_count_limits(self, _stderr):
        args = ["--sender", "s", "--receiver", "r", "--tx", "tx", "--rx", "rx",
                "--workdir", "lab", "--out", "test", "--rate", "200", "--size", "364"]
        for options in ([], ["--verbs-profile", "mixed-sessions", "--verbs-tagged"]):
            cmd = [*args, *options, "--verbs-flows"]
            for n in (1, 300000, 524289, 600000, 1000000):
                self.assertEqual(parse_args([*cmd, str(n)]).verbs_flows, n)
            for n in (0, 1000001):
                with self.subTest(n=n), self.assertRaises(SystemExit):
                    parse_args([*cmd, str(n)])

    @patch("sys.stderr")
    def test_long_verbs_runs_sample_counters_and_bound_calibration(self, _stderr):
        args = ["--sender", "s", "--receiver", "r", "--tx", "tx", "--rx", "rx",
                "--workdir", "lab", "--out", "test", "--seconds", "3600", "--size", "64"]
        for rate, duration in [(200, 10), (800, 3)]:
            run = parse_args([*args, "--rate", str(rate), "--verbs-flows", "10000"])
            self.assertEqual((run.wire_samples, run.calibration_seconds), (True, duration))
        for extra in [[], ["--verbs-flows", "1", "--calibrate-only"],
                      ["--verbs-flows", "1", "--seconds", "3601"]]:
            with self.subTest(extra=extra), self.assertRaises(SystemExit):
                parse_args([*args, "--rate", "1", *extra])

    def test_stream_minimum_applies_to_numeric_frame_sizes(self):
        from contextlib import redirect_stderr
        import io
        args = ["--sender", "sender", "--receiver", "receiver", "--tx", "eth1", "--rx", "eth2",
                "--workdir", "lab", "--out", str(self.args.out), "--rate", "200", "--verbs-flows",
                "10000", "--verbs-profile", "mixed-sessions", "--size"]
        self.assertEqual(parse_args([*args, "79"]).size, "79")
        for size in ["78", "9019"]:
            with self.subTest(size=size), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse_args([*args, size])

    @patch("benchmark.assess")
    @patch("benchmark.query")
    @patch("benchmark.capture")
    def test_verbs_uses_port_misses_and_completion_counts(self, capture, query, assess):
        case = dict(prime=None, receiver="r", sender="s", rx="eth1", worker="helper", seconds=1)
        query.side_effect = ["rx_packets_phy: 0", '{"sent": 100}', "rx_packets_phy: 100"]
        capture.return_value = nullcontext(checked_export(exported=98, csv_packets=98, processed_packets=98,
                                                port_buffer_misses=2, received_frames=98))
        assess.return_value = dict(qualified=True, host_gap=100, buffer_misses=0)
        with patch("builtins.print"):
            result = trial(case, self.args.out, live=True)
        self.assertEqual((result["host_gap"], result["buffer_misses"], result["netdev_gap"],
                          result["reconciled"], result["complete"]), (2, 2, 100, True, False))
        self.assertNotIn("ring_dropped", result)

    @patch("benchmark.assess")
    def test_upstream_drops_do_not_disappear_on_a_tuple_match(self, assess):
        from benchmark import summarize
        self.args.out.mkdir()
        assess.return_value = dict(qualified=True, host_gap=100, buffer_misses=0, priority_discards=2)
        metrics = checked_export(processed_packets=100, csv_packets=100, received_frames=100,
                       exported=100, port_buffer_misses=0)
        with patch("builtins.print"):
            result = summarize({}, self.args.out, dict(sent=100), dict(rx_packets_phy=102), metrics)
        self.assertEqual((result["coverage"], result["reconciled"], result["complete"]),
                         (1, True, False))

    @patch("benchmark.assess", return_value=dict(qualified=True, buffer_misses=0))
    @patch("benchmark.query")
    @patch("benchmark.ssh")
    def test_both_windows_sample_the_port_but_only_one_captures(self, ssh, query, _assess):
        case = dict(prime=None, receiver="r", sender="s", rx="eth1", worker="helper",
                    workdir="bench", seconds=1, wire_samples=True)
        first = dict(seconds=0, probe_s=.003, packets=8, bytes=840, netdev_buffer_misses=25)
        for live in (False, True):
            out = self.args.out.with_name(str(live))
            second = dict(first, seconds=1, packets=108, bytes=7240,
                          netdev_buffer_misses=25 if live else 29)
            data = dict(wire_samples=[first, second])
            if live:
                data.update(checked_export(exported=100, csv_packets=100, matched=100,
                                           submitted=100, ring_dropped=0, grouped_skbs=0, extra_segments=0))
            helper = 'import sys; print("ready", flush=True); sys.stdin.read(); print(sys.argv[1])'
            ssh.return_value = [sys.executable, "-c", helper, json.dumps(data)]
            query.side_effect = ["", '{"sent": 100}', ""]
            with patch("builtins.print"):
                result = trial(case, out, live=live)
            self.assertEqual(ssh.call_args.args[-2], "--receive" if live else "--wire-only")
            self.assertEqual("complete" in result, live)
            self.assertNotIn("wire_samples", result)
            self.assertEqual(json.loads((out / "wire-samples.json").read_text()), [first, second])
            interval, = json.loads((out / "wire-intervals.json").read_text())
            self.assertEqual((interval["packets"], interval["netdev_buffer_misses"]),
                             (100, 0 if live else 4))

    def test_interior_decrease_invalidates_the_window_and_preserves_every_sample(self):
        from benchmark import save_intervals
        self.args.out.mkdir()
        other = self.args.out / "reverse"
        other.mkdir()
        samples = [dict(seconds=i, probe_s=.01, packets=i * 10, bytes=i * 640,
                        netdev_buffer_misses=n) for i, n in enumerate([20, 25, 2, 30])]
        with self.assertRaisesRegex(ValueError, "netdev_buffer_misses"):
            save_intervals([(self.args.out, dict(wire_samples=samples)),
                            (other, dict(wire_samples=samples[:2]))])
        self.assertEqual(json.loads((self.args.out / "wire-samples.json").read_text()), samples)
        self.assertEqual(json.loads((other / "wire-samples.json").read_text()), samples[:2])
        self.assertFalse((self.args.out / "wire-intervals.json").exists())

    @patch("benchmark.sys.stdin")
    @patch("benchmark.select.select")
    @patch("benchmark.port_sample")
    @patch("benchmark.verbs_device")
    def test_wire_only_observer_needs_no_verbs_device_or_export(self, device, sample, ready, _stdin):
        from benchmark import observe_window
        case = dict(seconds=3, rx="eth1", active_timeout=2, wire_samples=True, verbs_queues=8)
        ready.side_effect = [((), (), ()), ((), (), ()), ((1,), (), ())]
        sample.side_effect = [dict(seconds=i) for i in range(4)]
        with patch("builtins.print"), patch("benchmark.time.monotonic_ns", side_effect=[1000, 9000]), \
                patch("benchmark.time.monotonic", return_value=.000002):
            result = observe_window(case)
        self.assertEqual(result, dict(wire_samples=[dict(seconds=i) for i in range(4)],
                                      observer_start_monotonic_ns=1000, observer_end_monotonic_ns=9000))
        device.assert_not_called()
        self.assertTrue(all(call.args[-1] is None for call in sample.call_args_list))

    def test_verbs_summary_reads_no_ebpf_counters(self):
        from argparse import Namespace
        from gauntlet import capture_command, capture_summary
        args = Namespace(binary="rf", rx="eth1", verbs_queues=16, out=self.args.out, export="full-csv")
        self.assertEqual(capture_command(args)[:3], ["rf", "--threads", "16"])
        args.out.mkdir()
        (args.out / "capture.log").write_text(
            "Verbs received_frames=47, processed_packets=42, port_buffer_misses=3\n"
            "Total dropped packets: 3\n")
        (args.out / "flows.csv").write_text("data")
        (args.out / "capture-usage.json").write_text("{}")
        self.assertEqual(capture_summary(args), dict(received_frames=47, processed_packets=42,
                                                     port_buffer_misses=3, export_bytes=4))

    def test_tc_groups_require_one_valid_report_per_hook_and_family(self):
        from argparse import Namespace
        from gauntlet import capture_summary
        args = Namespace(out=self.args.out, export="full-csv")
        args.out.mkdir()
        (args.out / "flows.csv").write_text("data")
        (args.out / "capture-usage.json").write_text("{}")
        path = args.out / "capture.log"
        v4 = "TC segments ingress-ipv4 grouped_skbs=1 extra_segments=3\n"
        v6 = "TC segments ingress-ipv6 grouped_skbs=2 extra_segments=2\n"
        log = ("eBPF counters ingress-ipv4: matched_packets=1, submitted_events=1, dropped_packets=0\n"
               "eBPF counters ingress-ipv6: matched_packets=3, submitted_events=2, dropped_packets=1\n"
               + v4 + v6 + "Total dropped packets: 1\n")
        path.write_text(log)
        self.assertEqual(capture_summary(args), dict(matched=4, submitted=3, ring_dropped=1,
                                                     grouped_skbs=3, extra_segments=5, export_bytes=4))
        for bad in ("", v4, v6 + v6, v6.replace("ingress", "egress"),
                    v6.replace("=2", "=4"), v6.replace("skbs=2", "skbs=0"),
                    v6.replace("segments=2", "segments=1"), v6.replace("segments=2", "segments=2.1")):
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                path.write_text(log.replace(v6, bad))
                capture_summary(args)
        path.write_text(log.replace("submitted_events=1", "submitted_events=2")
                       .replace("submitted_events=2, dropped_packets=1", "submitted_events=1, dropped_packets=1"))
        with self.assertRaises(RuntimeError):
            capture_summary(args)
        args.send_to_peer = True
        path.write_text(log.split("Total")[0] + log.replace("ingress", "egress")
                        .replace("Total dropped packets: 1", "Total dropped packets: 2"))
        self.assertEqual(capture_summary(args), dict(matched=8, submitted=6, ring_dropped=2,
                                                     grouped_skbs=6, extra_segments=10, export_bytes=4))

    @patch("builtins.print")
    @patch("benchmark.assess")
    def test_tc_complete_requires_observed_single_segments(self, assess, _print):
        self.args.out.mkdir()
        metrics = checked_export(exported=10, csv_packets=10, matched=10, submitted=10,
                                 ring_dropped=0)
        for segments, complete in [({}, False), (dict(grouped_skbs=0, extra_segments=0), True),
                                   (dict(grouped_skbs=2, extra_segments=3), False),
                                   (dict(grouped_skbs=False, extra_segments=0), False)]:
            with self.subTest(segments=segments):
                assess.return_value = dict(qualified=True, buffer_misses=0)
                result = summarize({}, self.args.out, dict(sent=10), {}, {**metrics, **segments})
                self.assertEqual((result["qualified"], result["reconciled"], result["complete"]),
                                 (True, True, complete))

    def test_live_turnover_counts_final_records_only_for_test_traffic(self):
        from argparse import Namespace
        from benchmark import csv_summary
        from gauntlet import capture_command
        args = Namespace(binary="rf", rx="eth1", out=self.args.out, export="full-csv",
                         active_timeout=3)
        self.assertEqual(capture_command(args)[:3], ["rf", "--active-timeout", "3"])
        path = self.args.out.with_suffix(".csv")
        path.write_text("source_ip,source_port,destination_ip,destination_port,protocol,"
                        "packet_count,flow_expire_cause\n"
                        "198.18.0.1,9,198.19.0.1,10000,17,7,Active Timeout\n"
                        "198.18.0.1,9,198.19.0.1,10000,17,3,Exporter Shutdown\n"
                        "198.18.0.1,9,198.19.0.2,10000,17,5,Active Timeout\n")
        self.assertEqual(csv_summary(path, None, active_timeout=3),
                         dict(csv_packets=15, exported=10, test_rows=2, active_rows=1,
                              active_packets=7))

    def test_verbs_counts_cover_multiple_addresses_and_export_intervals(self):
        from benchmark import csv_summary
        from calibrate import tuple_digest
        path = self.args.out.with_suffix(".csv")
        header = "source_ip,source_port,destination_ip,destination_port,protocol,packet_count\n"
        path.write_text(header + "198.18.0.2,9,198.19.0.1,10000,17,5\n"
                         "198.18.0.1,9,198.19.0.1,65534,17,3\n"
                         "198.18.0.1,9,198.19.0.1,65534,17,1\n"
                         "198.18.0.1,9,198.19.0.1,65534,6,9\n")
        self.assertEqual(csv_summary(path, 55536),
                         dict(csv_packets=18, exported=9, active_tuples=2,
                              counts_sha256=tuple_digest([0] * 55534 + [4, 5])))
        with self.assertRaisesRegex(ValueError, "unexpected test tuple"):
            csv_summary(path, 55535)
        self.assertEqual(csv_summary(path, None), dict(csv_packets=18, exported=4))

    def test_paired_traffic_checks_orientation_tcp_flags_and_sequence_overlap(self):
        from benchmark import csv_summary
        from calibrate import tuple_digest
        path = self.args.out.with_suffix(".csv")
        header = ("source_ip,source_port,destination_ip,destination_port,protocol,packet_count,"
                  "fwd_packet_count,bwd_packet_count,total_ack_flag_count,flow_retransmission_count\n")
        rows = ("198.18.0.1,9,198.19.0.1,10000,17,7,3,4,0,0\n"
                "198.19.0.1,10001,198.18.0.1,9,6,5,4,1,5,3\n"
                "198.18.0.1,9,198.19.0.1,10001,6,2,2,0,2,1\n")
        path.write_text(header + rows)
        self.assertEqual(csv_summary(path, 2, "mixed-pairs"),
                         dict(csv_packets=14, exported=14, active_tuples=2,
                              counts_sha256=tuple_digest([3, 3, 4, 4]),
                              tcp_packets=7, retransmissions=4, invalid_rows=0))
        for bad in ["4,1,5,2", "4,1,4,3", "3,1,5,3"]:
            path.write_text(header + rows.replace("4,1,5,3", bad))
            self.assertEqual(csv_summary(path, 2, "mixed-pairs")["invalid_rows"], 1)

    @patch("benchmark.assess")
    @patch("benchmark.query")
    @patch("benchmark.capture")
    def test_equal_totals_cannot_mask_tuple_mismatch(self, capture, query, assess):
        case = dict(prime=None, receiver="r", sender="s", rx="eth1", worker="helper",
                    seconds=1, verbs_flows=2, size="min", rate=1, cpus=[2])
        tx = dict(seconds=1, requested=1488095, generated=100, completed=100, sent=100,
                  counts_sha256="expected", completion_events=10, post_batch=10,
                  start_ns=0, finish_ns=10**9, drain_ns=0,
                  workers=[dict(cpu=2, sent=100, completed=100, drain_ns=0)])
        query.side_effect = ["", json.dumps(tx), ""]
        capture.return_value = nullcontext(checked_export(exported=100, csv_packets=100, matched=100,
                                                submitted=100, ring_dropped=0, grouped_skbs=0,
                                                extra_segments=0, counts_sha256="wrong"))
        assess.return_value = dict(qualified=True, buffer_misses=0)
        with patch("builtins.print"):
            result = trial(case, self.args.out, live=True)
        self.assertEqual((result["qualified"], result["coverage"], result["reconciled"],
                          result["per_flow_match"], result["complete"]), (True, 1, True, False, False))

    @patch("benchmark.ssh")
    def test_duplex_barrier_keeps_result_after_done(self, ssh):
        helper = ('import sys; print("ready", flush=True); input(); '
                  'print("done"); print(sys.argv[1])')
        ssh.side_effect = [[sys.executable, "-c", helper, json.dumps(dict(sent=n))]
                           for n in (100, 101)]
        results, elapsed = synchronized_senders([dict(sender=h, worker="w", seconds=1)
                                                 for h in ("a", "b")])
        self.assertEqual(results, [dict(sent=100), dict(sent=101)])
        self.assertGreater(elapsed, 0)

    @patch("benchmark.select.select", return_value=([1], [], []))
    @patch("benchmark.subprocess.Popen")
    @patch("benchmark.synchronized_senders")
    @patch("benchmark.summarize")
    def test_duplex_stops_both_receivers_before_waiting_for_either_export(self, summarize, sync, popen, _):
        case = dict(duplex=True, prime=None, sender="a", receiver="b", tx="eth1", rx="eth2",
                    tx_mac="m1", rx_mac="m2", tx_mbps=200000, rx_mbps=200000,
                    seconds=300, workdir="bench")
        peers = [MagicMock(), MagicMock()]

        def finish(*, timeout):
            for peer in peers:
                peer.stdin.write.assert_called_once_with("\n")
                peer.stdin.flush.assert_called_once_with()
            self.assertEqual(timeout, 600)
            return "{}", None

        for peer in peers:
            peer.__enter__.return_value = peer
            peer.returncode = 0
            peer.stdout.readline.return_value = "ready\n"
            peer.communicate.side_effect = finish
        popen.side_effect = peers
        sync.return_value = ([dict(seconds=300, counters=dict(rx_packets_phy=1, rx_bytes_phy=64))] * 2, 300)
        summarize.return_value = dict(qualified=True, reconciled=True, complete=True)
        with patch("builtins.print"):
            result = trial(case, self.args.out, live=True)
        self.assertTrue(result["complete"])
        for peer in peers:
            peer.communicate.assert_called_once()

    def test_delivery_does_not_replace_worker_completion_evidence(self):
        case = dict(rate=1, size="min", seconds=1, cpus=[2, 4], verbs_flows=1)
        n = 1_488_128
        worker = dict(cpu=2, sent=n // 2, completed=n // 2, drain_ns=76)
        workers = [worker, dict(worker, cpu=4, drain_ns=67)]
        tx = dict(seconds=1, sent=n, generated=n, completed=n, errors=0,
                  requested=1_488_095, workers=workers, post_batch=32,
                  completion_events=n // 32, start_ns=100, finish_ns=1000000100, drain_ns=76,
                  counters=dict(tx_packets_phy=n), counts_sha256="expected")
        rx = dict(rx_packets_phy=n, rx_bytes_phy=64*n, rx_packets=n, rx_out_of_buffer=0,
                  rx_64_bytes_phy=n)
        metrics = checked_export(exported=n, csv_packets=n, processed_packets=n, received_frames=n,
                       port_buffer_misses=0, counts_sha256="expected")
        self.args.out.mkdir()
        with patch("builtins.print"):
            passed = summarize(case, self.args.out, tx, rx, metrics)
            self.assertTrue(passed["complete"])
            with self.assertRaisesRegex(ValueError, "receiver script"):
                summarize(case, self.args.out, tx, rx, dict(metrics, export_schema_sha256=None))
            for error in ("duplicate_shutdown_rows", "direction_errors"):
                mismatch = summarize(case, self.args.out, tx, rx, dict(metrics, **{error: 1}))
                self.assertEqual((mismatch["reconciled"], mismatch["complete"]), (True, False))
                with self.assertRaisesRegex(ValueError, "receiver script"):
                    summarize(case, self.args.out, tx, rx, {k: v for k, v in metrics.items() if k != error})
            for key, value in [("completed", n-32), ("completion_events", 1), ("post_batch", 0),
                               ("generated", n+1), ("requested", n), ("workers", []),
                               ("workers", workers[::-1]), ("drain_ns", 28),
                               ("finish_ns", 10), ("start_ns", 1_000_100),
                               ("workers", [dict(worker, completed=0), workers[1]])]:
                with self.subTest(key=key, value=value):
                    result = summarize(case, self.args.out, dict(tx, **{key: value}), rx, metrics)
                    self.assertFalse(result["complete"])
                    self.assertIn("inconsistent verbs completion evidence", result["issues"])
                    self.assertFalse(summarize(case, self.args.out, dict(tx, **{key: value}), rx,
                                               None)["qualified"])
            for key in ("workers", "completion_events", "completed", "requested", "drain_ns"):
                partial = tx.copy()
                del partial[key]
                self.assertFalse(summarize(case, self.args.out, partial, rx, metrics)["complete"])

    def test_control_frames_use_a_wire_byte_request(self):
        from benchmark import completed_transmission
        case = dict(rate=1, size="mix-364", seconds=2, cpus=[0], verbs_profile="mixed-sessions")
        tx = dict(seconds=2, generated=32, sent=32, completed=32, post_batch=32,
                  workers=[dict(cpu=0, sent=32, completed=32, drain_ns=0)], drain_ns=0,
                  start_ns=0, finish_ns=2*10**9, completion_events=1, requested=None,
                  requested_wire_bytes=325521*384*2)
        self.assertTrue(completed_transmission(case, tx))
        for change in (dict(requested=32), dict(requested_wire_bytes=250000000)):
            self.assertFalse(completed_transmission(case, dict(tx, **change)))

    @patch("benchmark.capture")
    @patch("benchmark.synchronized_senders")
    def test_duplex_uses_peer_receiver_and_one_interval(self, sync, capture):
        case = dict(duplex=True, prime=None, sender="a", receiver="b", tx="eth1", rx="eth2",
                    tx_mac="m1", rx_mac="m2", tx_mbps=200000, rx_mbps=200000,
                    seconds=10, rate=1, size="min", verbs_flows=1, cpus=[2])
        a, b = 14810016, 14880960
        tx = [dict(sent=n, counts_sha256=str(n), seconds=10, errors=0,
                   generated=n, completed=n, requested=14880950, post_batch=32,
                   completion_events=n // 32, start_ns=0, finish_ns=10**10, drain_ns=23,
                   workers=[dict(cpu=2, sent=n, completed=n, drain_ns=23)],
                   counters=dict(tx_packets_phy=n, rx_packets_phy=m, rx_bytes_phy=64 * m,
                                 rx_64_bytes_phy=m, rx_packets=m, rx_out_of_buffer=0))
              for n, m in [(a, b), (b, a)]]
        for elapsed, miss, qualified, complete in [(10.1, 0, True, True),
                                                    (11, 0, False, False),
                                                    (10.2, 1, True, False)]:
            sync.return_value = (tx, elapsed)
            capture.side_effect = [nullcontext(checked_export(exported=n, csv_packets=n, processed_packets=n,
                                                     received_frames=n, port_buffer_misses=loss,
                                                     counts_sha256=str(n)))
                                   for n, loss in [(a, 0), (b, miss)]]
            with patch("builtins.print"):
                result = trial(case, self.args.out.with_name(str(elapsed)), live=True)
            reverse = sync.call_args.args[0][1]
            self.assertEqual([reverse[k] for k in ("sender", "receiver", "tx", "rx",
                                                   "tx_mac", "rx_mac")],
                             ["b", "a", "eth2", "eth1", "m2", "m1"])
            self.assertEqual((result["qualified"], result["complete"]), (qualified, complete))
            self.assertAlmostEqual(result["aggregate_gbps"], (a + b) * 84 * 8e-9 / elapsed)
            self.assertAlmostEqual(result["overlap_lower_bound_s"], 20 - elapsed)

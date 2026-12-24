"""Decode the Tier 2 stream generator's headers without an RDMA device."""
from contextlib import redirect_stderr
from io import BytesIO, StringIO
from pathlib import Path
import ipaddress
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from benchmark import FULL_HEADER_SHA256, csv_summary, parse_args, summarize
from calibrate import SESSION_PACKETS, assess, control_frames, send_verbs, session_totals, tuple_digest
from identity_expect import expectations
from verify_ingress import checksum


class StreamsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    def run_mlx5_test(self, name):
        if sys.platform != "linux" or not shutil.which("cc"):
            self.skipTest("Linux C headers required")
        headers = subprocess.run(["cc", "-E", "-x", "c", "-"], text=True, capture_output=True,
                                 input="#include <infiniband/mlx5dv.h>\n")
        if headers.returncode:
            self.skipTest("mlx5 development headers unavailable")
        exe = self.directory / name
        receiver = Path(__file__).resolve().parents[2] / "rustiflow/src/realtime/verbs"
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                        "-I", receiver, Path(__file__).with_name(f"{name}.c"),
                        "-libverbs", "-lmlx5", "-o", exe],
                       check=True)
        return subprocess.check_output([exe], text=True)

    def test_multi_packet_requests(self):
        self.run_mlx5_test("test_empw")

    def test_striding_receive_completions(self):
        self.run_mlx5_test("test_striding")

    def test_identity_expectations_require_complete_raw_tx_counts(self):
        tx = dict(counts=[10, 4, 12, 6], payload_bytes=[200, 80, 240, 120],
                  sent=32, generated=32, completed=32, completion_events=1, post_batch=32,
                  tagged=True, errors=0, session_packets=0)
        self.assertEqual(list(expectations(tx)), ["RFTX1 2 0 32", "10 12 200 240", "4 6 80 120"])
        for invalid in [dict(tagged=False), dict(completed=31), dict(completion_events=2),
                        dict(counts=[10, 4, 11, 6]), dict(payload_bytes=640), dict(session_packets=31)]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                list(expectations(tx | invalid))
        udp = tx | dict(udp_worker_tags=True, frame_bytes=64, counts=[10, 4, 18],
                        payload_bytes=[180, 72, 324], workers=[dict(sent=32, completed=32)])
        self.assertEqual(list(expectations(udp)), [
            "RFTU1 3 1 32 64", "32", "10 0 180 0", "4 0 72 0", "18 0 324 0"])
        for invalid in [dict(workers=[]), dict(frame_bytes=65), dict(workers=[dict(sent=32, completed=31)])]:
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                list(expectations(udp | invalid))

    def test_identity_receiver(self):
        rows = self.run_mlx5_test("test_identity").splitlines()
        good, control, gaps, integrity, ordering, udp, wrong = map(json.loads, rows)

        def fields(row, names):
            return [row[k] for k in names.split()]

        self.assertEqual(fields(good, "matched queue_by_flow received data controls bidirectional_flows"),
                         [True, [0, 1, 0, 1], 140, 120, 20, 4])
        self.assertEqual(fields(control, "matched completed_tx received packet_count_mismatches "
                                        "missing_controls extra_controls"),
                         [False, 128, 128, 0, 1, 1])
        self.assertEqual(fields(gaps, "matched queue_by_flow split_flows duplicates direction_conflicts "
                                     "reordered missing_data missing_prefix missing_interior "
                                     "missing_suffix entirely_absent_data extra_data"),
                         [False, [-2, -1, 0, -1], 1, 1, 1, 1, 7, 1, 1, 3, 2, 1])
        self.assertEqual(fields(integrity, "matched background unexpected data bad_ip_checksums "
                                          "bad_transport_checksums bad_tags bad_payloads out_of_range "
                                          "missing_data packet_count_mismatches payload_byte_mismatches"),
                         [False, 1, 2, 4, 1, 2, 1, 1, 1, 0, 0, 0])
        self.assertEqual(fields(ordering, "matched missing_data packet_count_mismatches reordered"),
                         [False, 0, 0, 4])
        self.assertEqual(ordering["ordering"], dict(
            same_direction=2, opposite_direction=2, phc_earlier=1, phc_equal=1, phc_later=2,
            max_earlier_ns=10, max_later_ns=60, max_ordinal_gap=1, phc_regressions_on_advance=1))
        self.assertEqual(fields(udp, "matched ordinal_scope received reordered queue_by_flow fixed_size_match"),
                         [True, "tx_worker", 64, 0, [0, 1, 0, 1, 0, 1, 0], True])
        self.assertEqual(fields(wrong, "matched received missing_prefix missing_interior missing_suffix "
                                      "wrong_tuple duplicates bad_payloads bad_transport_checksums"),
                         [False, 62, 1, 2, 1, 1, 1, 1, 1])

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("cc"), "Linux C headers required")
    def test_tag_identifies_each_data_packet_and_covers_the_odd_tail(self):
        source = """
#include "stream_packet.h"
#include <stdio.h>
int main(void) {
    uint8_t bytes[9014] = {0};
    struct ether_header eth = {0};
    unsigned ids[] = {0, 1, 299998, 299999, 524287, 524288, 524289, 999998, 999999};
    unsigned sizes[] = {82, 83, 91, 1501, 9014};
    for (unsigned j = 0; j < sizeof(ids) / sizeof(*ids); j++) {
        unsigned id = ids[j];
        for (unsigned k = 0; k < sizeof(sizes) / sizeof(*sizes); k++) {
            for (unsigned d = 0; d < 2; d++) {
                struct segment seg = {sizes[k], d, 4, 8, TH_ACK};
                unsigned n = build_frame(bytes, eth, MIXED_STREAMS, id, seg);
                uint64_t ordinal = k == 4 ? (1ULL << 42) - 1 : (1ULL << 38) + k;
                tag_payload(bytes, id, seg, ordinal, n);
                fwrite(bytes, 1, seg.size, stdout);
            }
        }
        if (id & 1) {
            struct segment syn = session_segment(id, 0, 360, 0, 0, 0);
            unsigned n = build_frame(bytes, eth, MIXED_SESSIONS, id, syn);
            tag_payload(bytes, id, syn, 0, n);
            if (n) return 1;
            fwrite(bytes, 1, syn.size < ETH_ZLEN ? ETH_ZLEN : syn.size, stdout);
        }
    }
}
"""
        exe = self.directory / "tagged"
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", Path(__file__).parent,
                        "-x", "c", "-", "-o", exe], input=source, text=True, check=True)
        frames = BytesIO(subprocess.check_output([exe]))
        for index in (0, 1, 299998, 299999, 524287, 524288, 524289, 999998, 999999):
            tcp = bool(index & 1)
            v6 = bool(index & 2)
            for k, size in enumerate((82, 83, 91, 1501, 9014)):
                for reverse in (False, True):
                    ip = frames.read(size)[14:]
                    if v6:
                        segment = ip[40:]
                        pseudo = ip[8:40] + struct.pack("!I3xB", len(segment), ip[6])
                    else:
                        self.assertEqual(checksum(ip[:20]), 0)
                        segment = ip[20:]
                        pseudo = ip[12:20] + struct.pack("!BBH", 0, ip[9], len(segment))
                    self.assertEqual(checksum(pseudo + segment), 0)
                    payload = segment[20 if tcp else 8:]
                    tag = int.from_bytes(payload[:8], "big")
                    low_id = (tag >> 44) & ((1 << 19) - 1)
                    high_id = (tag >> 42) & 1
                    ordinal = (1 << 42) - 1 if k == 4 else (1 << 38) + k
                    self.assertEqual((tag >> 63, low_id | (high_id << 19),
                                      (tag >> 43) & 1, tag & ((1 << 42) - 1)),
                                     (1, index, reverse, ordinal))
                    if len(payload) >= 16:
                        self.assertTrue(any(payload[8:]))
            if tcp:
                control = frames.read(74 if v6 else 60)
                self.assertEqual(control[67 if v6 else 47], 2)
                if not v6:
                    self.assertEqual(control[54:], bytes(6))
        self.assertEqual(frames.read(), b"")

    def test_tagged_mode_accepts_fixed_udp_and_streams_with_room_for_tags(self):
        base = ["--sender", "s", "--receiver", "r", "--tx", "tx", "--rx", "rx",
                "--workdir", "work", "--out", "test", "--rate", "200", "--verbs-tagged"]
        streams = base + ["--verbs-flows", "1000", "--verbs-profile", "mixed-sessions"]
        udp = base + ["--verbs-flows", "1000"]
        for args in (base, udp + ["--verbs-profile", "tcp-pairs"], udp + ["--size", "mix-364"],
                     streams + ["--size", "85"]):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                parse_args(args)
        self.assertTrue(parse_args(udp + ["--size", "64"]).verbs_tagged)
        self.assertTrue(parse_args(streams + ["--size", "86"]).verbs_tagged)
        self.assertTrue(parse_args(streams + ["--size", "mix-364"]).verbs_tagged)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("cc"), "Linux C headers required")
    def test_wire_headers_reusing_a_slot(self):
        source = """
#include "stream_packet.h"
#include <stdio.h>
int main(void) {
    unsigned char frame[9014] = {0};
    struct ether_header eth = {0};
    unsigned sizes[] = {77, 244, 749, 1243, 1499, 9014};
    unsigned ids[] = {3, 0, 1, 2, 55536, 55537, 299998, 299999, 999996, 999997, 999998, 999999};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(*sizes); i++)
        for (unsigned j = 0; j < sizeof(ids) / sizeof(*ids); j++)
            for (unsigned r = 0; r < 2; r++) {
                struct segment seg = {sizes[i], r, 2, 1000, TH_ACK};
                unsigned n = build_frame(frame, eth, MIXED_STREAMS, ids[j], seg);
                if (n != sizes[i] - 14 - (ids[j] & 2 ? 40 : 20) - (ids[j] & 1 ? 20 : 8))
                    return 1;
                fwrite(frame, 1, sizes[i], stdout);
            }
}
"""
        exe = self.directory / "frames"
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", Path(__file__).parent,
                        "-x", "c", "-", "-o", exe], input=source, text=True, check=True)
        frames = BytesIO(subprocess.check_output([exe]))
        for size in (77, 244, 749, 1243, 1499, 9014):
            for index in (3, 0, 1, 2, 55536, 55537, 299998, 299999, 999996, 999997, 999998, 999999):
                for reverse in (False, True):
                    frame = frames.read(size)
                    packet = frame[14:]
                    tcp = bool(index & 1)
                    if index & 2:
                        self.assertEqual(frame[12:14], b"\x86\xdd")
                        left = ipaddress.IPv6Address("2001:db8:18::1") + index
                        right = ipaddress.IPv6Address("2001:db8:19::1")
                        self.assertEqual(int.from_bytes(packet[4:6], "big"), size - 54)
                        addresses, proto, body = packet[8:40], packet[6], packet[40:]
                        pseudo = addresses + struct.pack("!I3xB", len(body), proto)
                    else:
                        self.assertEqual(frame[12:14], b"\x08\x00")
                        left = ipaddress.IPv4Address("198.18.0.1") + index // 55535
                        right = ipaddress.IPv4Address("198.19.0.1")
                        self.assertEqual(int.from_bytes(packet[2:4], "big"), size - 14)
                        self.assertEqual(checksum(packet[:20]), 0)
                        addresses, proto, body = packet[12:20], packet[9], packet[20:]
                        pseudo = addresses + struct.pack("!BBH", 0, proto, len(body))
                    ports = (9, 10000 + index % 55535)
                    if reverse:
                        left, right, ports = right, left, ports[::-1]
                    self.assertEqual(addresses, left.packed + right.packed)
                    self.assertEqual(struct.unpack_from("!HH", body), ports)
                    self.assertEqual(proto, 6 if tcp else 17)
                    self.assertEqual(checksum(pseudo + body), 0)
                    if tcp:
                        self.assertEqual(struct.unpack_from("!IIHH", body, 4), (2, 1000, 0x5010, 8192))
                    else:
                        self.assertEqual(int.from_bytes(body[4:6], "big"), len(body))
                    self.assertFalse(any(body[20 if tcp else 8:]))
        self.assertEqual(frames.read(), b"")

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("cc"), "Linux C headers required")
    def test_tcp_sessions_preserve_sequence_space_and_control_lengths(self):
        source = """
#include "stream_packet.h"
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc != 4) return 2;
    unsigned packets = (unsigned)atoi(argv[1]);
    enum window_profile windows = atoi(argv[2]);
    enum option_profile options = atoi(argv[3]);
    uint8_t frame[360] = {0};
    struct ether_header eth = {0};
    for (unsigned id = 1; id <= 3; id += 2) {
        uint64_t bytes[] = {UINT32_MAX - 100, UINT32_MAX - 90};
        uint32_t seen[] = {0, 0};
        for (unsigned i = 0; i < packets * 2 + 3; i++) {
            unsigned size = options ? (i & 1 ? 95 : 94) : 360;
            struct segment seg = sized_session_segment(id, i, size, i & 1, bytes[0], bytes[1], packets);
            uint16_t window = advertised_window(windows, seg.reverse, i % packets);
            unsigned d = seg.reverse;
            unsigned n = build_option_frame(frame, eth, MIXED_SESSIONS, id, &seg, window,
                                             options, 1500, seen[d], seen[1 - d]);
            if (options) tag_payload(frame, id, seg, i, n);
            bytes[d] += n;
            seen[d]++;
            fwrite(frame, 1, seg.size < ETH_ZLEN ? ETH_ZLEN : seg.size, stdout);
        }
    }
}
"""
        exe = self.directory / "sessions"
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-I", Path(__file__).parent,
                        "-x", "c", "-", "-o", exe], input=source, text=True, check=True)
        for packets, windows, options in ((32, 1, 0), (128, 2, 0), (128, 3, 0),
                                          (SESSION_PACKETS, 0, 0), (4096, 0, 0),
                                          (64, 2, 1), (64, 3, 2)):
            with self.subTest(packets=packets, windows=windows, options=options):
                wire = subprocess.check_output([exe, str(packets), str(windows), str(options)])
                self.check_sessions(BytesIO(wire), packets, windows, options)

    def check_sessions(self, frames, packets, windows, options):
        for version in (4, 6):
            seen = [0, 0]
            seq = [2**32 - 100, 2**32 - 90]
            for i in range(2 * packets + 3):
                step = i % packets
                control = {0: (0, 2), 1: (1, 18), 2: (0, 16), packets - 4: (0, 17),
                           packets - 3: (1, 16), packets - 2: (1, 17),
                           packets - 1: (0, 16)}
                direction, flags = control.get(step, (i % 2, 16))
                extra = b""
                if options and step < 2:
                    extra += struct.pack("!BBH", 2, 4, 1460 if version == 4 else 1440)
                seen[direction] += 1
                if options == 2:
                    extra += bytes((4, 2) if step < 2 else (1, 1))
                    extra += struct.pack("!BBII", 8, 10, seen[direction], seen[1-direction] if step else 0)
                    if step < 2:
                        extra += bytes((1, 3, 3, 7))
                size = 94 + i % 2 if options else 360
                if step in control:
                    size = (54 if version == 4 else 74) + len(extra)
                ip = frames.read(max(60, size))[14:]
                if version == 4:
                    length = int.from_bytes(ip[2:4], "big")
                    self.assertEqual(length, size - 14)
                    self.assertEqual(checksum(ip[:20]), 0)
                    self.assertFalse(any(ip[length:]))
                    body = ip[20:length]
                    pseudo = ip[12:20] + struct.pack("!BBH", 0, 6, len(body))
                else:
                    self.assertEqual(int.from_bytes(ip[4:6], "big"), size - 54)
                    body = ip[40:]
                    pseudo = ip[8:40] + struct.pack("!I3xB", len(body), 6)
                self.assertEqual(checksum(pseudo + body), 0)
                header = (body[12] >> 4) * 4
                self.assertEqual((header, body[20:header]), (20 + len(extra), extra))
                self.assertEqual(len(body) == header, step in control)
                if options and step not in control:
                    tag = 1 << 63 | (1 if version == 4 else 3) << 44 | direction << 43 | i
                    self.assertEqual(body[header:header + 8], tag.to_bytes(8, "big"))
                self.assertEqual(int.from_bytes(body[:2], "big") != 9, bool(direction))
                self.assertEqual(struct.unpack_from("!IIxB", body, 4),
                                 (seq[direction], seq[1 - direction] if step else 0, flags))
                window = 8192
                if windows in (1, 2) and direction:
                    window = 20480
                if windows == 2:
                    window += (step // 3 % 16) * 256
                if windows == 3 and step % 13 == 9:
                    window = 0
                self.assertEqual(int.from_bytes(body[14:16], "big"), window)
                seq[direction] = (seq[direction] + len(body) - header + bool(flags & 3)) % 2**32
        self.assertEqual(frames.read(), b"")

    def test_session_length_requires_sessions_and_a_bounded_power_of_two(self):
        base = ["--sender", "s", "--receiver", "r", "--tx", "tx", "--rx", "rx",
                "--workdir", "work", "--out", "test", "--rate", "200", "--verbs-flows", "1000"]
        sessions = base + ["--verbs-profile", "mixed-sessions"]
        self.assertIsNone(parse_args(sessions).verbs_session_packets)
        self.assertEqual(parse_args(sessions + ["--verbs-session-packets", "64"]).verbs_session_packets, 64)
        for args, count in [(base, 64), (base + ["--verbs-profile", "mixed-streams"], 128),
                            (sessions, 16), (sessions, 4097), (sessions, 96)]:
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                parse_args(args + ["--verbs-session-packets", str(count)])
        self.assertEqual(parse_args(sessions + ["--verbs-windows", "zero"]).verbs_windows, "zero")
        for args in (base, base + ["--verbs-profile", "mixed-streams"]):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                parse_args(args + ["--verbs-windows", "endpoint"])

    def test_tcp_options_require_sessions_and_room_for_timestamp_data(self):
        base = ["--sender", "s", "--receiver", "r", "--tx", "tx", "--rx", "rx",
                "--workdir", "work", "--out", "test", "--rate", "200", "--verbs-flows", "1000"]
        sessions = base + ["--verbs-profile", "mixed-sessions"]
        self.assertIsNone(parse_args(sessions).verbs_tcp_options)
        for profile in ("udp", "mixed-streams", "mixed-pairs", "tcp-pairs"):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                parse_args(base + ["--verbs-profile", profile, "--verbs-tcp-options", "mss"])
        for mode, minimum in (("mss", 79), ("timestamp", 91)):
            for tagged in ([], ["--verbs-tagged"]):
                size = minimum + (7 if tagged else 0)
                args = sessions + ["--verbs-tcp-options", mode, *tagged, "--size"]
                self.assertEqual(parse_args(args + [str(size)]).verbs_tcp_options, mode)
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                    parse_args(args + [str(size - 1)])

    @patch("calibrate.verbs_device", return_value=Path("test_device"))
    @patch("calibrate.time.sleep")
    @patch("calibrate.subprocess.check_output")
    def test_udp_seed_and_hot_tuple_selection(self, run, _sleep, _device):
        base = "--sender s --receiver r --tx tx --rx rx --workdir lab --out trial --rate 200 --size 1518".split()
        options = "--verbs-seed 4294967295 --verbs-hot-percent 80".split()
        udp = ["--verbs-flows", "2"]
        for invalid in [[], ["--verbs-flows", "1"], udp + ["--verbs-tagged"],
                        udp + ["--verbs-profile", "tcp-pairs"], udp + ["--verbs-seed", "0"],
                        udp + ["--verbs-seed", "4294967296"], udp + ["--verbs-hot-percent", "0"],
                        udp + ["--verbs-hot-percent", "100"]]:
            with self.subTest(invalid=invalid), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                parse_args(base + options + invalid)
        case = vars(parse_args(base + udp + options + ["--cpus", "3,5"]))
        run.side_effect = ["tx_packets_phy: 1", '{"sent":10,"counts":[8,2]}', "tx_packets_phy: 11"]
        with patch.object(Path, "read_bytes", return_value=b"sender"):
            send_verbs(dict(case, tx_mac="source", rx_mac="target"))
        self.assertEqual(run.call_args_list[1].args[0][8:], ["--seed", "4294967295", "--hot-percent", "80", "3", "5"])

    @patch("calibrate.verbs_device", return_value=Path("test_device"))
    @patch("calibrate.time.sleep")
    @patch("calibrate.subprocess.check_output")
    def test_turnover_reaches_sender_and_readback(self, run, _sleep, _device):
        case = dict(tx="tx", tx_mac="source", rx_mac="target", rate=200, size="mix-364",
                    verbs_profile="mixed-sessions", verbs_flows=2, verbs_tagged=True,
                    verbs_session_packets=64, verbs_windows="sliding", seconds=10, cpus=[3, 5])
        run.side_effect = ["tx_packets_phy: 1",
                           '{"sent":64,"counts":[0,32,0,32],"payload_bytes":[0,28,0,29],'
                           '"session_packets":64,"windows":"sliding"}', "tx_packets_phy: 65"]
        with patch.object(Path, "read_bytes", return_value=b"sender"):
            result = send_verbs(case)
        self.assertEqual(run.call_args_list[1].args[0][8:],
                         ["mixed-sessions", "--tagged", "--session-packets", "64",
                          "--windows", "sliding", "3", "5"])
        self.assertEqual((result["tcp_sessions"], result["tcp_handshakes"],
                          result["control_ipv4"], result["payload_bytes"]), (1, 1, 7, 57))

        case["verbs_tcp_options"] = "mss"
        run.side_effect = ["tx_packets_phy: 1",
                           '{"sent":64,"counts":[0,32,0,32],"payload_bytes":[0,28,0,29],'
                           '"session_packets":64,"windows":"sliding","tcp_options":"mss"}',
                           "tx_packets_phy: 65"]
        with patch.object(Path, "read_bytes", return_value=b"sender"):
            result = send_verbs(case)
        self.assertEqual(run.call_args_list[-2].args[0][-6:],
                         ["--windows", "sliding", "--tcp-options", "mss", "3", "5"])
        self.assertEqual((result["tcp_options"], result["syn_ipv4"], result["syn_ipv6"]),
                         ("mss", 2, 0))

    def test_tcp_options_include_partial_handshakes_and_ethernet_padding(self):
        # One complete connection per family, then a lone SYN and a SYN/SYN-ACK pair.
        counts = [0, 33, 0, 34, 0, 0, 0, 0]
        for mode, sizes in (("mss", (64, 64, 82, 78)), ("timestamp", (78, 70, 98, 90))):
            totals = session_totals(counts, 32, mode)
            self.assertEqual(totals, dict(tcp_sessions=2, tcp_handshakes=2, control_ipv4=8,
                                          control_ipv6=9, syn_ipv4=3, syn_ipv6=4))
            expected = list(zip(sizes, [n / 67 for n in (3, 5, 4, 5)]))
            physical = sum(n * size for n, size in zip((3, 5, 4, 5), sizes)) + 50 * 512
            tx = dict(seconds=(physical + 20 * 67) * 8 / 200e9, sent=67, session_packets=32,
                      counters={"tx_packets_phy": 67}, errors=0, **totals)
            self.assertEqual(control_frames(tx, mode), expected)
            case = dict(size="512", rate=200, verbs_flows=4, verbs_profile="mixed-sessions",
                        verbs_session_packets=32, verbs_tcp_options=mode)
            small = 8 if mode == "mss" else 0
            rx = dict(rx_packets_phy=67, rx_bytes_phy=physical, rx_out_of_buffer=0,
                      rx_packets=67, rx_64_bytes_phy=small, rx_65_to_127_bytes_phy=17 - small,
                      rx_512_to_1023_bytes_phy=50)
            self.assertIn("unexpected TCP options profile", assess(case, tx, rx)["issues"])
            tx["tcp_options"] = mode
            self.assertTrue(assess(case, tx, rx)["qualified"])
            wrong = dict(rx, rx_64_bytes_phy=small + 1, rx_65_to_127_bytes_phy=16 - small)
            self.assertIn("frame histogram", assess(case, tx, wrong)["issues"])
            del tx["syn_ipv6"]
            self.assertIn("missing SYN counts", assess(case, tx, rx)["issues"])

    def test_short_sessions_count_partial_connections(self):
        for size in (32, 64, 128, 512, 2048):
            for tail in range(size):
                counts = [0, size, 0, size + tail]
                self.assertEqual(session_totals(counts, size),
                                 dict(tcp_sessions=2, tcp_handshakes=2 + (tail >= 3),
                                      control_ipv4=14 + min(3, tail) + max(0, tail - size + 4),
                                      control_ipv6=0))

    def test_partial_sessions_and_control_frames_count_towards_wire_rate(self):
        self.assertEqual(session_totals([1, 1024, 1, 1020, 0, 2, 3, 3]),
                         dict(tcp_sessions=1, tcp_handshakes=2, control_ipv4=9, control_ipv6=6))
        sizes = [(64, 2500), (78, 10000), (512, 87500)]
        physical = sum(size * n for size, n in sizes)
        rx = dict(rx_packets_phy=100000, rx_bytes_phy=physical, rx_out_of_buffer=0,
                  rx_packets=100000, rx_64_bytes_phy=2500, rx_65_to_127_bytes_phy=10000,
                  rx_512_to_1023_bytes_phy=87500)
        tx = dict(seconds=(physical + 20 * 100000) * 8 / 200e9, sent=100000,
                  counters={"tx_packets_phy": 100000}, errors=0, control_ipv4=2500, control_ipv6=10000)
        case = dict(size="512", rate=200, verbs_flows=4, verbs_profile="mixed-sessions")
        self.assertTrue(assess(case, tx, rx)["qualified"])
        shorter = dict(case, verbs_session_packets=64)
        self.assertEqual(assess(shorter, tx, rx)["issues"], ["unexpected TCP session length"])
        self.assertTrue(assess(shorter, dict(tx, session_packets=64), rx)["qualified"])
        self.assertEqual(assess(case, dict(tx, session_packets=64), rx)["issues"],
                         ["unexpected TCP session length"])
        sliding = dict(case, verbs_windows="sliding")
        self.assertEqual(assess(sliding, tx, rx)["issues"], ["unexpected TCP window profile"])
        self.assertTrue(assess(sliding, dict(tx, windows="sliding"), rx)["qualified"])
        rx["rx_64_bytes_phy"] = 0
        self.assertEqual(assess(case, tx, rx)["issues"], ["frame histogram"])

    def test_verify_session_close_and_unfinished_handshake(self):
        path = self.directory / "sessions.csv"
        header = ("source_ip,source_port,destination_ip,destination_port,protocol,packet_count,"
                  "fwd_packet_count,bwd_packet_count,total_ack_flag_count,flow_retransmission_count,"
                  "fwd_payload_len_total,bwd_payload_len_total,payload_len_total,header_len_total,"
                  "packet_len_total,flow_expire_cause,tcp_handshake_completed,tcp_close_style,"
                  "total_syn_flag_count,total_fin_flag_count,active_total,idle_total,iat_total\n")
        rows = ("198.18.0.1,9,198.19.0.1,10001,6,1024,512,512,1023,0,508,509,1017,20480,"
                "41977,TCP Normal Termination,1,four_way_fin,2,2,31.25,6000,6031.249999999\n"
                "198.18.0.1,9,198.19.0.1,10001,6,2,1,1,1,0,0,0,0,40,80,Exporter Shutdown,0,none,2,0,0,0,0\n")
        path.write_text(header + rows)
        result = csv_summary(path, 2, "mixed-sessions")
        self.assertEqual((result["tcp_sessions"], result["tcp_handshakes"], result["invalid_rows"]),
                         (1, 1, 0))
        short = rows.replace("1024,512,512,1023,0,508,509,1017,20480,41977",
                             "64,32,32,63,0,28,29,57,1280,2617")
        path.write_text(header + short)
        result = csv_summary(path, 2, "mixed-sessions", session_packets=64)
        self.assertEqual((result["tcp_sessions"], result["tcp_handshakes"], result["invalid_rows"]),
                         (1, 1, 0))
        self.assertEqual(csv_summary(path, 2, "mixed-sessions")["invalid_rows"], 1)
        for value, bad in [("1023", "1024"), ("TCP Normal Termination", "TCP Reset"),
                           ("four_way_fin", "none"), (",2,2,31", ",2,1,31"), (",0,none,", ",1,none,"),
                           ("31.25,6000", "0,6000")]:
            path.write_text(header + rows.replace(value, bad))
            self.assertEqual(csv_summary(path, 2, "mixed-sessions")["invalid_rows"], 1)

    def test_option_header_lengths_for_partial_sessions(self):
        path = self.directory / "options.csv"
        header = ("source_ip,source_port,destination_ip,destination_port,protocol,packet_count,"
                  "fwd_packet_count,bwd_packet_count,total_ack_flag_count,flow_retransmission_count,"
                  "fwd_payload_len_total,bwd_payload_len_total,payload_len_total,header_len_total,"
                  "packet_len_total,flow_expire_cause,tcp_handshake_completed,tcp_close_style,"
                  "total_syn_flag_count,total_fin_flag_count,active_total,idle_total,iat_total,"
                  "fwd_header_len_total,bwd_header_len_total,header_len_min,header_len_max\n")
        for mode, syn, normal in (("mss", 24, 20), ("timestamp", 40, 32)):
            for n in range(1, 4):
                total = min(2, n) * syn + max(0, n - 2) * normal
                forward = syn + (n == 3) * normal
                row = (f"2001:db8:18::4,9,2001:db8:19::1,10003,6,{n},{(n+1)//2},{n//2},{n-1},"
                       f"0,0,0,0,{total},{total+40*n},Exporter Shutdown,{int(n==3)},none,"
                       f"{min(2,n)},0,0,0,0,{forward},{total-forward},{normal if n==3 else syn},{syn}")
                for column in (None, 13, 14, 23, 24, 25, 26):
                    fields = row.split(",")
                    if column is not None:
                        fields[column] = "99"
                    path.write_text(header + ",".join(fields) + "\n")
                    result = csv_summary(path, 4, "mixed-sessions", tcp_options=mode)
                    self.assertEqual(result["invalid_rows"], int(column is not None))

    def test_streams_accept_imix_and_require_a_data_byte(self):
        args = ["--sender", "s", "--receiver", "r", "--tx", "a", "--rx", "b", "--out", "out",
                "--workdir", "lab", "--rate", "200", "--verbs-flows", "2", "--verbs-profile",
                "mixed-streams"]
        self.assertEqual(parse_args(args).size, "caida-b")
        for extra in (["--size", "min"], ["--cpus", "0,1,2"]):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                parse_args(args + extra)

    def test_reverse_first_and_variable_directional_bytes(self):
        path = self.directory / "flows.csv"
        header = ("source_ip,source_port,destination_ip,destination_port,protocol,packet_count,"
                  "fwd_packet_count,bwd_packet_count,total_ack_flag_count,flow_retransmission_count,"
                  "fwd_payload_len_total,bwd_payload_len_total,payload_len_total,header_len_total,"
                  "packet_len_total\n")
        rows = ("2001:db8:19::1,10003,2001:db8:18::4,9,6,3,2,1,3,0,500,40,540,60,720\n"
                "198.18.0.1,9,198.19.0.1,10000,17,1,1,0,0,0,64,0,64,8,92\n")
        path.write_text(header + rows)
        report = csv_summary(path, 4, "mixed-streams")
        self.assertEqual(report, dict(csv_packets=4, exported=4, active_tuples=2,
                                      ipv6_packets=3, tcp_packets=3, retransmissions=0, invalid_rows=0,
                                      counts_sha256=tuple_digest([1, 0, 0, 1, 0, 0, 0, 2]),
                                      payload_bytes=604, payload_sha256=tuple_digest([64, 0, 0, 40, 0, 0, 0, 500])))
        for field in ("720", "540", "60"):
            path.write_text(header + rows.replace("," + field, ",99", 1))
            self.assertEqual(csv_summary(path, 4, "mixed-streams")["invalid_rows"], 1)
        path.write_text(header + rows.replace("10003", "10002"))
        with self.assertRaisesRegex(ValueError, "unexpected test tuple"):
            csv_summary(path, 4, "mixed-streams")

    def test_digest_distinguishes_high_tuple_ids_in_both_ip_families(self):
        path = self.directory / "flows.csv"
        header = ("source_ip,source_port,destination_ip,destination_port,protocol,packet_count,"
                  "fwd_packet_count,bwd_packet_count,total_ack_flag_count,flow_retransmission_count,"
                  "fwd_payload_len_total,bwd_payload_len_total,payload_len_total,header_len_total,"
                  "packet_len_total\n")
        rows = ("198.18.0.1,9,198.19.0.1,10000,17,1,1,0,0,0,8,0,8,8,36\n"
                "198.18.0.10,9,198.19.0.1,34473,17,2,1,1,0,0,20,30,50,16,106\n"
                "2001:db8:19::1,10369,2001:db8:18::f:4240,9,6,3,2,1,3,0,500,40,540,60,720\n")
        path.write_text(header + rows)
        flows = 1_000_000
        report = csv_summary(path, flows, "mixed-streams")
        expected = [0] * (2 * flows)
        expected[0] = expected[524288] = expected[flows + 524288] = expected[flows - 1] = 1
        expected[-1] = 2
        self.assertEqual(report["counts_sha256"], tuple_digest(expected))
        expected[0], expected[524288], expected[flows + 524288] = 8, 20, 30
        expected[flows - 1], expected[-1] = 40, 500
        self.assertEqual(report["payload_sha256"], tuple_digest(expected))
        self.assertEqual((report["invalid_rows"], report["active_tuples"]), (0, 3))
        with self.assertRaisesRegex(ValueError, "unexpected test tuple"):
            csv_summary(path, flows - 1, "mixed-streams")

    @patch("benchmark.assess")
    def test_payload_digest_guards_equal_packet_totals(self, assess):
        assess.return_value = dict(qualified=True, host_gap=100, buffer_misses=0)
        metrics = dict(processed_packets=100, csv_packets=100, received_frames=100,
                       export_schema_sha256=FULL_HEADER_SHA256, export_rows=1, direction_errors=0,
                       test_rows=1, duplicate_shutdown_rows=0,
                       exported=100, port_buffer_misses=0, counts_sha256="same", payload_sha256="a")
        with patch("builtins.print"):
            case = dict(verbs_profile="mixed-streams", verbs_flows=4, cpus=[2],
                        seconds=1, rate=1, size="min")
            tx = dict(seconds=1, requested=1488095, generated=100, completed=100, sent=100,
                      counts_sha256="same", payload_sha256="b", completion_events=10,
                      post_batch=10, start_ns=0, finish_ns=10**9, drain_ns=0,
                      workers=[dict(cpu=2, sent=100, completed=100, drain_ns=0)])
            result = summarize(case, self.directory, tx, dict(rx_packets_phy=100), metrics)
        self.assertTrue(result["qualified"])
        self.assertEqual((result["coverage"], result["reconciled"], result["payload_match"],
                          result["per_flow_match"], result["complete"]), (1, True, False, False, False))

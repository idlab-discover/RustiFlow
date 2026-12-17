"""Decode the Tier 2 stream generator's headers without an RDMA device."""
from contextlib import redirect_stderr
from io import BytesIO, StringIO
from pathlib import Path
import ipaddress
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from benchmark import csv_summary, parse_args, summarize
from calibrate import tuple_digest
from verify_ingress import checksum


class StreamsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("cc"), "Linux C headers required")
    def test_wire_headers_reusing_a_slot(self):
        source = """
#include "stream_packet.h"
#include <stdio.h>
int main(void) {
    unsigned char frame[9014] = {0};
    struct ether_header eth = {0};
    unsigned sizes[] = {77, 244, 749, 1243, 1499, 9014};
    unsigned ids[] = {3, 0, 1, 2, 55536, 55537, 299998, 299999};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(*sizes); i++)
        for (unsigned j = 0; j < sizeof(ids) / sizeof(*ids); j++)
            for (unsigned r = 0; r < 2; r++) {
                unsigned n = build_frame(frame, eth, sizes[i], MIXED_STREAMS, ids[j], r,
                                         0x100000001ull, 999);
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
            for index in (3, 0, 1, 2, 55536, 55537, 299998, 299999):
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

    @patch("benchmark.assess")
    def test_payload_digest_guards_equal_packet_totals(self, assess):
        assess.return_value = dict(qualified=True, host_gap=100, buffer_misses=0)
        metrics = dict(processed_packets=100, csv_packets=100, received_frames=100,
                       exported=100, port_buffer_misses=0, counts_sha256="same", payload_sha256="a")
        with patch("builtins.print"):
            result = summarize(dict(verbs_profile="mixed-streams", verbs_flows=4), self.directory,
                               dict(sent=100, counts_sha256="same", payload_sha256="b"),
                               dict(rx_packets_phy=100), metrics)
        self.assertEqual((result["coverage"], result["reconciled"], result["payload_match"],
                          result["per_flow_match"], result["complete"]), (1, True, False, False, False))

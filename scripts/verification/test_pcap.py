"""Run after cargo build with python3 -B -m unittest scripts.verification.test_pcap.

RUSTIFLOW_BIN selects another build. Installing DuckDB enables independent Parquet readback.
"""

import csv
import os
import subprocess
import unittest
from dataclasses import replace
from importlib.util import find_spec
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts.ethernet.verify_ingress import SPACING_US, TRACE_EPOCH, frames, write_trace
from scripts.verification.domains import trace_bytes, traces
from scripts.verification.features import expected
from scripts.verification.ingress import check_rows
from scripts.verification.readback import differences, read_csv, read_parquet
from scripts.verification.traffic import (
    BWD,
    FWD,
    ICMP,
    ICMPV6,
    TCP,
    UDP,
    Flow,
    Packet,
    capture,
)

BINARY = Path(os.environ.get("RUSTIFLOW_BIN", "target/debug/rustiflow")).resolve()
NORMAL = "TCP Normal Termination"
RESET = "TCP Reset"


def mixed():
    client = 2**32 - 4
    syn = Packet(0, FWD, "SCE", client, options=bytes.fromhex("020405b4"))
    synack = Packet(111, BWD, "SAE", 10, client + 1)
    ack = Packet(223, FWD, "A", client + 1, 11)
    opening = (syn, synack, ack)
    request = Packet(340, FWD, "PA", client + 1, 11, 11)
    reply = Packet(630, BWD, "PA", 11, 8, 205)
    fin = Packet(701, FWD, "FA", 8, 216)
    peer_fin = Packet(802, BWD, "FA", 216, 9)
    final = Packet(930, FWD, "A", 9, 217)
    reordered = (
        synack,
        syn,
        ack,
        request,
        replace(request, us=431),
        Packet(521, BWD, "A", 11, 8, window=0),
        Packet(585, BWD, "A", 11, 8, window=0),
        reply,
        fin,
        peer_fin,
        final,
    )
    mismatched = (syn, replace(synack, ack=client), ack, Packet(275, BWD, "R", 11))
    rejected = (syn, synack, replace(ack, flags="RA"))
    aborted = opening + (request, reply, fin, peer_fin, replace(final, flags="RA"))
    half = opening + (request, reply, fin)
    simultaneous = half + (replace(peer_fin, ack=8), final, Packet(991, BWD, "A", 217, 9))
    gaps = opening + (
        Packet(250, FWD, "PA", 4, 11, 4),
        Packet(260, FWD, "PA", client + 1, 11, 7),
        Packet(274, FWD, "PA", 2, 11, 6),
        Packet(295, BWD, "A", 11, 8),
    )
    datagrams = (
        Packet(0, FWD),
        Packet(3, FWD, payload=82),
        Packet(3, FWD, payload=210),
        Packet(16, FWD, payload=466),
        Packet(5_000_016, BWD, payload=978),
        Packet(10_000_017, BWD, payload=1472),
        Packet(10_000_211, BWD, payload=51),
        Packet(10_000_190, BWD, payload=17),
        Packet(10_001_021, BWD, payload=17),
    )
    burst = tuple(Packet(42, FWD, payload=n) for n in (17, 61, 43, 91))
    echo = (Packet(71, FWD, payload=59), Packet(102, BWD, payload=59))
    return (
        Flow(4, TCP, 53001, reordered, NORMAL, handshake=True, close="four_way_fin"),
        Flow(4, TCP, 53001, (replace(fin, us=998),), close="half_close"),
        Flow(6, TCP, 53001, rejected, RESET, close="reset"),
        Flow(4, TCP, 53004, mismatched, RESET, close="reset"),
        Flow(6, TCP, 53002, aborted, RESET, handshake=True, close="reset"),
        Flow(4, TCP, 53002, half, handshake=True, close="half_close"),
        Flow(4, TCP, 53003, simultaneous, NORMAL, handshake=True, close="simultaneous_fin"),
        Flow(6, TCP, 30001, gaps, handshake=True),
        Flow(4, UDP, 53001, datagrams),
        Flow(6, UDP, 53001, burst),
        Flow(4, ICMP, 0, echo),
        Flow(6, ICMPV6, 0, echo),
    )


def cases():
    for name, flows, records in traces():
        yield name, trace_bytes(records), flows, []

    sessions = mixed()
    for kind in ("pcap", "fcs", "pcapng"):
        yield kind, capture(sessions, kind), sessions, []

    burst = Flow(6, UDP, 53400, tuple(Packet(13 * i, FWD, payload=i % 61) for i in range(1025)))
    yield "batch", capture([burst]), [burst], []

    def udp(*times, cause="Exporter Shutdown"):
        return Flow(4, UDP, 53000, tuple(Packet(t, FWD, payload=32) for t in times), cause)

    expires = [
        udp(0, 2_000_000, 4_000_000, cause="Active Timeout"),
        udp(5_000_000, 5_000_001, cause="Idle Timeout"),
        udp(8_000_001),
    ]
    args = ["--active-timeout", "4", "--idle-timeout", "2", "--expiration-check-interval", "1"]
    yield "expires", capture(expires), expires, args
    live = udp(123, 80, 2_000_122, 2_000_123, 7_000_123, 8_000_123, 8_900_000)
    snapshots = [replace(live, packets=live.packets[:n], cause="None") for n in (4, 5, 6)]
    yield "snapshots", capture([live]), [*snapshots, live], ["--early-export", "2"]


def key(row):
    return row["ip_version"], row["protocol"], row["flow_duration_us"], row["packet_count"]


class PcapOracle(unittest.TestCase):
    def compare(self, fmt, read):
        for (case, data, flows, args), threads, clean in product(cases(), (1, 3), (False, True)):
            with (
                self.subTest(case=case, threads=threads, clean=clean),
                TemporaryDirectory() as work,
            ):
                source = Path(work) / "trace.pcap"
                source.write_bytes(data)
                path = Path(work) / f"rows.{fmt}"
                command = [
                    BINARY,
                    "-f",
                    "rustiflow",
                    "-o",
                    fmt,
                    "--header",
                    "--threads",
                    str(threads),
                ]
                command.extend(["--export-path", path, *args])
                if clean:
                    command.append("--drop-contaminant-features")
                subprocess.run([*command, "pcap", source], cwd=work, check=True, timeout=30)
                wanted = sorted((expected(f, clean) for f in flows), key=key)
                schema = {name: type(value) for name, value in wanted[0].items()}
                self.assertEqual(len(schema), 194 if clean else 203)
                self.assertEqual(len(set(map(key, wanted))), len(flows))
                actual = sorted(read(path, schema), key=key)
                self.assertEqual(list(map(key, actual)), list(map(key, wanted)))
                for got, want in zip(actual, wanted, strict=True):
                    with self.subTest(flow=key(want)):
                        self.assertEqual(differences(got, want), {})

    def test_ingress(self):
        with TemporaryDirectory() as work:
            source = Path(work) / "trace.pcap"
            path = Path(work) / "flows.csv"
            write_trace(source, frames("02:00:00:00:00:01", "02:00:00:00:00:02"))
            subprocess.run(
                [
                    BINARY,
                    "-f",
                    "rustiflow",
                    "-o",
                    "csv",
                    "--header",
                    "--export-path",
                    path,
                    "pcap",
                    source,
                ],
                cwd=work,
                check=True,
                timeout=30,
            )
            with path.open(newline="") as stream:
                header, *rows = csv.reader(stream, strict=True)

        def verify(data, *, offline=False):
            check_rows(
                iter([header, *data]),
                start_us=TRACE_EPOCH * 1_000_000,
                spacing_us=SPACING_US,
                offline=offline,
            )

        verify(rows, offline=True)
        verify(rows)
        with self.assertRaisesRegex(ValueError, "missing flows"):
            verify(rows[1:])
        with self.assertRaisesRegex(ValueError, "split flow"):
            verify(rows + rows[:1])
        tcp = next(r for r in rows if r[header.index("protocol")] == "6")
        for field in (
            "flow_duration_us",
            "first_timestamp_bwd",
            "iat_std",
            "fwd_iat_max",
            "bwd_iat_min",
            "fwd_bulk_packets_std",
            "fwd_bulk_bytes_std",
            "flow_bytes_s",
            "bwd_packets_s",
            "active_mean",
            "idle_total",
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "invalid"):
                edited = tcp.copy()
                edited[header.index(field)] = "42"
                verify([edited if r is tcp else r for r in rows])

    def test_inputs(self):
        layout = {}
        for case, _, records in traces():
            layout[case] = tuple(
                sum(lane == n and p.direction == direction for lane, _, p in records)
                for n, direction in product((0, 1), (FWD, BWD))
            )
        self.assertEqual(
            layout,
            {
                "independent-0": (23, 13, 0, 0),
                "independent-1": (0, 0, 23, 15),
                "asymmetric": (23, 0, 0, 13),
                "striped": (14, 5, 9, 8),
                "backlogged": (774, 0, 0, 516),
                "mirrored": (10, 4, 10, 4),
            },
        )

    def test_csv(self):
        self.compare("csv", read_csv)

    @unittest.skipUnless(find_spec("duckdb"), "install duckdb to check Parquet")
    def test_parquet(self):
        self.compare("parquet", read_parquet)

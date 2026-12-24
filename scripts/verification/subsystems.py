#!/usr/bin/env python3
"""Measure isolated RustiFlow stages on one Linux CPU. Requires Python 3.10+ and DuckDB.

Run from the repository root. JSON lines include a warmup (run zero) and raw timings.
The parser cycles over checksummed first frames. Steady updates reuse decoded templates
in round-robin flow order. Lookup probes resident keys, update uses consecutive states,
and batch processes real 64-packet chunks. Scan keeps all flows. Expire closes and
enqueues all flows on idle timeout. Finalize only closes the consecutive states.
csv_fields times projection into memory. Both writers take the same finalized rows,
including setup, queues and file close without fsync. Tail starts after the last send.
"""

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.verification.features import expected
from scripts.verification.test_pcap import differences
from scripts.verification.traffic import BWD, FWD, TCP, UDP, Flow, Packet, frame


def build(features):
    args = [
        "cargo",
        "test",
        "--release",
        "--locked",
        "--no-run",
        "-p",
        "rustiflow",
        "--bin",
        "rustiflow",
        "--message-format=json-render-diagnostics",
    ]
    if features:
        args += ["--features", features]
    lines = subprocess.check_output(args, text=True).splitlines()
    [exe] = [msg["executable"] for msg in map(json.loads, lines) if msg.get("executable")]
    return Path(exe)


def fixture(args, path):
    version = int(args.case[-1])
    tcp = args.case.startswith("tcp")
    payload = args.frame_bytes - 18 - (20 if version == 4 else 40) - (20 if tcp else 8)
    packets = []
    for i in range(args.rounds):
        if tcp:
            packets.append(
                Packet(
                    i * 100,
                    BWD if i % 2 else FWD,
                    "A",
                    1 + (i // 2) * payload,
                    1 + ((i + 1) // 2) * payload,
                    payload,
                )
            )
        else:
            packets.append(Packet(i * 100, FWD, payload=payload))
    flow = Flow(version, TCP if tcp else UDP, 1024, tuple(packets), "Idle Timeout")
    with path.open("xb") as file:
        for i in range(args.flows):
            file.write(frame(replace(flow, port=1024 + i), packets[0]))
        for packet in packets[1:]:
            file.write(frame(flow, packet))
    return expected(flow)


def digest(path):
    with path.open("rb") as file:
        h = hashlib.sha256()
        while data := file.read(1 << 20):
            h.update(data)
        return h.hexdigest()


def verify(db, path, flows, row):
    types = {
        str: "VARCHAR",
        int: "BIGINT",
        float: "DOUBLE",
        datetime: "TIMESTAMP WITH TIME ZONE",
    }
    schema = {k: types[type(v)] for k, v in row.items()}
    start = perf_counter_ns()
    if path.suffix == ".csv":
        data = db.read_csv(str(path), header=True, dtype=schema)
    else:
        data = db.read_parquet(str(path))
    if dict(zip(data.columns, map(str, data.types), strict=True)) != schema:
        raise ValueError(f"{path} schema differs")
    # Only the sender port and its occurrence in the ID may vary. For all other
    # fields check both extrema and the number of non-null observations.
    fields = {k: v for k, v in row.items() if k not in ("flow_id", "source_port")}
    stats = ", ".join(f'{fn}("{name}")' for fn in ("min", "max", "count") for name in fields)
    result = data.query(
        "rows_",
        f"""
        SELECT count(*), count(distinct source_port), min(source_port), max(source_port),
               count(*) filter (where flow_id is distinct from
                 concat(source_ip, ':', source_port, '-', destination_ip, ':', destination_port, '-', protocol)),
               {stats} FROM rows_
    """,
    ).fetchall()[0]
    if result[:5] != (flows, flows, 1024, 1023 + flows, 0):
        raise ValueError(f"{path} row/identity mismatch {result[:5]}")
    if set(result[5 + 2 * len(fields) :]) != {flows}:
        raise ValueError(f"{path} contains nulls")
    for offset in (5, 5 + len(fields)):
        diff = differences(dict(zip(fields, result[offset:])), fields)
        if diff:
            raise ValueError(f"{path} fields differ {diff}")
    return {
        "verify_ns": perf_counter_ns() - start,
        "bytes": path.stat().st_size,
        "sha256": digest(path),
    }


def timings(path, flows, rounds):
    counts = dict.fromkeys(
        ("insert", "scan", "expire", "finalize", "csv_fields", "writer.csv", "writer.parquet"),
        flows,
    )
    counts.update(dict.fromkeys(("lookup", "update", "batch"), flows * (rounds - 1)))
    counts.update(
        {
            "parse": ((1_000_000 + flows - 1) // flows) * flows,
            "writer.csv_tail": 1,
            "writer.parquet_tail": 1,
        }
    )
    stages = {}
    for line in path.read_text().splitlines():
        name, count, ns = line.split()
        if int(count) != counts.pop(name, None) or int(ns) <= 0:
            raise ValueError(f"invalid or duplicate timing {line}")
        stages[name] = {"count": int(count), "ns": int(ns)}
    if counts:
        raise ValueError(f"missing timings for {list(counts)}")
    return stages


def run(args, binary, work, db, row, index):
    env = dict(os.environ, BENCH_FLOWS=str(args.flows), BENCH_BYTES=str(args.frame_bytes - 4))
    env.pop("BENCH_PARQUET_FIRST", None)
    if index % 2:
        env["BENCH_PARQUET_FIRST"] = "1"
    command = [binary, "--ignored", "--exact", "flow_table::subsystems::measure"]
    start = perf_counter_ns()
    subprocess.run(command, cwd=work, stdout=sys.stderr, env=env, timeout=180, check=True)
    wall_ns = perf_counter_ns() - start
    stages = timings(work / "timings", args.flows, args.rounds)
    if sum(s["ns"] for k, s in stages.items() if not k.endswith("_tail")) > wall_ns:
        raise ValueError("reported stages exceed process wall time")
    for writer in ("writer.csv", "writer.parquet"):
        if stages[writer + "_tail"]["ns"] > stages[writer]["ns"]:
            raise ValueError(f"{writer} tail exceeds total")
    files = {
        f: verify(db, work / f, args.flows, row)
        for f in ("fields.csv", "writer.csv", "writer.parquet")
    }
    print(
        json.dumps({"run": index, "process_ns": wall_ns, "stages": stages, "files": files}),
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--cpu", type=int, required=True)
    parser.add_argument("--case", choices=["udp4", "udp6", "tcp4", "tcp6"], default="udp4")
    parser.add_argument(
        "--frame-bytes",
        type=int,
        default=1518,
        help="includes FCS, excludes preamble and gap",
    )
    parser.add_argument("--flows", type=int, default=10000)
    parser.add_argument("--rounds", type=int, default=32, help="packets per flow")
    parser.add_argument("--runs", type=int, default=5, help="measured runs after one warmup")
    parser.add_argument(
        "--scratch", default="/dev/shm", help="parent for temporary inputs and outputs"
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--features", help="optional cargo features")
    source.add_argument("--binary", type=Path, help="prebuilt Rust unit-test executable")
    args = parser.parse_args()
    if not (
        1 <= args.flows <= 64512 and 2 <= args.rounds <= 4096 and 64 <= args.frame_bytes <= 9216
    ):
        parser.error("use 1–64512 flows, 2–4096 rounds and 64–9216 bytes")
    if args.frame_bytes <= {"udp4": 46, "udp6": 66, "tcp4": 58, "tcp6": 78}[args.case]:
        parser.error("the frame must hold the headers and at least one payload byte")
    if args.runs < 1 or args.flows * args.rounds > 4_000_000:
        parser.error("use a positive run count and at most 4 million packets per run")
    if args.cpu not in os.sched_getaffinity(0):
        parser.error("choose a CPU in the current affinity mask")
    try:
        import duckdb
    except ImportError:
        parser.error("install DuckDB in your Python environment with python3 -m pip install duckdb")
    binary = (args.binary or build(args.features)).resolve()
    os.sched_setaffinity(0, {args.cpu})
    with (
        tempfile.TemporaryDirectory(dir=args.scratch) as root,
        duckdb.connect(config={"threads": 1}) as db,
    ):
        work = Path(root)
        row = fixture(args, work / "frames")
        print(
            json.dumps(
                {
                    "args": vars(args),
                    "host": platform.node(),
                    "kernel": platform.release(),
                    "duckdb": duckdb.__version__,
                    "binary_sha256": digest(binary),
                    "frames_sha256": digest(work / "frames"),
                },
                default=str,
            ),
            flush=True,
        )
        for i in range(args.runs + 1):
            with tempfile.TemporaryDirectory(dir=work) as run_dir:
                os.link(work / "frames", Path(run_dir) / "frames")
                run(args, binary, Path(run_dir), db, row, i)


if __name__ == "__main__":
    main()

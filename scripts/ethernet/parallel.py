#!/usr/bin/env python3
"""Measure concurrent independent receivers using a single verbs sender host."""
import argparse
from contextlib import ExitStack
from importlib.util import find_spec
import json
from pathlib import Path
import sys

import benchmark as bench
from calibrate import counters, delta
from gauntlet import write_json


def lanes(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     epilog="Supply shared benchmark.py options including --sender, "
                                            "--receiver, --workdir, --rate, --size and --verbs-flows.")
    parser.add_argument("--lane", nargs=6, action="append", required=True,
                        metavar=("TX", "RX", "PRIME", "TX_CPUS", "POLL_CPUS", "AUX_CPUS"),
                        help="repeat for every link, comma-separated CPU IDs, '-' to skip prime")
    parser.add_argument("--out", type=Path, required=True)
    parsed, shared = parser.parse_known_args(argv)
    reserved = {"--tx", "--rx", "--prime", "--cpus", "--rx-cpus", "--verbs-queues"}
    if any(arg.split("=")[0] in reserved for arg in shared):
        parser.error("set interfaces, priming and CPU placement through --lane")
    args = []
    used_tx, used_rx = set(), set()
    for tx, rx, prime, cpus, poll, aux in parsed.lane:
        options = ["--tx", tx, "--rx", rx, "--cpus", cpus, "--rx-cpus", poll,
                   "--verbs-queues", str(len(poll.split(","))), "--separate-aux",
                   "--out", str(parsed.out)]
        if prime != "-":
            options += ["--prime", prime]
        case = bench.parse_args(shared + options)
        if not case.verbs_flows or case.duplex:
            parser.error("use one-way verbs senders and per-lane priming")
        if any(other.tx == tx or other.rx == rx for other in args):
            parser.error("each interface can participate only once per host")
        try:
            helpers = [int(cpu) for cpu in aux.split(",")]
        except ValueError:
            parser.error("expected a list of auxiliary CPU IDs")
        case.receiver_mask = case.rx_cpus + helpers
        if (min(helpers) < 0 or len(set(case.receiver_mask)) != len(case.receiver_mask)
                or used_tx.intersection(case.cpus) or used_rx.intersection(case.receiver_mask)):
            parser.error("select disjoint CPUs on each host")
        used_tx.update(case.cpus)
        used_rx.update(case.receiver_mask)
        args.append(case)
    return args


def aggregate(transmitters, receivers, results, seconds):
    # All generators use CLOCK_MONOTONIC on the same host. Include skew and final drain.
    if not transmitters or len(transmitters) != len(receivers) or len(receivers) != len(results):
        raise ValueError("incomplete lane evidence")
    for tx in transmitters:
        if (tx["generated"] != tx["sent"] or tx["completed"] != tx["sent"]
                or tx["completion_events"] * tx["post_batch"] != tx["sent"]
                or tx["finish_ns"] <= tx["start_ns"]):
            raise ValueError("invalid generator accounting")
    starts = [tx["start_ns"] for tx in transmitters]
    ends = [tx["finish_ns"] for tx in transmitters]
    span = (max(ends) - min(starts)) / 1e9
    overlap = max(0, min(ends) - max(starts)) / 1e9
    packets = sum(rx["rx_packets_phy"] for rx in receivers)
    size = sum(rx["rx_bytes_phy"] for rx in receivers) + 20 * packets
    qualified = overlap >= .95 * seconds and all(r["qualified"] for r in results)
    summary = dict(aggregate_gbps=size * 8e-9 / span, mpps=packets / span / 1e6, seconds=span,
                   overlap_s=overlap, start_skew_ns=max(starts) - min(starts), qualified=qualified,
                   completed=sum(tx["completed"] for tx in transmitters),
                   sent=sum(tx["sent"] for tx in transmitters), physical_rx=packets,
                   physical_tx=sum(tx["counters"]["tx_packets_phy"] for tx in transmitters))
    if "complete" in results[0]:
        summary.update(complete=qualified and all(r["complete"] for r in results),
                       exported=sum(r["exported"] for r in results),
                       reconciled=all(r["reconciled"] for r in results))
        summary["exact_stage_counts"] = summary["complete"] and all(
            tx["sent"] == tx["counters"].get("tx_vport_unicast_packets")
            == tx["counters"]["tx_packets_phy"] == rx["rx_packets_phy"]
            == rx.get("rx_vport_unicast_packets") == result["received_frames"]
            == result["processed_packets"] == result["exported"]
            for tx, rx, result in zip(transmitters, receivers, results, strict=True))
    return summary


def trial(cases, out, live):
    out.mkdir()
    paths = [out / f"lane{i}" for i in range(len(cases))]
    cases = [dict(c, capture=live, synchronized=True) for c in cases]
    for path, c in zip(paths, cases, strict=True):
        path.mkdir()
        write_json(path / "case.json", c)
        bench.prime_link(c, path)

    def read(c):
        return counters(bench.query(c["receiver"], "sudo", "-n", "ethtool", "-S", c["rx"]))

    with ExitStack() as stack, ExitStack() as stops:
        captures = [stack.enter_context(bench.capture(c, stops)) if live or c["wire_samples"]
                    else None for c in cases]
        before = list(map(read, cases))
        tx, elapsed = bench.synchronized_senders(cases, paths)
        write_json(out / "controller.json", dict(elapsed=elapsed))
        for path, sender in zip(paths, tx, strict=True):
            write_json(path / "tx.json", sender)
        after = list(map(read, cases))
        for i, path in enumerate(paths):
            write_json(path / "rx-counters.json", dict(before=before[i], after=after[i]))
    if live:
        for path, metrics in zip(paths, captures, strict=True):
            write_json(path / "capture.json", metrics)
    if cases[0]["wire_samples"]:
        bench.save_intervals(zip(paths, captures, strict=True))
    rx = [delta(left, right) for left, right in zip(before, after, strict=True)]
    for path, counters_rx in zip(paths, rx, strict=True):
        write_json(path / "rx.json", counters_rx)
    results = [bench.summarize(c, paths[i], tx[i], rx[i], captures[i] if live else None,
                               tx[i].get("refresh"))
               for i, c in enumerate(cases)]
    summary = aggregate(tx, rx, results, cases[0]["seconds"])
    write_json(out / "summary.json", summary)
    print(out, json.dumps(summary), flush=True)
    return summary


def campaign(args):
    opts = args[0]
    if opts.projection == "parquet" and not opts.calibrate_only and find_spec("duckdb") is None:
        raise RuntimeError("Parquet readback requires DuckDB on the controller")
    opts.out.mkdir(parents=True, exist_ok=False)
    status = 0
    for index in range(1, opts.repeat + 1):
        cases = [bench.prepare(a) for a in args]
        calibration = [dict(c, seconds=opts.calibration_seconds or opts.seconds) for c in cases]
        if not trial(calibration, opts.out / f"{index}-baseline", False)["qualified"]:
            status = max(status, 2)
        elif not opts.calibrate_only:
            if [bench.prepare(a) for a in args] != cases:
                raise RuntimeError("link, isolation or CPU selection changed after calibration")
            result = trial(cases, opts.out / f"{index}-capture", True)
            if not result["qualified"]:
                status = max(status, 2)
            if not result["reconciled"]:
                status = max(status, 3)
            if opts.require_complete and not result["complete"]:
                status = 4
    return status


if __name__ == "__main__":
    sys.exit(campaign(lanes(sys.argv[1:])))

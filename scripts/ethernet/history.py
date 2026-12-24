#!/usr/bin/env python3
"""Tier 1 local campaigns and historical DuckDB measurements."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import uuid

import duckdb

from gauntlet import EXPORTS, RATES, SIZES

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DATA = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "rustiflow/benchmarks"
DB = DATA / "history.duckdb"
SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (
    id UUID PRIMARY KEY, started TIMESTAMPTZ, finished TIMESTAMPTZ, status VARCHAR,
    idea VARCHAR, hypothesis VARCHAR, reference_id UUID REFERENCES campaigns(id),
    host VARCHAR, backend VARCHAR, revision VARCHAR, context JSON,
    verdict VARCHAR, assessment VARCHAR
);
CREATE TABLE IF NOT EXISTS trials (
    campaign_id UUID REFERENCES campaigns(id), repetition INTEGER, gbps DOUBLE, size VARCHAR,
    export_mode VARCHAR, started TIMESTAMPTZ, finished TIMESTAMPTZ, status VARCHAR,
    artifact_dir VARCHAR, metrics JSON, diagnosis VARCHAR, error VARCHAR,
    PRIMARY KEY(campaign_id, repetition, gbps, size, export_mode)
);
CREATE OR REPLACE VIEW results AS SELECT c.id, c.started AS campaign_started, c.idea,
    c.hypothesis, c.verdict, c.assessment, c.host, c.backend, c.revision,
    t.* EXCLUDE(campaign_id),
    (metrics->>'estimated_offered_wire_gbps')::DOUBLE AS offered_gbps,
    (metrics->>'capture_load_cpu_pct')::DOUBLE AS capture_cpu_pct,
    (metrics->>'capture_peak_rss_kib')::DOUBLE / 1024 AS peak_rss_mib,
    (metrics->>'host_cpu_pct')::DOUBLE AS host_cpu_pct,
    (metrics->>'ring_dropped')::BIGINT AS ring_dropped
    FROM trials t JOIN campaigns c ON t.campaign_id = c.id;
"""


def now():
    return datetime.now(timezone.utc)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def git(*args):
    return subprocess.check_output(["git", "-C", ROOT, *args], text=True).strip()


def driver_evidence(out, rx):
    if (out / "peer").is_dir():
        rx = json.loads((out / "case.json").read_text())["route"]["dev"]
        out = out / "peer"
    def read(phase):
        counters = {}
        for line in (out / f"{phase}-{rx}-driver.txt").read_text().splitlines():
            key, _, value = line.partition(":")
            if value.strip().isdigit():
                counters[key.strip()] = int(value)
        return counters
    before, after = read("before"), read("after")
    return {key: after[key] - value for key, value in before.items()
            if key in after and after[key] != value}


def observations(metrics):
    hints = []
    driver = metrics.get("rx_driver_delta", {})
    if driver.get("rx_no_buffer_count", 0) > 0 and driver.get("tx_flow_control_xoff", 0) > 0:
        hints.append("Receiver NIC signalled RX buffer pressure and transmitted Ethernet pause frames. "
                     "Test spreading flows across RSS queues, then compare RX ring depth and IRQ placement.")
    if metrics["offered_fraction_of_target"] < 0.98:
        hints.append("Offered rate below 98% of target. Compare the capture-off cell; "
                     "test sender pacing, TX queues and affinity.")
    if metrics.get("pktgen_errors") or metrics.get("rx_netdev_errors") or metrics.get("rx_netdev_dropped"):
        hints.append("NIC or driver counters increased. Inspect per-queue errors, rings and IRQ placement.")
    if metrics.get("udp_lost_packets"):
        hints.append("UDP sink reports sequence gaps. Compare NIC and filtered export counts; "
                     "check RX queue drops and socket buffers.")
    if metrics.get("ring_dropped"):
        hints.append("eBPF reported ring drops. Profile the userspace drain workers and ring capacity.")
    if metrics.get("grouped_skbs"):
        hints.append("TC observed grouped segments. Compare packet counts before aggregation.")
    return " ".join(hints) or "No bottleneck evident in the recorded counters at this offered load."


def inspect_export(db, args, out, mode):
    if mode == "baseline":
        return {}
    path = out / ("flows.csv" if mode.endswith("csv") else "flows.parquet")
    relation = db.read_csv(str(path), header=True) if path.suffix == ".csv" else db.read_parquet(str(path))
    src, dst = (args.peer_ip, args.local_ip) if args.peer else ("198.18.0.1", "198.19.0.1")
    metrics = {"export_rows": relation.aggregate("count(*)").fetchall()[0][0]}
    # IP strings validated by the worker. Parameter binding keeps values separate from SQL.
    predicate = "source_ip = ? AND destination_ip = ? AND protocol = 17"
    values = [src, dst]
    if args.peer:
        iperf = json.loads((out / "client.json").read_text())
        endpoints = iperf["start"]["connected"]
        ports = [ep["local_port"] for ep in endpoints]
        predicate += f" AND source_port IN ({','.join('?' for _ in ports)}) AND destination_port = ?"
        values += [*ports, endpoints[0]["remote_port"]]
    if getattr(args, "send_to_peer", False):
        reverse = ("destination_ip = ? AND source_ip = ? AND protocol = 17 AND "
                   f"destination_port IN ({','.join('?' for _ in ports)}) AND source_port = ?")
        predicate = f"(({predicate}) OR ({reverse}))"
        values *= 2
    db.register("trial_export", relation)
    try:
        field = "sum(packet_count)" if "packet_count" in relation.columns else "NULL"
        rows, packets = db.execute(f"SELECT count(*), {field} FROM trial_export WHERE {predicate} "
                                   "AND flow_expire_cause = 'Exporter Shutdown'", values).fetchall()[0]
    finally:
        db.unregister("trial_export")
    if rows == 0:
        raise ValueError("no shutdown row for the benchmark UDP workload")
    metrics.update(benchmark_shutdown_rows=rows, benchmark_shutdown_packets=packets)
    return metrics


def run_worker(command, log_path):
    with log_path.open("w") as log:
        proc = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True)
        try:
            status = proc.wait()
        except BaseException:
            proc.terminate()
            proc.wait(timeout=150)
            raise
    if status:
        with log_path.open("rb") as log:
            log.seek(max(0, log_path.stat().st_size - 4096))
            tail = log.read().decode(errors="replace").strip().splitlines()
        raise RuntimeError(f"worker exited {status}: {tail[-1] if tail else log_path}")


def campaign(db, args):
    if args.seconds <= 0 or args.repeat <= 0 or args.streams <= 0:
        raise ValueError("duration, streams and repetitions must be positive")
    if args.peer and (not args.peer_ip or not args.local_ip or any(len(SIZES[s]) != 1 for s in args.sizes)):
        raise ValueError("peer trials need peer/local IPv4 addresses and fixed sizes")
    if not args.peer and args.streams != 1:
        raise ValueError("--streams applies to the iperf3 peer backend")
    if not args.peer and (not args.tx or not args.cpus):
        raise ValueError("pktgen requires --tx and --cpus")
    backend = "ssh-iperf3-udp" if args.peer else "local-pktgen"
    if args.send_to_peer:
        if not args.peer:
            raise ValueError("--send-to-peer requires --peer")
        backend = "ssh-iperf3-udp-outbound"
    run_id = str(uuid.uuid4())
    base = args.db.resolve().parent / "runs" / run_id
    base.mkdir(parents=True, mode=0o700)
    binary = args.binary.resolve()
    kernel_dir = Path(os.environ.get("RUSTIFLOW_EBPF_DIR", ROOT / "target/bpfel-unknown-none/release"))
    files = [binary, *sorted(HERE.glob("*.py")), *kernel_dir.glob("rustiflow-ebpf-ipv[46]")]
    context = {**vars(args), "kernel": platform.release(),
               "cpu": next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                            if l.startswith("model name")), platform.machine()),
               "cpu_affinity": sorted(os.sched_getaffinity(0)),
               "dirty_files": git("status", "--short"), "sha256": {str(f): digest(f) for f in files},
               "capture_environment": {k: v for k, v in os.environ.items() if k.startswith("RUSTIFLOW_")},
               "receiver_driver": subprocess.run(["ethtool", "-i", args.rx], text=True,
                                                 capture_output=True).stdout}
    context["rx_config"] = {opt: subprocess.run(["ethtool", opt, args.rx], text=True,
                                    capture_output=True).stdout for opt in ("-g", "-l", "-a", "-c", "-k")}
    if args.send_to_peer:
        context["sender_driver"] = context.pop("receiver_driver")
        context["sender_config"] = context.pop("rx_config")
    cells = list(itertools.product(range(1, args.repeat + 1), args.rates, args.sizes, args.exports))
    def directory(cell):
        return base / "-".join(map(str, cell))
    if len(set(cells)) != len(cells):
        raise ValueError("duplicate matrix selection")
    db.begin()
    # A new writer holds the file exclusively. An earlier running row survived its process.
    db.execute("UPDATE trials SET status='interrupted', error='writer exited before finalization' "
               "WHERE status='running'")
    db.execute("UPDATE campaigns SET status='interrupted' WHERE status='running'")
    db.execute("INSERT INTO campaigns VALUES (?, ?, NULL, 'running', ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
               [run_id, now(), args.idea, args.hypothesis, args.reference, platform.node(), backend,
                git("rev-parse", "HEAD"), json.dumps(context, default=str)])
    db.executemany("INSERT INTO trials VALUES (?, ?, ?, ?, ?, NULL,NULL,'planned', ?, NULL,NULL,NULL)",
                   [[run_id, *cell, str(directory(cell))] for cell in cells])
    db.commit()
    print(f"{run_id}  {len(cells)} planned cells  {args.db}", flush=True)
    key = " WHERE campaign_id=? AND repetition=? AND gbps=? AND size=? AND export_mode=?"
    status = "running"
    try:
        for cell in cells:
            _, rate, size, mode = cell
            out = directory(cell)
            if args.peer:
                cmd = [str(HERE / "peer.py"), "--peer", args.peer, "--local-ip", args.local_ip,
                       "--peer-ip", args.peer_ip, "--port", str(args.port), "--streams", str(args.streams)]
                if args.send_to_peer:
                    cmd.append("--send-to-peer")
            else:
                cmd = [str(HERE / "gauntlet.py"), "run", "--tx", args.tx, "--cpus", args.cpus]
            cmd += ["--rx", args.rx, "--out", str(out), "--rate", str(rate), "--size", size,
                    "--export", mode, "--seconds", str(args.seconds), "--binary", str(binary)]
            prefix = ["sudo", "-n"] if os.getuid() else []
            # Pass only the benchmark overrides through sudo.
            env = ["env", *(f"{k}={v}" for k, v in context["capture_environment"].items())]
            db.execute("UPDATE trials SET started=?, status='running'" + key, [now(), run_id, *cell])
            metrics = {}
            try:
                run_worker([*prefix, *env, sys.executable, "-B", *cmd], Path(f"{out}.log"))
                metrics = json.loads((out / "summary.json").read_text())
                metrics.update(inspect_export(db, args, out, mode))
                metrics["rx_driver_delta"] = driver_evidence(out, args.rx)
                diagnosis = observations(metrics)
            except BaseException as exc:
                db.execute("UPDATE trials SET finished=?, status=?, metrics=?, error=?" + key,
                           [now(), "interrupted" if isinstance(exc, KeyboardInterrupt) else "failed",
                            json.dumps(metrics), str(exc), run_id, *cell])
                raise
            db.execute("UPDATE trials SET finished=?, status='complete', metrics=?, diagnosis=?" + key,
                       [now(), json.dumps(metrics), diagnosis, run_id, *cell])
            print(f"{cell}  {metrics['estimated_offered_wire_gbps']:.3f} Gbit/s", flush=True)
        status = "complete"
    except Exception:
        status = "failed"
        raise
    finally:
        db.execute("UPDATE campaigns SET finished=?, status=? WHERE id=?",
                   [now(), "interrupted" if status == "running" else status, run_id])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", type=Path, default=DB)
    sub = p.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    for name in ("idea", "hypothesis", "rx"):
        run.add_argument("--" + name, required=True)
    for name in ("reference", "peer", "peer-ip", "local-ip", "tx", "cpus"):
        run.add_argument("--" + name)
    run.add_argument("--send-to-peer", action="store_true", help="send UDP from the local interface to the peer and capture locally in both directions")
    run.add_argument("--streams", type=int, default=1)
    run.add_argument("--port", type=int, default=0)
    run.add_argument("--binary", type=Path, default=ROOT / "target/release/rustiflow")
    run.add_argument("--rates", nargs="+", type=float, choices=RATES, default=[1], help="Tier 1 rates in Gb/s (default: 1)")
    run.add_argument("--sizes", nargs="+", choices=SIZES, required=True)
    run.add_argument("--exports", nargs="+", choices=EXPORTS, required=True)
    run.add_argument("--repeat", type=int, default=1)
    run.add_argument("--seconds", type=int, default=15)
    assess = sub.add_parser("assess")
    assess.add_argument("id")
    assess.add_argument("verdict", choices=("baseline", "supported", "unsupported", "inconclusive"))
    assess.add_argument("note")
    index = sub.add_parser("index", help="refresh driver evidence from completed trial artifacts")
    index.add_argument("id")
    compare = sub.add_parser("compare")
    compare.add_argument("reference")
    compare.add_argument("candidate")
    args = p.parse_args()
    if args.command == "compare":
        with duckdb.connect(str(args.db), read_only=True) as db:
            result = db.execute((HERE / "compare.sql").read_text(),
                                {"candidate": args.candidate, "reference": args.reference})
            writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
            writer.writerow([col[0] for col in result.description])
            rows = result.fetchall()
            if not rows:
                p.error("no completed cells with matching topology, duration and workload")
            writer.writerows(rows)
        return
    args.db.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with duckdb.connect(str(args.db)) as db:
        db.execute(SCHEMA)
        if args.command == "run":
            def interrupt(signum, frame):
                raise KeyboardInterrupt
            signal.signal(signal.SIGTERM, interrupt)
            campaign(db, args)
        elif args.command == "index":
            rows = db.execute("SELECT repetition, gbps, size, export_mode, artifact_dir, metrics, "
                              "context->>'rx' FROM trials JOIN campaigns ON campaigns.id=campaign_id "
                              "WHERE campaign_id=? AND trials.status='complete'", [args.id]).fetchall()
            if not rows:
                p.error("campaign has no completed trials")
            db.begin()
            for rep, rate, size, mode, path, data, rx in rows:
                metrics = json.loads(data)
                metrics["rx_driver_delta"] = driver_evidence(Path(path), rx)
                db.execute("UPDATE trials SET metrics=?, diagnosis=? WHERE campaign_id=? AND "
                           "repetition=? AND gbps=? AND size=? AND export_mode=?",
                           [json.dumps(metrics), observations(metrics), args.id, rep, rate, size, mode])
            db.commit()
        else:
            if not db.execute("SELECT id FROM campaigns WHERE id=?", [args.id]).fetchall():
                p.error("unknown campaign ID")
            db.execute("UPDATE campaigns SET verdict=?, assessment=? WHERE id=?",
                       [args.verdict, args.note, args.id])


if __name__ == "__main__":
    main()

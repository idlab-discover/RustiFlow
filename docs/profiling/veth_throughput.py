"""Measure full RustiFlow capture through Parquet close on an isolated Linux veth."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import duckdb

from generate_pcap import packet


# Only the Parquet file goes to stdout. Capture and clock readings go to stderr.
TRIAL = """
set -eu
ip link add cap0 numrxqueues 8 numtxqueues 8 type veth peer name send0 numrxqueues 8 numtxqueues 8
ip link set cap0 mtu 65535 address 02:00:00:00:01:02 promisc on up
ip link set send0 mtu 65535 address 02:00:00:00:00:01 promisc on up
if [[ "$7" -gt 1 ]]; then
    ip link add gen0 numtxqueues 32 type dummy
    ip link set gen0 mtu 65535 up
    /bench/attach "$6"
fi
capture=(realtime cap0)
if [[ "$6" == ingress ]]; then capture+=(--ingress-only); fi
taskset -c "$1" /rustiflow -f rustiflow --threads 8 --export-path /tmp/result.parquet \
    "${capture[@]}" >/tmp/capture.log 2>&1 &
pid=$!
trap 'cat /tmp/capture.log >&2' EXIT
for i in {1..300}; do
    grep -q 'Waiting for Ctrl-C' /tmp/capture.log && break
    kill -0 "$pid"
    sleep 0.02
done
grep -q 'Waiting for Ctrl-C' /tmp/capture.log
/bench/sender "$2" "$3" "$4" "$5" "$6" "$7" >&2
kill -INT "$pid"
wait "$pid"
echo "close_ns=$(/bench/sender)" >&2
for counter in rx_packets tx_packets rx_bytes tx_bytes; do
    echo "$counter=$(cat /sys/class/net/cap0/statistics/$counter)" >&2
done
cat /tmp/result.parquet
"""


def check_export(path, flows, passes, frame_bytes, mixed):
    rows = duckdb.read_parquet(str(path))
    totals = rows.aggregate(
        "count(*), count(distinct flow_id), sum(packet_count), "
        "min(fwd_packet_count), max(fwd_packet_count), "
        "min(bwd_packet_count), max(bwd_packet_count), sum(packet_len_total)"
    ).fetchall()[0]
    packets = 2 * flows * passes
    expected = (flows, flows, packets, passes, passes, passes, passes,
                packets * (frame_bytes - 14))
    if len(rows.columns) != 203 or totals != expected:
        raise ValueError(f"unexpected Parquet export: {len(rows.columns)} columns, {totals}")
    tcp_packets = packets // 2 if mixed else 0
    transport = rows.aggregate(
        "sum(case when protocol=6 then packet_count else 0 end), "
        "sum(case when protocol=17 then packet_count else 0 end), "
        "sum(total_ack_flag_count), sum(window_size_total), "
        "sum(flow_retransmission_count), sum(payload_len_total)"
    ).fetchall()[0]
    # Ethernet + mean IP header (30 bytes) + UDP, plus 12 extra bytes for TCP.
    payload = packets * (frame_bytes - 52) - tcp_packets * 12
    if transport != (tcp_packets, packets - tcp_packets, tcp_packets, tcp_packets * 65535, 0, payload):
        raise ValueError(f"unexpected transport measurements: {transport}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new Parquet file")
    parser.add_argument("--binary", type=Path, default=Path("target/release/rustiflow"))
    parser.add_argument("--objects", type=Path, default=Path("target/bpfel-unknown-none/debug"))
    parser.add_argument("--frame-bytes", type=int, default=1514, help="Ethernet bytes excluding FCS")
    parser.add_argument("--mixed", action="store_true", help="use 50%% TCP data and 50%% UDP")
    parser.add_argument("--both-hooks", action="store_true", help="send reverse traffic through TC egress")
    parser.add_argument("--flows", type=int, default=10_000, help="bidirectional flow count")
    parser.add_argument("--fanout", type=int, default=1, help="distinct port pairs per seed frame")
    parser.add_argument("--passes", type=int, default=500, help="two packets per flow per pass")
    parser.add_argument("--senders", type=int, default=8, help="pin senders starting at CPU 0")
    parser.add_argument("--capture-cpus", default="8-15,24-31")
    args = parser.parse_args()
    if not (62 <= args.frame_bytes <= 9014 and 1 <= args.passes <= 30_000 and 1 <= args.senders <= 16):
        parser.error("requires 62–9014 bytes, 1–30000 passes and 1–16 senders")
    if args.mixed and args.frame_bytes < 75:
        parser.error("mixed traffic needs at least 75 bytes for IPv6 with TCP data")
    if not 1 <= args.fanout <= 128:
        parser.error("fanout must be between 1 and 128")
    seeds, remainder = divmod(args.flows, args.fanout)
    if remainder or seeds % 4 or seeds < 2 * args.senders or args.flows > 300_000:
        parser.error("flows must be at most 300000 and a multiple of 4 × fanout, "
                     "with at least two seed flows per sender")
    if args.output.exists():
        parser.error(f"output already exists: {args.output}")
    binary = args.binary.resolve(strict=True)
    objects = args.objects.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        work = Path(tmp).resolve()
        source = Path(__file__).with_name("veth_sender.c")
        subprocess.run(["cc", "-O3", "-Wall", "-pthread", source, "-o", work / "sender"], check=True)
        if args.fanout > 1:
            generator = source.with_name("veth_fanout.c")
            subprocess.run(["clang", "-O2", "-g", "-target", "bpf", f"-DFANOUT={args.fanout}",
                            "-c", generator, "-o", work / "fanout.o"], check=True)
            subprocess.run(["cc", "-O2", "-Wall", generator, "-lbpf", "-o", work / "attach"], check=True)
        with (work / "frames").open("wb") as out:
            for reverse in (False, True):
                for flow in range(seeds):
                    # Alternate which family carries TCP in adjacent flow pairs.
                    tcp = args.mixed and flow % 4 in (1, 2)
                    # The sender supplies the remaining zero bytes. Keep
                    # Ethernet, IPv6 and TCP headers even in the longest case.
                    frame = packet(flow, reverse, args.frame_bytes, tcp=tcp)
                    out.write(frame[:14 + 40 + 20])
        command = [
            "docker", "run", "--rm", "--network", "none", "--ulimit", "memlock=-1",
            "--cap-add", "NET_ADMIN", "--cap-add", "BPF", "--cap-add", "PERFMON",
            "--sysctl", "net.ipv6.conf.all.disable_ipv6=1",
            "-v", f"{work}:/bench:ro", "-v", f"{binary}:/rustiflow:ro", "-v", f"{objects}:/objects:ro",
            "-e", "RUSTIFLOW_EBPF_DIR=/objects", "-e", "RUST_LOG=info",
            "-e", "RUSTIFLOW_REALTIME_SHARD_BATCH_SIZE",
            "-e", "RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP",
            "archlinux:base", "bash", "-c", TRIAL, "trial", args.capture_cpus,
            str(args.senders), str(args.passes), str(args.frame_bytes), str(seeds),
            "both" if args.both_hooks else "ingress", str(args.fanout),
        ]
        result = work / "result.parquet"
        with result.open("wb") as out:
            trial = subprocess.run(command, stdout=out, stderr=subprocess.PIPE, text=True)
        print(trial.stderr, end="")
        trial.check_returncode()
        counters = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", trial.stderr)}
        packets = args.passes * args.flows * 2
        if counters["sent"] * args.fanout != packets:
            raise ValueError("sender count disagrees with requested total")
        tx = packets // 2 if args.both_hooks else 0
        for side, hook, count in (("rx", "ingress", packets - tx), ("tx", "egress", tx)):
            if counters[f"{side}_packets"] != count or counters[f"{side}_bytes"] != count * args.frame_bytes:
                raise ValueError(f"unexpected veth {side} counters")
            if count:
                for family in ("ipv4", "ipv6"):
                    expected = (f"{hook}-{family}: matched_packets={count // 2}, "
                                f"submitted_events={count // 2}, dropped_packets=0")
                    if expected not in trial.stderr:
                        raise ValueError(f"missing or incorrect TC accounting for {hook}-{family}")
        check_export(result, args.flows, args.passes, args.frame_bytes, args.mixed)
        with result.open("rb") as src, args.output.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    byte_count = counters["rx_bytes"] + counters["tx_bytes"]
    print(f"{args.flows} flows, {packets} frames, {args.fanout} port pairs per seed")
    directions = "RX + TX" if args.both_hooks else "RX"
    for label, key in [("delivery", "end_ns"), ("through writer close", "close_ns")]:
        ns = counters[key] - counters["start_ns"]
        print(f"{label} {ns / 1e9:.3f} s, {packets * 1000 / ns:.3f} Mpps, "
              f"{byte_count * 8 / ns:.3f} Gbit/s of veth {directions} bytes")


if __name__ == "__main__":
    main()

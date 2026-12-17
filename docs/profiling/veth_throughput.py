"""Measure full RustiFlow capture through Parquet close on an isolated Linux veth."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import duckdb

from generate_pcap import packet
import veth_histogram


# Also the sender's stored prefix. Covers Ethernet, IPv6 and TCP.
HEADER_BYTES = 14 + 40 + 20
SINGLE_UDP_PER_PASS = 200_000


# Only the Parquet file goes to stdout. Capture and clock readings go to stderr.
TRIAL = """
set -eu
queues=8
mtu=65535
if [[ -f /bench/sender.o ]]; then
    # Native XDP on the veth receiver needs room for a frame in one page.
    queues=32
    mtu=2048
fi
channels=(numrxqueues "$queues" numtxqueues "$queues")
ip link add cap0 "${channels[@]}" type veth peer name send0 "${channels[@]}"
ip link set cap0 mtu "$mtu" address 02:00:00:00:01:02 promisc on up
ip link set send0 mtu "$mtu" address 02:00:00:00:00:01 promisc on up
if [[ "$7" -gt 1 ]]; then
    ip link add gen0 numtxqueues 32 type dummy
    ip link set gen0 mtu 65535 up
    /bench/attach "$6"
fi
capture=(realtime cap0)
if [[ "$6" == ingress ]]; then capture+=(--ingress-only); fi
timeouts=()
if [[ -n ${ACTIVE_TIMEOUT:-} ]]; then
    timeouts+=(--active-timeout "$ACTIVE_TIMEOUT" --expiration-check-interval 1)
fi
if [[ -n ${EARLY_EXPORT:-} ]]; then timeouts+=(--early-export "$EARLY_EXPORT"); fi
taskset -c "$1" /rustiflow -f rustiflow --threads "${CAPTURE_WORKERS:-8}" --export-path /tmp/result.parquet \
    "${timeouts[@]}" "${capture[@]}" >/tmp/capture.log 2>&1 &
pid=$!
trap 'cat /tmp/capture.log >&2' EXIT
for i in {1..300}; do
    grep -q 'Waiting for Ctrl-C' /tmp/capture.log && break
    kill -0 "$pid"
    sleep 0.02
done
grep -q 'Waiting for Ctrl-C' /tmp/capture.log
if [[ -n ${BENCH_PACE_GBPS:-} ]]; then
    (
        while true; do
            read -r rx </sys/class/net/cap0/statistics/rx_bytes
            read -r tx </sys/class/net/cap0/statistics/tx_bytes
            now=$(/bench/sender)
            # Sample memory during pacing without delaying the final Ctrl-C.
            while read -r key kb _; do
                case "$key" in
                    VmRSS:) rss=$kb ;;
                    RssAnon:) anon=$kb; break ;;
                esac
            done </proc/"$pid"/status
            echo "veth-sample $now $((rx + tx)) $rss $anon"
            sleep 1
        done
    ) >&2 &
    sampler=$!
fi
read -ra before </proc/"$pid"/stat
taskset -c "$SENDER_CPUS" /bench/sender "${@:2}" >&2
read -ra after </proc/"$pid"/stat
kill -INT "$pid"
if [[ -n ${sampler:-} ]]; then kill "$sampler" || true; fi
echo "app_ticks=$((after[13]+after[14]-before[13]-before[14]))" >&2
wait "$pid"
echo "close_ns=$(/bench/sender)" >&2
echo "ticks_per_second=$(getconf CLK_TCK)" >&2
for counter in rx_packets tx_packets rx_bytes tx_bytes; do
    echo "$counter=$(cat /sys/class/net/cap0/statistics/$counter)" >&2
done
if [[ -f /bench/sender.o ]]; then
    for counter in tx_packets tx_bytes tx_dropped; do
        echo "sender_$counter=$(cat /sys/class/net/send0/statistics/$counter)" >&2
    done
fi
cat /tmp/result.parquet
"""


def combine_exports(rows, snapshots):
    # Early exports are cumulative. Count them separately so that only closed
    # rows can contribute packets to the reconciliation.
    causes = dict(rows.aggregate("flow_expire_cause, count(*)").fetchall())
    allowed = {"Active Timeout", "Exporter Shutdown"}
    if snapshots:
        allowed.add("None")
    if not causes.keys() <= allowed:
        raise ValueError(f"unexpected expiration causes: {causes}")
    print(f"Exported rows by cause {causes}")
    closed = rows.filter("flow_expire_cause != 'None'")

    # The first packet after expiration can arrive from either side. Each
    # generated port pair has distinct ports except for ICMP. Break ties
    # by address and reorient both endpoints and directional counters.
    closed = closed.project("*, (source_port, source_ip) < (destination_port, destination_ip) as ordered")
    key = """row(
        case when ordered then source_ip else destination_ip end,
        least(source_port, destination_port),
        case when ordered then destination_ip else source_ip end,
        greatest(source_port, destination_port), protocol) as flow_id"""
    fields = [key, "protocol"]
    for column in ("packet_count", "packet_len_total", "payload_len_total", "total_ack_flag_count",
                   "window_size_total", "flow_retransmission_count", "total_psh_flag_count"):
        fields.append(f"sum({column}) as {column}")
    for column in ("packet_count", "payload_len_total"):
        for side, other in (("fwd", "bwd"), ("bwd", "fwd")):
            fields.append(f"sum(case when ordered then {side}_{column} "
                          f"else {other}_{column} end) as {side}_{column}")
    return closed.aggregate(", ".join(fields))


def check_export(path, args, reply_bytes, packets, profile=None):
    flows, passes, frame_bytes = args.flows, args.passes, args.frame_bytes
    rows = duckdb.read_parquet(str(path))
    if args.single_udp:
        # A continuous one-way transfer should close as one bulk. Bulk
        # bytes count the IP packet including its headers.
        ip_bytes = packets * (frame_bytes - 14)
        payload = packets * (frame_bytes - 42)
        expected = (17, packets, packets, 0, packets, ip_bytes, payload, 1, packets, ip_bytes)
        values = rows.project(
            "protocol, packet_count, fwd_packet_count, bwd_packet_count, "
            "fwd_non_zero_payload_packets, packet_len_total, payload_len_total, "
            "fwd_bulk_count, fwd_bulk_packets_total, fwd_bulk_bytes_total"
        ).limit(2).fetchall()
        if len(rows.columns) != 203 or values != [expected]:
            raise ValueError(f"unexpected single-flow export: {values}")
        return
    if len(rows.columns) != 203:
        raise ValueError(f"unexpected Parquet width: {len(rows.columns)}")
    if args.active_timeout:
        rows = combine_exports(rows, args.early_export)
    totals = rows.aggregate(
        "count(*), count(distinct flow_id), sum(packet_count), "
        "min(fwd_packet_count), max(fwd_packet_count), "
        "min(bwd_packet_count), max(bwd_packet_count), sum(packet_len_total)"
    ).fetchall()[0]
    replies = packets // 2
    # IPv4 ACKs have 20 bytes of Ethernet padding beyond the IP datagram.
    padding = replies // 4 * 20 if args.ack_replies else 0
    ip_bytes = replies * (frame_bytes + reply_bytes - 2 * 14) - padding
    if profile is not None:
        ip_bytes = profile["ip_bytes"]
    expected = (flows, flows, packets, passes, passes, passes, passes, ip_bytes)
    if totals != expected:
        raise ValueError(f"unexpected Parquet totals: {totals}")
    if profile is not None:
        return veth_histogram.check_totals(rows, profile)
    tcp_packets = packets // 2 if args.mixed else 0
    transport = rows.aggregate(
        "sum(case when protocol=6 then packet_count else 0 end), "
        "sum(case when protocol=17 then packet_count else 0 end), "
        "sum(total_ack_flag_count), sum(window_size_total), "
        "sum(flow_retransmission_count), sum(payload_len_total), "
        # Either hook can reach the table first. A pure ACK direction carries no payload.
        "sum(total_psh_flag_count), sum(case when protocol=6 then "
        "least(fwd_payload_len_total, bwd_payload_len_total) else 0 end)"
    ).fetchall()[0]
    # Mean IP header (30 bytes) + UDP, plus 12 extra bytes for TCP.
    payload = ip_bytes - packets * 38 - tcp_packets * 12
    psh = tcp_packets // 2 if args.ack_replies else tcp_packets
    reply_payload = 0 if args.ack_replies else (tcp_packets // 2) * (frame_bytes - 64)
    if transport != (tcp_packets, packets - tcp_packets, tcp_packets, tcp_packets * 65535,
                     0, payload, psh, reply_payload):
        raise ValueError(f"unexpected transport measurements: {transport}")


def write_frames(path, args, seeds, reply_bytes):
    with path.open("wb") as out:
        prefix = min(args.frame_bytes, HEADER_BYTES)
        if args.single_udp:
            frame = packet(0, False, args.frame_bytes)
            out.write(frame[:prefix] * SINGLE_UDP_PER_PASS)
            return
        for reverse in (False, True):
            for flow in range(seeds):
                # Alternate which family carries TCP in adjacent flow pairs.
                tcp = args.mixed and flow % 4 in (1, 2)
                # The sender supplies the remaining zero bytes. Keep
                # Ethernet, IPv6 and TCP headers even in the longest case.
                size = reply_bytes if reverse and not tcp else args.frame_bytes
                frame = packet(flow, reverse, size, tcp=tcp,
                               ack_only=tcp and reverse and args.ack_replies)
                out.write(frame[:prefix].ljust(prefix, b"\0"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new Parquet file")
    parser.add_argument("--binary", type=Path, default=Path("target/release/rustiflow"))
    parser.add_argument("--objects", type=Path, default=Path("target/bpfel-unknown-none/debug"))
    parser.add_argument("--frame-bytes", type=int, help="Ethernet bytes excluding FCS (default 1514)")
    parser.add_argument("--size-stats", type=Path, action="append",
                        help="sample sizes and protocols from a CAIDA .stats file (repeatable, XDP sender)")
    parser.add_argument("--mixed", action="store_true", help="use 50%% TCP data and 50%% UDP")
    parser.add_argument("--ack-replies", action="store_true",
                        help="use mixed traffic with 74-byte TCP ACK and UDP replies")
    parser.add_argument("--both-hooks", action="store_true", help="send reverse traffic through TC egress")
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--flows", type=int, default=10_000, help="bidirectional flow count")
    profile.add_argument("--single-udp", action="store_true",
                         help="send 200000 one-way IPv4 UDP packets per pass on a single flow")
    parser.add_argument("--active-timeout", type=int,
                        help="expire active flows during the run, with sweeps every second")
    parser.add_argument("--early-export", type=int,
                        help="also export cumulative snapshots at this interval in seconds")
    parser.add_argument("--xdp-sender", action="store_true",
                        help="generate ingress frames with XDP redirect in the private veth pair")
    parser.add_argument("--flow-burst", type=int, choices=(2, 4, 8, 16),
                        help="send consecutive frames per flow, alternating directions (XDP sender)")
    parser.add_argument("--fanout", type=int, default=1, help="distinct port pairs per seed frame")
    parser.add_argument("--passes", type=int, help="passes over the generated frames")
    parser.add_argument("--senders", type=int, default=8, help="number of pinned senders")
    parser.add_argument("--sender-cpus", help="taskset CPU list for senders (default: start at CPU 0)")
    parser.add_argument("--capture-cpus", default="8-15,24-31")
    parser.add_argument("--workers", type=int, default=8, help="requested RustiFlow shard count")
    parser.add_argument("--pace-gbps", type=int,
                        help="pace batches to this aggregate veth bit rate in Gbit/s")
    args = parser.parse_args()
    if args.passes is None:
        args.passes = 504 if args.size_stats or args.flow_burst == 16 else 500
    if args.flow_burst:
        if not args.xdp_sender:
            parser.error("--flow-burst requires --xdp-sender")
        if 2 * args.passes % args.flow_burst:
            parser.error("--flow-burst must divide twice the number of passes")
    if args.size_stats:
        if not args.xdp_sender or args.frame_bytes is not None or args.mixed:
            parser.error("--size-stats requires --xdp-sender and replaces --frame-bytes and --mixed")
        if args.passes % veth_histogram.PASSES:
            parser.error(f"--size-stats needs --passes divisible by {veth_histogram.PASSES}")
        args.frame_bytes = 2048  # The XDP sender trims each frame to its sampled length.
    elif args.frame_bytes is None:
        args.frame_bytes = 1514
    if args.pace_gbps is not None and not 0 < args.pace_gbps < 2**31:
        parser.error("pacing rate must fit a positive 32-bit signed integer")
    args.mixed = args.mixed or args.ack_replies
    reply_bytes = HEADER_BYTES if args.ack_replies else args.frame_bytes
    if not (62 <= args.frame_bytes <= 9014 and 1 <= args.passes <= 30_000 and 1 <= args.senders <= 64):
        parser.error("requires 62–9014 bytes, 1–30000 passes and 1–64 senders")
    sender_cpus = args.sender_cpus or f"0-{args.senders - 1}"
    if not 1 <= args.workers <= 255:
        parser.error("workers must be between 1 and 255")
    if args.mixed and args.frame_bytes <= HEADER_BYTES:
        parser.error("mixed traffic needs at least 75 bytes for IPv6 with TCP data")
    if not 1 <= args.fanout <= 128:
        parser.error("fanout must be between 1 and 128")
    if args.active_timeout is not None and (args.active_timeout < 1 or args.single_udp):
        parser.error("--active-timeout requires bidirectional flows and at least one second")
    if args.early_export is not None and (
        args.active_timeout is None or not 1 <= args.early_export < args.active_timeout
    ):
        parser.error("--early-export must be positive and below --active-timeout")
    if args.single_udp and (args.mixed or args.both_hooks or args.fanout != 1):
        parser.error("--single-udp requires ingress only, no TCP and no fanout")
    if args.single_udp:
        # Fill both halves of the sender's frame array with the same datagram.
        seeds = SINGLE_UDP_PER_PASS // 2
    else:
        seeds, remainder = divmod(args.flows, args.fanout)
        if remainder or seeds % 4 or seeds < 2 * args.senders or args.flows > 300_000:
            parser.error("flows must be at most 300000 and a multiple of 4 × fanout, "
                         "with at least two seed flows per sender")
    if args.xdp_sender:
        if args.single_udp or args.both_hooks or args.ack_replies or args.fanout != 1:
            parser.error("--xdp-sender requires ingress only, bidirectional data and no fanout")
        if not HEADER_BYTES < args.frame_bytes <= 2048 or seeds < 4 * args.senders:
            parser.error("--xdp-sender needs 75–2048 bytes and at least four flows per sender")
        if os.getenv("RUSTIFLOW_EXPERIMENT_INGRESS") == "xdp-skb":
            parser.error("--xdp-sender uses native XDP, incompatible with xdp-skb")
    if args.output.exists():
        parser.error(f"output already exists: {args.output}")
    binary = args.binary.resolve(strict=True)
    objects = args.objects.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        work = Path(tmp).resolve()
        source = Path(__file__).with_name("veth_sender.c")
        libraries = []
        flags = [f"-DPROFILE_PASSES={veth_histogram.PASSES}"] if args.size_stats else []
        if args.xdp_sender:
            if args.flow_burst:
                flags.append(f"-DFLOW_BURST={args.flow_burst}")
            source = source.with_name("veth_xdp_sender.c")
            subprocess.run(["clang", "-O2", "-g", "-target", "bpf",
                            *flags, "-c", source, "-o", work / "sender.o"], check=True)
            libraries.append("-lbpf")
        subprocess.run(["cc", "-O3", "-Wall", "-pthread", *flags, source, *libraries,
                        "-o", work / "sender"], check=True)
        if args.fanout > 1:
            generator = source.with_name("veth_fanout.c")
            subprocess.run(["clang", "-O2", "-g", "-target", "bpf", f"-DFANOUT={args.fanout}",
                            "-c", generator, "-o", work / "fanout.o"], check=True)
            subprocess.run(["cc", "-O2", "-Wall", generator, "-lbpf", "-o", work / "attach"], check=True)
        workload = None
        if args.size_stats:
            workload = veth_histogram.write_frames(work / "frames", args.size_stats, seeds, args.passes)
        else:
            write_frames(work / "frames", args, seeds, reply_bytes)
        command = [
            "docker", "run", "--rm", "--network", "none", "--ulimit", "memlock=-1",
            "--cap-add", "NET_ADMIN", "--cap-add", "BPF", "--cap-add", "PERFMON",
            "--sysctl", "net.ipv6.conf.all.disable_ipv6=1",
            "-v", f"{work}:/bench:ro", "-v", f"{binary}:/rustiflow:ro", "-v", f"{objects}:/objects:ro",
            "-e", "RUSTIFLOW_EBPF_DIR=/objects", "-e", "RUST_LOG=info",
            "-e", f"SENDER_CPUS={sender_cpus}",
            "-e", f"CAPTURE_WORKERS={args.workers}",
            *(["-e", f"ACTIVE_TIMEOUT={args.active_timeout}"] if args.active_timeout else []),
            *(["-e", f"EARLY_EXPORT={args.early_export}"] if args.early_export else []),
            *(["-e", f"BENCH_PACE_GBPS={args.pace_gbps}"] if args.pace_gbps else []),
            *(["-e", "RUSTIFLOW_EXPERIMENT_INGRESS"] if args.xdp_sender else []),
            "-e", "RUSTIFLOW_REALTIME_SHARD_BATCH_SIZE",
            "-e", "RUSTIFLOW_REALTIME_STATS",
            "-e", "RUSTIFLOW_EXPERIMENT_RING_BYTES",
            "-e", "RUSTIFLOW_EXPERIMENT_SHARD_BY_RING",
            "-e", "RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP",
            "archlinux:base", "bash", "-c", TRIAL, "trial", args.capture_cpus,
            str(args.senders), str(args.passes), str(args.frame_bytes), str(seeds),
            "both" if args.both_hooks else "ingress", str(args.fanout),
            *(["ack"] if args.ack_replies else []),
        ]
        result = work / "result.parquet"
        with result.open("wb") as out:
            trial = subprocess.run(command, stdout=out, stderr=subprocess.PIPE, text=True)
        print(trial.stderr, end="")
        trial.check_returncode()
        counters = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", trial.stderr)}
        packets = args.passes * seeds * args.fanout * 2
        if counters["sent"] * args.fanout != packets:
            raise ValueError("sender count disagrees with requested total")
        tx = packets // 2 if args.both_hooks else 0
        total_bytes = packets // 2 * (args.frame_bytes + reply_bytes)
        if workload is not None:
            total_bytes = workload["bytes"]
        if args.xdp_sender:
            sent = (counters["sender_tx_packets"], counters["sender_tx_bytes"],
                    counters["sender_tx_dropped"])
            if sent != (packets, total_bytes, 0):
                raise ValueError(f"unexpected XDP sender counters: {sent}")
        for side, hook, count, expected_bytes in (
            ("rx", "ingress", packets - tx, total_bytes - tx * reply_bytes),
            ("tx", "egress", tx, tx * reply_bytes),
        ):
            if counters[f"{side}_packets"] != count or counters[f"{side}_bytes"] != expected_bytes:
                raise ValueError(f"unexpected veth {side} counters")
            if count:
                v4 = count if args.single_udp else count // 2
                if workload is not None:
                    v4 = workload["ipv4"]
                for family, n in (("ipv4", v4), ("ipv6", count - v4)):
                    expected = (f"{hook}-{family}: matched_packets={n}, "
                                f"submitted_events={n}, dropped_packets=0")
                    if expected not in trial.stderr:
                        raise ValueError(f"missing or incorrect TC accounting for {hook}-{family}")
        check_export(result, args, reply_bytes, packets, workload)
        with result.open("rb") as src, args.output.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    byte_count = counters["rx_bytes"] + counters["tx_bytes"]
    if args.single_udp:
        print(f"One IPv4 UDP flow, {packets} frames")
    else:
        print(f"{args.flows} flows, {packets} frames, {args.fanout} port pairs per seed")
    if args.xdp_sender:
        print("XDP redirect to send0 within the veth pair")
    if args.flow_burst:
        print(f"Each sender visits a flow for {args.flow_burst} consecutive frames")
    directions = "RX + TX" if args.both_hooks else "RX"
    if args.pace_gbps:
        print(f"Requested pacing {args.pace_gbps} Gbit/s")
        samples = re.findall(r"veth-sample (\d+) (\d+) (\d+) (\d+)", trial.stderr)
        during = [tuple(map(int, row)) for row in samples
                  if counters["start_ns"] <= int(row[0]) <= counters["end_ns"]]
        rates = [8 * (b1 - b0) / (t1 - t0)
                 for (t0, b0, *_), (t1, b1, *_) in zip(during, during[1:])]
        if rates:
            print(f"{len(rates)} full veth intervals, {min(rates):.3f}–{max(rates):.3f} Gbit/s")
        if during:
            for label, column in [("total", 2), ("anonymous", 3)]:
                mib = [sample[column] / 1024 for sample in during]
                print(f"Sampled capture RSS ({label}) in MiB, first {mib[0]:.1f}, "
                      f"peak {max(mib):.1f}, last {mib[-1]:.1f}")
    cpu_ns = counters["app_ticks"] * 1e9 / counters["ticks_per_second"]
    print(f"Capture process CPU during send {cpu_ns / packets:.2f} ns/frame")
    for label, key in [("delivery", "end_ns"), ("through writer close", "close_ns")]:
        ns = counters[key] - counters["start_ns"]
        print(f"{label} {ns / 1e9:.3f} s, {packets * 1000 / ns:.3f} Mpps, "
              f"{byte_count * 8 / ns:.3f} Gbit/s of veth {directions} bytes")


if __name__ == "__main__":
    main()

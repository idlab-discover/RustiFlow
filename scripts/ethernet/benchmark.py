#!/usr/bin/env python3
"""Tier 2 physical benchmark. Qualify the split-host sender before each RustiFlow run."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager, nullcontext
import csv
from datetime import datetime
import hashlib
from importlib.util import find_spec
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import select
import shlex
import subprocess
import sys
import tempfile
from threading import Event
import time

from calibrate import (SESSION_PACKETS, STREAM_PROFILES, assess, counters, delta, port_sample,
                       tuple_digest, verbs_device, wire_intervals)
from gauntlet import (NET, SIZES, capture_summary, export_path, frame_mix, member_path, open_member,
                      rotation_size, series_paths, start_capture, stream_archive, target_pps, write_json)

MAX_VERBS_FLOWS = 1_000_000
FULL_HEADER_SHA256 = "d2317542cc57f8aef33b11b86074eb0827eeb42886d835b5e223f56cc50eec23"


def ssh(host, *cmd):
    return ["ssh", "-oBatchMode=yes", "-oConnectTimeout=5", "--", host, shlex.join(cmd)]


def query(host, *cmd, timeout=15):
    return subprocess.check_output(ssh(host, *cmd), text=True, stdin=subprocess.DEVNULL,
                                   timeout=timeout)


def prepare(args):
    case = vars(args).copy()
    case.pop("out")
    if args.sender == args.receiver:
        raise ValueError("Tier 2 requires separate sender and receiver hosts")
    required_mtu = max(frame for frame, _ in frame_mix(args.size)) - 18
    endpoints = (("tx", args.sender, args.tx), ("rx", args.receiver, args.rx))
    for role, host, dev in endpoints:
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", dev):
            raise ValueError("invalid interface")
        nic = NET / dev
        carrier, speed, mac = query(host, "cat", *(str(nic / field) for field in
                                    ("carrier", "speed", "address"))).split()
        if carrier != "1" or int(speed) < args.rate * 1000:
            raise ValueError(f"{dev} link unavailable or too slow")
        if required_mtu > 1500:
            mtu = int(query(host, "cat", str(nic / "mtu")))
            if mtu < required_mtu:
                raise ValueError(f"{dev} requires MTU {required_mtu} or higher")
        case[role + "_mac"] = mac
        case[role + "_mbps"] = int(speed)
    if case["rx_mac"] == case["tx_mac"]:
        raise ValueError("use distinct Ethernet endpoints")
    case["worker"] = str(Path(args.workdir) / "calibrate.py")
    for role, host, dev in endpoints:
        modes = json.loads(query(host, "python3", "-B", case["worker"], "--check-isolation", dev))
        if (not isinstance(modes, dict) or set(modes) != {"ipv4", "ipv6"}
                or any(mode not in ("off", "blackhole") for mode in modes.values())):
            raise ValueError(f"{host} {dev} did not confirm traffic isolation")
        case[role + "_isolation"] = modes
    if args.cpus is None:
        case["cpus"] = json.loads(query(args.sender, "python3", "-B", case["worker"],
                                        "--cpus", args.tx))
        if args.verbs_profile in STREAM_PROFILES:
            case["cpus"] = case["cpus"][:args.verbs_flows]
    return case


def latency_summary(log):
    match = re.search(
        r"Realtime feature updates before_detach=(\d+) during_shutdown=(\d+) "
        r"stride=(\d+) samples=(\d+) max_age_us=(\d+) age_us_log2=(\[[0-9, ]+\])", log)
    if not match:
        raise RuntimeError("missing realtime latency statistics")
    before, during, stride, samples, maximum = map(int, match.groups()[:5])
    bins = json.loads(match[6])
    if sum(bins) != samples:
        raise RuntimeError("inconsistent latency sample count")
    return dict(before_detach=before, during_shutdown=during, stride=stride, samples=samples,
                max_age_us=maximum, age_us_log2=bins)


def age_summary(log, queues, expected):
    counts = [0] * 32
    groups = maximum = 0
    workers = set()
    for row in re.findall(
            r"Verbs age queue=(\d+) packets=(\d+) groups=(\d+) upper_us=(\d+) "
            r"packets_by_bound=(\[[0-9, ]+\])", log):
        queue, packets, n, bound = map(int, row[:4])
        buckets = json.loads(row[4])
        if (queue in workers or not 0 <= queue < queues or len(buckets) != len(counts)
                or sum(buckets) != packets or n > packets or bool(n) != bool(packets)
                or bool(bound) != bool(packets)):
            raise RuntimeError("invalid feature age bounds")
        if packets:
            highest = min(bound.bit_length() - 1, len(counts) - 1)
            if not buckets[highest] or any(buckets[highest + 1:]):
                raise RuntimeError("maximum inconsistent with age bounds")
        workers.add(queue)
        groups += n
        maximum = max(maximum, bound)
        for i, count in enumerate(buckets):
            counts[i] += count
    if len(workers) != queues or sum(counts) != expected:
        raise RuntimeError("incomplete coverage of feature age bounds")
    return dict(packets=expected, groups=groups, upper_us=maximum, packets_by_bound=counts)


def ordering_summary(log, queues, window_ns):
    rows = sorted(tuple(map(int, row)) for row in re.findall(
        r"Verbs ordering queue=(\d+) window_ns=(\d+) late=(\d+) forced=(\d+) remaining=(\d+)", log))
    if ([index for index, *_ in rows] != list(range(queues)) or
            any(ns != window_ns or remaining for _, ns, _, _, remaining in rows)):
        raise RuntimeError("missing, inconsistent or undrained verbs ordering queues")
    return dict(window_ns=window_ns, late=sum(row[2] for row in rows),
                forced=sum(row[3] for row in rows))


def striding_summary(log, queues, layout):
    observed = re.findall(r"Verbs striding queues=(\d+) strides=(\d+) bytes=(\d+)"
                          r"(?: interface=(\S+))?$", log, re.M)
    strides, width = layout.split("x")
    if isinstance(queues, int):
        valid = len(observed) == 1 and observed[0][:3] == (str(queues), strides, width)
    else:
        valid = (len({name for name, _ in queues}) == len(queues) and
                 observed == [(str(n), strides, width, name) for name, n in queues])
    if not observed or len(observed) != log.count("Verbs striding ") or not valid:
        raise RuntimeError("unverified striding queue configuration")
    return dict(strides=int(strides), stride_bytes=int(width))


def place_receiver(pid, queues, rx_cpus, separate_aux, poll_nice=None):
    allowed = os.sched_getaffinity(pid)
    original = sorted(allowed)[:queues]
    target = rx_cpus or original
    spare = allowed.difference(target)
    if not allowed.issuperset(target) or (separate_aux and not spare):
        raise ValueError(f"receiver placement unavailable on CPUs {sorted(allowed)}")
    pollers = {}
    others = []
    for task in Path(f"/proc/{pid}/task").iterdir():
        tid = int(task.name)
        mask = os.sched_getaffinity(tid)
        if mask == allowed:
            others.append(tid)
        elif len(mask) == 1 and mask.isdisjoint(pollers):
            pollers[next(iter(mask))] = tid
        else:
            raise RuntimeError(f"unexpected receiver affinity {mask}")
    if sorted(pollers) != original:
        raise RuntimeError(f"unexpected polling CPUs {sorted(pollers)}")
    for old, new in zip(original, target, strict=True):
        if old != new:
            os.sched_setaffinity(pollers[old], {new})
    if poll_nice is not None:
        # Linux nice is per thread. Change only the pollers.
        for tid in pollers.values():
            os.setpriority(os.PRIO_PROCESS, tid, poll_nice)
            if os.getpriority(os.PRIO_PROCESS, tid) != poll_nice:
                raise RuntimeError(f"receiver thread {tid} did not take nice {poll_nice}")
    if separate_aux:
        for tid in others:
            os.sched_setaffinity(tid, spare)
    placement = dict(capture_pid=pid, placement_monotonic_ns=time.monotonic_ns(),
                     polling_cpus=target, polling_tids=[pollers[cpu] for cpu in original],
                     auxiliary_cpus=sorted(spare if separate_aux else allowed),
                     auxiliary_tids=sorted(others), auxiliary_threads=len(others))
    if poll_nice is not None:
        placement["poll_nice"] = poll_nice
    return placement


def export_counter(path, rotating):
    """Count each closed file once, including while both hard-link names exist."""
    completed = 0
    index = 1

    def size():
        nonlocal index, completed
        if not rotating:
            return path.stat().st_size
        while True:
            current = member_path(path, index)
            try:
                completed += current.stat().st_size
                index += 1
            except FileNotFoundError:
                try:
                    return completed + Path(str(current) + ".partial").stat().st_size
                except FileNotFoundError:
                    if not current.exists():
                        return completed
    return size


def observe_window(case, export_size=None):
    samples = []
    port = []
    track_live_file = export_size is not None and (
        case.get("active_timeout") is not None or case.get("verbs_profile") == "mixed-sessions")
    start_ns = time.monotonic_ns()
    start = start_ns / 1_000_000_000
    if case.get("wire_samples"):
        misses = (verbs_device(case["rx"]) / "ports/1/hw_counters/out_of_buffer"
                  if export_size is not None and case.get("verbs_queues") else None)
        port.append(port_sample(case["rx"], start, misses))
    print("ready", flush=True)
    deadline = start + case["seconds"] + 75
    while True:
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise TimeoutError("controller stopped responding")
        if track_live_file or port:
            timeout = min(timeout, 1)
        if select.select([sys.stdin], [], [], timeout)[0]:
            break
        if port:
            port.append(port_sample(case["rx"], start, misses))
        if track_live_file:
            samples.append([round(time.monotonic() - start, 3), export_size()])
    sys.stdin.readline()
    if port:
        port.append(port_sample(case["rx"], start, misses))
    data = {}
    if port:
        data.update(wire_samples=port, observer_start_monotonic_ns=start_ns,
                    observer_end_monotonic_ns=time.monotonic_ns())
    if samples:
        data["csv_size_samples"] = samples
    return data


def sample_csv(samples, path, clock_id):
    # Bracket visibility in the RX clock domain.
    before = time.clock_gettime_ns(clock_id) // 1_000
    size = path.stat().st_size
    after = time.clock_gettime_ns(clock_id) // 1_000
    if after < before or (samples and (samples[-1][1] > before or samples[-1][2] > size)):
        raise RuntimeError("hardware clock or CSV size decreased")
    samples.append([before, after, size])


@contextmanager
def watch_csv(interface, path, interval_ms):
    clocks = list((NET / interface / "device/ptp").iterdir())
    if len(clocks) != 1:
        raise RuntimeError("expected one hardware clock for CSV visibility")
    samples = []
    done = Event()
    with (Path("/dev") / clocks[0].name).open("rb") as device:
        clock = (~device.fileno() << 3) | 3  # Linux FD_TO_CLOCKID

        def watch():
            while not done.wait(interval_ms / 1000):
                sample_csv(samples, path, clock)

        sample_csv(samples, path, clock)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(watch)
            try:
                yield samples
            finally:
                done.set()
                pending.result()
        sample_csv(samples, path, clock)


def csv_visibility(samples, log, size):
    offsets = re.findall(r"Hardware clock offset_us=(-?\d+) read_window_us=(\d+)", log)
    if len(offsets) != 1 or len(samples) < 2 or samples[-1][2] != size:
        raise RuntimeError("missing CSV visibility calibration or final size")
    offset, window = map(int, offsets[0])
    return dict(offset_us=offset, read_window_us=window, samples=samples)


def receive(case):
    if mask := case.get("receiver_mask"):
        if not os.sched_getaffinity(0).issuperset(mask):
            raise ValueError("receiver CPU mask exceeds allowed CPUs")
        os.sched_setaffinity(0, mask)
    work = Path(__file__).resolve().parent
    os.environ["RUSTIFLOW_EBPF_DIR"] = str(work)
    if case.get("runtime_workers"):
        os.environ["TOKIO_WORKER_THREADS"] = str(case["runtime_workers"])
    if case.get("staged_lookup"):
        os.environ["RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP"] = "1"
    if case.get("latency"):
        os.environ["RUSTIFLOW_REALTIME_STATS"] = "bounded" if case.get("age_bound") else "latency"
    if case.get("verbs_queues"):
        os.environ["RUSTIFLOW_EXPERIMENT_INGRESS"] = "verbs"
        os.environ["RUSTIFLOW_VERBS_REORDER_NS"] = str(case.get("reorder_ns", 0))
    if case.get("verbs_striding"):
        os.environ["RUSTIFLOW_VERBS_STRIDING"] = case["verbs_striding"]
    else:
        os.environ.pop("RUSTIFLOW_VERBS_STRIDING", None)
    if case.get("reserve_per_queue") is not None:
        os.environ["RUSTIFLOW_VERBS_RESERVE_PER_QUEUE"] = str(case["reserve_per_queue"])
    if case.get("csv_queue_capacity") is not None:
        os.environ["RUSTIFLOW_TEXT_QUEUE_CAPACITY"] = str(case["csv_queue_capacity"])
    if case.get("parquet_queue_capacity") is not None:
        os.environ["RUSTIFLOW_PARQUET_QUEUE_CAPACITY"] = str(case["parquet_queue_capacity"])
    else:
        os.environ.pop("RUSTIFLOW_PARQUET_QUEUE_CAPACITY", None)
    projection = case.get("projection", "csv")
    args = argparse.Namespace(verbs_queues=case.get("verbs_queues"), binary=str(work / case["binary"]),
                              active_timeout=case.get("active_timeout"), rotate_mib=case.get("rotate_mib"),
                              rx=case["rx"], export=f"full-{projection}",
                              out=Path(tempfile.mkdtemp(dir=work, prefix="trial-")))
    print(f"Receiver artifacts: {args.out}", file=sys.stderr)
    placement = {}
    with ExitStack() as probes, ExitStack() as cleanup:
        child = start_capture(args, cleanup)
        if case.get("rx_cpus") or case.get("separate_aux") or case.get("poll_nice") is not None:
            placement = place_receiver(child.pid, args.verbs_queues, case.get("rx_cpus"),
                                       case.get("separate_aux"), case.get("poll_nice"))
        if interval := case.get("csv_visibility_ms"):
            visible = probes.enter_context(watch_csv(args.rx, export_path(args), interval))
        size = export_counter(export_path(args), args.rotate_mib)
        window = observe_window(case, size)
        live_bytes = size()
    summary = capture_summary(args)
    summary.update(placement)
    summary["bytes_before_stop"] = live_bytes
    summary.update(window)
    if bool(case.get("verbs_queues")) != ("received_frames" in summary):
        raise RuntimeError("unexpected capture backend")
    if (case.get("latency") or case.get("reorder_ns") or case.get("verbs_striding")
            or case.get("parquet_queue_capacity") or interval):
        log = (args.out / "capture.log").read_text(errors="replace")
    if interval:
        summary["csv_visibility"] = csv_visibility(visible, log, summary["export_bytes"])
    if capacity := case.get("parquet_queue_capacity"):
        observed = re.findall(r"Parquet projection queue capacity=(\d+) per shard", log)
        if observed != [str(capacity)]:
            raise RuntimeError("unverified Parquet queue capacity")
        summary["parquet_queue_capacity"] = capacity
    if case.get("verbs_striding"):
        summary.update(striding_summary(log, args.verbs_queues, case["verbs_striding"]))
    if case.get("reorder_ns"):
        summary["ordering"] = ordering_summary(log, args.verbs_queues, case["reorder_ns"])
    if case.get("latency"):
        latency = latency_summary(log)
        expected = summary["processed_packets"] if case.get("verbs_queues") else summary["submitted"]
        if latency["before_detach"] + latency["during_shutdown"] != expected:
            raise RuntimeError("feature update counts differ from capture totals")
        summary["latency"] = latency
        if case.get("age_bound"):
            bounds = age_summary(log, args.verbs_queues, expected)
            if bounds["upper_us"] < latency["max_age_us"]:
                raise RuntimeError("group bound below observed sample")
            summary["age_bounds"] = bounds
    if case.get("synchronized"):
        start = time.monotonic()
        base = export_path(args)
        for path in series_paths(base) if args.rotate_mib else [base]:
            with open_member(path) as file:
                os.fsync(file.fileno())
        directory = os.open(args.out, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        summary["sync_seconds"] = time.monotonic() - start
    if not args.rotate_mib and (projection == "parquet" or case.get("synchronized")):
        with export_path(args).open("rb") as file:
            summary["export_sha256"] = hashlib.file_digest(file, "sha256").hexdigest()
    if projection != "parquet" and not args.rotate_mib:
        summary.update(export_summary(export_path(args), case))
    summary.update(remote_dir=str(args.out),
                   binary_sha256=hashlib.sha256(Path(args.binary).read_bytes()).hexdigest())
    print(json.dumps(summary))


def export_summary(path, case):
    profile = case.get("verbs_profile", "udp")
    frame = frame_mix(case["size"])[0][0] if profile == "udp" and case.get("verbs_tagged") else None
    return csv_summary(path, case.get("verbs_flows"), profile, case.get("active_timeout"),
                       case.get("verbs_session_packets") or SESSION_PACKETS,
                       case.get("verbs_tcp_options"), frame, projection=case.get("projection", "csv"))


def payload_total(value):
    total = float(value)
    if not total.is_integer() or total < 0:
        raise ValueError("non-integer payload total")
    return int(total)


def field_type(name):
    if name in {"flow_id", "source_ip", "destination_ip", "source_ip_scope", "destination_ip_scope",
                "path_locality", "flow_expire_cause", "tcp_close_style", "flags"}:
        return "VARCHAR"
    if name in {"timestamp_first", "timestamp_last"}:
        return "TIMESTAMP WITH TIME ZONE"
    if name.endswith("_count") or name in {
        "source_port", "destination_port", "protocol", "ip_version", "flow_duration_us",
        "tcp_handshake_completed", "tcp_reset_before_handshake", "tcp_reset_after_handshake",
        "fwd_non_zero_payload_packets", "bwd_non_zero_payload_packets", "icmp_type", "icmp_code",
        "fwd_init_window_size", "bwd_init_window_size",
    }:
        return "BIGINT"
    return "DOUBLE"


def full_schema(columns):
    if (len(columns) != 203 or any("," in name for name in columns)
            or hashlib.sha256(",".join(columns).encode()).hexdigest() != FULL_HEADER_SHA256):
        raise ValueError("unexpected full RustiFlow schema")
    return [field_type(name) for name in columns]


def check_csv_values(row, types):
    for value, kind in zip(row, types, strict=True):
        if not value:
            raise ValueError("empty field")
        if kind == "DOUBLE":
            if not math.isfinite(float(value)) or "_" in value:
                raise ValueError("invalid double")
        elif kind == "BIGINT":
            if not -(1 << 63) <= int(value) < 1 << 63 or "_" in value:
                raise ValueError("invalid integer")
        elif kind == "TIMESTAMP WITH TIME ZONE":
            if not re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})? UTC", value):
                raise ValueError("expected UTC timestamp")
            datetime.fromisoformat(value[:-4])


def complete_lines(stream):
    for line in iter(lambda: stream.readline(1 << 20), ""):
        if not line.endswith("\n"):
            raise ValueError(f"unfinished or oversized CSV row in {stream.name}")
        yield line


def csv_rows(path, full_csv):
    rotated = isinstance(path, list)
    header = None
    for member in path if rotated else [path]:
        with member.open(encoding="utf-8", newline="") as stream:
            rows = csv.reader(complete_lines(stream) if full_csv else stream, strict=True)
            columns = next(rows, None)
            if not columns or (rotated and (len(columns) != 203 or len(set(columns)) != 203)):
                raise ValueError(f"unexpected CSV schema in {member.name}")
            if full_csv:
                types = full_schema(columns)
            if header is None:
                header = columns
                yield header
            elif columns != header:
                raise ValueError(f"CSV schema changed in {member.name}")
            has_rows = False
            for row in rows:
                if len(row) != len(header):
                    raise ValueError(f"incomplete CSV row in {member.name}")
                if full_csv:
                    try:
                        check_csv_values(row, types)
                    except ValueError as exc:
                        raise ValueError(f"invalid CSV row in {member.name}:{rows.line_num}: {exc}") from exc
                has_rows = True
                yield row
            if rotated and len(path) > 1 and not has_rows:
                raise ValueError(f"empty CSV member {member.name}")


def csv_summary(path, flows, profile="udp", active_timeout=None, session_packets=SESSION_PACKETS,
                tcp_options=None, udp_frame=None, *, projection=None):
    total = test = 0
    test_rows = active_rows = active_packets = 0
    paired = profile != "udp"
    counts = [0] * ((flows or 0) * (2 if paired else 1))
    streams = profile in STREAM_PROFILES
    sessions = profile == "mixed-sessions"
    check_options = sessions and tcp_options in ("mss", "timestamp")
    terminated = handshakes = 0
    payloads = [0] * len(counts) if streams or udp_frame else []
    peers = {"198.19.0.1", "2001:db8:19::1"} if streams else {"198.19.0.1"}
    first_v6 = int(ipaddress.IPv6Address("2001:db8:18::1"))
    tcp_packets = retransmissions = invalid_rows = ipv6_packets = 0
    row_count = direction_errors = duplicate_shutdown_rows = 0
    shutdown_seen = bytearray(flows or 65536) if projection else None
    with closing(csv_rows(path, projection == "csv")) as rows:
        header = next(rows)
        src, dst, proto, sport, count = [header.index(k) for k in
            ("source_ip", "destination_ip", "protocol", "source_port", "packet_count")]
        dport = header.index("destination_port")
        if paired or projection:
            fwd, bwd = header.index("fwd_packet_count"), header.index("bwd_packet_count")
        if projection or active_timeout is not None or sessions:
            cause = header.index("flow_expire_cause")
        if check_options:
            fwd_header, bwd_header, minimum, maximum = [header.index(k) for k in (
                "fwd_header_len_total", "bwd_header_len_total", "header_len_min", "header_len_max")]
        if sessions:
            handshake, style, syn, fin = [header.index(k) for k in (
                "tcp_handshake_completed", "tcp_close_style", "total_syn_flag_count",
                "total_fin_flag_count")]
            active, idle, iat = [header.index(k) for k in ("active_total", "idle_total", "iat_total")]
        if paired:
            ack, retx = header.index("total_ack_flag_count"), header.index("flow_retransmission_count")
        if streams or udp_frame:
            data, headers, lengths = [header.index(k) for k in (
                "payload_len_total", "header_len_total", "packet_len_total")]
        if streams:
            fwd_bytes, bwd_bytes = [header.index(k) for k in (
                "fwd_payload_len_total", "bwd_payload_len_total")]
        for row in rows:
            row_count += 1
            packets = int(row[count])
            if paired or projection:
                forward, backward = int(row[fwd]), int(row[bwd])
                valid = packets > 0 and min(forward, backward) >= 0 and forward + backward == packets
                direction_errors += not valid
            total += packets
            reverse = paired and row[src] in peers
            a, b, p, q = (dst, src, dport, sport) if reverse else (src, dst, sport, dport)
            if row[b] not in peers or row[p] != "9":
                continue
            if not paired and row[proto] != "17":
                continue
            if counts:
                port = int(row[q]) - 10000
                v6 = row[b] == "2001:db8:19::1"
                if v6:
                    index = int(ipaddress.IPv6Address(row[a])) - first_v6
                    ipv6_packets += packets
                else:
                    address = int(ipaddress.IPv4Address(row[a])) - 0xc6120001
                    index = address * 55535 + port
                if (not 0 <= index < flows or port != index % 55535
                        or (streams and v6 != bool(index & 2))):
                    raise ValueError("unexpected test tuple")
                if paired:
                    tcp = profile == "tcp-pairs" or index % 2 == 1
                    if reverse:
                        forward, backward = backward, forward
                    counts[index] += forward
                    counts[flows + index] += backward
                    # Only paired templates repeat the same segment.
                    repeats = 0 if streams else packets - bool(forward) - bool(backward)
                    expected_ack = packets if tcp else 0
                    controls = 0
                    bad_session = False
                    if sessions and tcp:
                        expected_ack -= 1  # only the opening SYN lacks ACK
                        closed = packets == session_packets
                        terminated += row[cause] == "TCP Normal Termination"
                        handshakes += int(row[handshake])
                        tail = max(0, packets - (session_packets - 4))
                        controls = min(3, packets) + tail
                        # Late arrivals can widen the timestamp span without advancing IAT.
                        covered = float(row[active]) + float(row[idle])
                        bad_session = (
                            reverse or not 1 <= packets <= session_packets
                            or not math.isclose(covered, float(row[iat]), abs_tol=1e-6)
                            or int(row[syn]) != min(2, packets)
                            or int(row[fin]) != (tail >= 1) + (tail >= 3)
                            or int(row[handshake]) != (packets >= 3)
                            or row[cause] != ("TCP Normal Termination" if closed else "Exporter Shutdown")
                            or (closed and row[style] != "four_way_fin"))
                    bad_lengths = False
                    if streams:
                        fb, bb = payload_total(row[fwd_bytes]), payload_total(row[bwd_bytes])
                        if reverse:
                            fb, bb = bb, fb
                        payloads[index] += fb
                        payloads[flows + index] += bb
                        transport = packets * (20 if tcp else 8)
                        if check_options and tcp:
                            normal, syn_size = (20, 24) if tcp_options == "mss" else (32, 40)
                            excess = syn_size - normal
                            transport = packets * normal + min(2, packets) * excess
                            bad_lengths = (
                                float(row[fwd_header]) != forward * normal + excess
                                or float(row[bwd_header]) != backward * normal + (packets >= 2) * excess
                                or float(row[minimum]) != (syn_size if packets <= 2 else normal)
                                or float(row[maximum]) != syn_size)
                        expected = fb + bb + transport + packets * (40 if v6 else 20)
                        bad_lengths |= ((not controls and (fb < forward or bb < backward))
                                        or fb + bb < packets - controls or float(row[data]) != fb + bb
                                        or float(row[headers]) != transport or float(row[lengths]) != expected)
                    if (bad_session or bad_lengths or row[proto] != ("6" if tcp else "17")
                            or forward + backward != packets or int(row[ack]) != expected_ack
                            or int(row[retx]) != (repeats if tcp else 0)):
                        invalid_rows += 1
                    if tcp:
                        tcp_packets += packets
                        retransmissions += int(row[retx])
                else:
                    counts[index] += packets
                    if udp_frame:
                        payload = payload_total(row[data])
                        payloads[index] += payload
                        if (payload != packets * (udp_frame - 46) or float(row[headers]) != packets * 8
                                or float(row[lengths]) != packets * (udp_frame - 18)):
                            invalid_rows += 1
            elif row[src] != "198.18.0.1":
                continue
            if shutdown_seen is not None:
                if not paired and valid and backward:
                    direction_errors += 1
                if row[cause] == "Exporter Shutdown":
                    key = index if counts else int(row[q])
                    if not 0 <= key < len(shutdown_seen):
                        raise ValueError("unexpected test tuple")
                    duplicate_shutdown_rows += shutdown_seen[key]
                    shutdown_seen[key] = 1
            test += packets
            test_rows += 1
            if active_timeout is not None and row[cause] == "Active Timeout":
                active_rows += 1
                active_packets += packets
    summary = dict(csv_packets=total, exported=test)
    if projection:
        summary.update(export_rows=row_count, test_rows=test_rows, direction_errors=direction_errors,
                       duplicate_shutdown_rows=duplicate_shutdown_rows)
    if projection == "csv":
        summary["export_schema_sha256"] = FULL_HEADER_SHA256
    if sessions:
        summary.update(test_rows=test_rows, tcp_sessions=terminated, tcp_handshakes=handshakes)
    if active_timeout is not None:
        summary.update(test_rows=test_rows, active_rows=active_rows, active_packets=active_packets)
    if counts:
        summary["counts_sha256"] = tuple_digest(counts)
        if streams or udp_frame:
            summary.update(payload_bytes=sum(payloads), payload_sha256=tuple_digest(payloads))
        if streams:
            summary["ipv6_packets"] = ipv6_packets
        if udp_frame:
            summary["invalid_rows"] = invalid_rows
        if paired:
            active = sum(bool(counts[i] or counts[flows + i]) for i in range(flows))
            summary.update(active_tuples=active, tcp_packets=tcp_packets,
                           retransmissions=retransmissions, invalid_rows=invalid_rows)
        else:
            summary["active_tuples"] = sum(bool(n) for n in counts)
    return summary


@contextmanager
def capture(case, stop_together=None):
    worker = str(Path(case["workdir"]) / "benchmark.py")
    action = "--receive" if case.get("capture", True) else "--wire-only"
    cmd = ssh(case["receiver"], "sudo", "-n", "python3", "-B", worker, action, json.dumps(case))
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        try:
            if not select.select([proc.stdout], [], [], 40)[0] or proc.stdout.readline() != "ready\n":
                raise RuntimeError("receiver failed to start")
            if stop_together is not None:
                # Stop both receivers before either readback.
                @stop_together.callback
                def request_stop():
                    proc.stdin.write("\n")
                    proc.stdin.flush()

            metrics = {}
            yield metrics
        finally:
            try:
                result, _ = proc.communicate(timeout=max(150, 2 * case["seconds"]))
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
        if proc.returncode:
            raise RuntimeError("receiver failed to finalize export")
        metrics.update(json.loads(result))


def reverse_probe(case, stop, start, offset):
    if stop.wait(max(0, start + offset - time.monotonic())):
        return dict(ok=False, error="sender finished before refresh")
    record = dict(scheduled=offset, elapsed=time.monotonic() - start, utc=time.time())
    try:
        ping = subprocess.run(ssh(case["receiver"], "env", "LC_ALL=C", "ping", "-6",
                                  "-I", case["rx"], "-c1", "-W2", case["prime"]),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        # A raw receive queue can take the reply away from the kernel.
        transmitted = re.search(r"^1 packets? transmitted,", ping.stdout, re.MULTILINE)
        record.update(code=ping.returncode, stdout=ping.stdout, stderr=ping.stderr,
                      ok=ping.returncode in (0, 1) and bool(transmitted) and not stop.is_set())
    except (OSError, subprocess.TimeoutExpired) as exc:
        record.update(ok=False, error=str(exc))
    return record


def refresh_prime(case, stop, start):
    period = case.get("refresh_prime_every")
    if not period:
        return reverse_probe(case, stop, start, case["refresh_prime_at"])
    probes = []
    for offset in range(period, case["seconds"], period):
        if time.monotonic() >= start + offset:
            probes.append(dict(scheduled=offset, ok=False, error="missed reverse probe deadline"))
            break
        probes.append(reverse_probe(case, stop, start, offset))
        if stop.is_set():
            break
    expected = (case["seconds"] - 1) // period
    return dict(ok=len(probes) == expected and all(p["ok"] for p in probes), probes=probes)


@contextmanager
def refresh_during(cases, paths=None):
    records = [None] * len(cases)
    active = [i for i, c in enumerate(cases)
              if c.get("capture") and (c.get("refresh_prime_at") or c.get("refresh_prime_every"))]
    if not active:
        yield records
        return
    stop = Event()
    with ThreadPoolExecutor(max_workers=len(active)) as pool:
        start = time.monotonic()
        pending = {i: pool.submit(refresh_prime, cases[i], stop, start) for i in active}
        try:
            yield records
        finally:
            stop.set()
            for i, future in pending.items():
                records[i] = future.result()
                if paths is not None:
                    write_json(paths[i] / "refresh.json", records[i])


def send_load(case, out):
    with refresh_during([case], [out]) as records:
        tx = json.loads(query(case["sender"], "sudo", "-n", "python3", "-B", case["worker"],
                              "--send", json.dumps(case), timeout=case["seconds"] + 40))
    return tx, records[0]


def prime_link(case, out):
    if case.get("warmup_udp"):
        from verify_ingress import SEND, warmup_frame

        frame = warmup_frame(case["tx_mac"], case["rx_mac"])
        start = time.monotonic()
        query(case["sender"], "sudo", "-n", "python3", "-c", SEND, case["tx"],
              "25000", *([frame.hex()] * 4))
        write_json(out / "warmup.json", dict(frame=frame.hex(), submitted=4, spacing_us=25000,
                                              controller_s=time.monotonic() - start))
    if case["prime"]:
        query(case["receiver"], "ping", "-6", "-I", case["rx"], "-c1", "-W2", case["prime"])


def trial(case, out, *, live):
    case = dict(case, capture=live)
    out.mkdir()
    write_json(out / "case.json", case)
    prime_link(case, out)
    if case.get("duplex"):
        return duplex_trial(case, out, live)
    stats = ("sudo", "-n", "ethtool", "-S", case["rx"])
    with capture(case) if live or case.get("wire_samples") else nullcontext() as metrics:
        before = counters(query(case["receiver"], *stats))
        tx, refresh = send_load(case, out)
        write_json(out / "tx.json", tx)
        after = counters(query(case["receiver"], *stats))
        # Retain raw counters across 32-bit rx_out_of_buffer wraps.
        write_json(out / "rx-counters.json", dict(before=before, after=after))
    if live:
        write_json(out / "capture.json", metrics)
    if case.get("wire_samples"):
        save_intervals([(out, metrics)])
    rx = delta(before, after)
    write_json(out / "rx.json", rx)
    return summarize(case, out, tx, rx, metrics if live else None, refresh)


def save_intervals(recordings):
    windows = [(out, metrics.pop("wire_samples")) for out, metrics in recordings]
    for out, samples in windows:
        write_json(out / "wire-samples.json", samples)
    for out, samples in windows:
        if len(samples) < 2:
            raise RuntimeError("missing wire interval")
        write_json(out / "wire-intervals.json", wire_intervals(samples))


def completed_transmission(case, tx):
    try:
        batch = tx["post_batch"]
        workers = tx["workers"]
        sent = tx["sent"]
        elapsed = tx["finish_ns"] - tx["start_ns"]
        if not (workers and [w["cpu"] for w in workers] == case["cpus"]
                and 0 < sent == tx["completed"] == tx["generated"]
                and 0 < batch and tx["completion_events"] * batch == sent
                and all(0 < w["sent"] == w["completed"] and w["sent"] % batch == 0
                        and 0 <= w["drain_ns"] <= elapsed for w in workers)
                and sum(w["sent"] for w in workers) == sent
                and max(w["drain_ns"] for w in workers) == tx["drain_ns"]
                and elapsed >= case["seconds"] * 1_000_000_000
                and round(tx["seconds"] * 1_000_000_000) == elapsed):
            return False
        pps = target_pps(case["rate"], case["size"])
        if case.get("verbs_profile") == "mixed-sessions":
            hundred = sum((length + 20) * weight for length, weight in frame_mix(case["size"]))
            return (tx["requested"] is None
                    and tx["requested_wire_bytes"] == (pps * hundred // 100) * case["seconds"])
        return tx["requested"] == pps * case["seconds"]
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


def summarize(case, out, tx, rx, metrics, refresh=None):
    summary = assess(case, tx, rx)
    if case.get("verbs_flows"):
        summary["tx_complete"] = completed_transmission(case, tx)
        if not summary["tx_complete"]:
            summary["issues"].append("inconsistent verbs completion evidence")
            summary["qualified"] = False
    if refresh is not None and not refresh["ok"]:
        summary["issues"].append("reverse prime refresh failed or finished late")
        summary["qualified"] = False
    if metrics is not None:
        if case.get("csv_visibility_ms"):
            write_json(out / "csv-visibility.json", metrics.pop("csv_visibility"))
        if case.get("projection") == "parquet":
            from parquet_readback import checked_projection
            with checked_projection(case, out, metrics, ssh) as fields:
                projected = export_summary(fields, case)
                if projected["export_rows"] != metrics["export_rows"]:
                    raise ValueError("incomplete Parquet projection")
                metrics.update(projected)
        elif case.get("rotate_mib"):
            from parquet_readback import archive_series
            paths = archive_series(case, out, metrics, ssh)
            metrics.update(export_summary(paths, case))
        if (metrics.get("export_schema_sha256") != FULL_HEADER_SHA256
                or any(type(metrics.get(k)) is not int or metrics[k] < 0
                       for k in ("export_rows", "test_rows", "direction_errors", "duplicate_shutdown_rows"))
                or metrics["test_rows"] > metrics["export_rows"]):
            raise ValueError("missing full export validation, check receiver script version")
        summary.update(metrics, sent=tx["sent"], coverage=metrics["exported"] / tx["sent"])
        if "received_frames" in metrics:
            # Raw receive queues bypass the kernel netdev counters.
            summary["netdev_gap"] = summary.pop("host_gap")
            summary["netdev_buffer_misses"] = summary.pop("buffer_misses")
            summary["buffer_misses"] = metrics["port_buffer_misses"]
            summary["host_gap"] = rx["rx_packets_phy"] - metrics["received_frames"]
            summary["reconciled"] = (metrics["csv_packets"] == metrics["processed_packets"] and
                                     metrics["processed_packets"] <= metrics["received_frames"])
        else:
            summary["reconciled"] = (metrics["csv_packets"] == metrics["submitted"] and
                                     metrics["matched"] == metrics["submitted"] + metrics["ring_dropped"])
            summary["single_segment_events"] = all(
                type(metrics.get(k)) is int and metrics[k] == 0 for k in ("grouped_skbs", "extra_segments"))
        summary["complete"] = (summary["qualified"] and summary["reconciled"] and
                               summary.get("single_segment_events", True) and
                               not metrics["direction_errors"] and not metrics["duplicate_shutdown_rows"] and
                               not summary["buffer_misses"] and not metrics.get("ring_dropped") and
                               not summary.get("priority_discards") and not rx.get("rx_discards_phy") and
                               metrics["exported"] == tx["sent"])
        if case.get("verbs_flows"):
            summary["per_flow_match"] = metrics["counts_sha256"] == tx["counts_sha256"]
            if case.get("verbs_profile") in STREAM_PROFILES or case.get("verbs_tagged"):
                summary["payload_match"] = metrics["payload_sha256"] == tx["payload_sha256"]
                summary["per_flow_match"] &= summary["payload_match"]
            if case.get("verbs_profile") == "mixed-sessions":
                summary["session_match"] = all(metrics[key] == tx[key] for key in
                                               ("tcp_sessions", "tcp_handshakes"))
                summary["complete"] &= summary["session_match"]
            summary["complete"] &= summary["per_flow_match"] and not metrics.get("invalid_rows")
    write_json(out / "summary.json", summary)
    print(out, json.dumps(summary), flush=True)
    return summary


def synchronized_senders(cases, paths=None):
    with ExitStack() as stack:
        senders = []
        for case in cases:
            cmd = ssh(case["sender"], "sudo", "-n", "python3", "-B", case["worker"],
                      "--send", json.dumps(case))
            # Buffered reads can steal JSON from communicate().
            proc = stack.enter_context(subprocess.Popen(
                cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0))
            senders.append(proc)
        for proc in senders:
            if not select.select([proc.stdout], [], [], 40)[0] or proc.stdout.readline() != b"ready\n":
                raise RuntimeError("synchronized sender failed to start")
        with refresh_during(cases, paths) as records:
            start = time.monotonic()
            for proc in senders:
                proc.stdin.write(b"\n")
                proc.stdin.flush()
            for proc in senders:
                if (not select.select([proc.stdout], [], [], cases[0]["seconds"] + 30)[0] or
                        proc.stdout.readline() != b"done\n"):
                    raise RuntimeError("synchronized sender failed to finish")
            elapsed = time.monotonic() - start
        results = []
        for proc, record in zip(senders, records, strict=True):
            output, _ = proc.communicate(timeout=20)
            if proc.returncode:
                raise RuntimeError("invalid synchronized result")
            tx = json.loads(output)
            if record is not None:
                tx["refresh"] = record
            results.append(tx)
        return results, elapsed


def duplex_trial(case, out, live):
    reverse = dict(case, sender=case["receiver"], receiver=case["sender"],
                   tx=case["rx"], rx=case["tx"], tx_mac=case["rx_mac"], rx_mac=case["tx_mac"],
                   tx_mbps=case["rx_mbps"], rx_mbps=case["tx_mbps"], prime=None)
    reverse.update(tx_isolation=case.get("rx_isolation"), rx_isolation=case.get("tx_isolation"))
    cases = [case, reverse]
    with ExitStack() as stack, ExitStack() as stops:
        observe = live or case.get("wire_samples")
        captures = [stack.enter_context(capture(c, stops)) if observe else None for c in cases]
        transmitters, elapsed = synchronized_senders(cases)
        directions = [out / "forward", out / "reverse"]
        for i, path in enumerate(directions):
            path.mkdir()
            write_json(path / "case.json", cases[i])
            write_json(path / "tx.json", transmitters[i])
            write_json(path / "rx.json", transmitters[1 - i]["counters"])
    if live:
        for path, metrics in zip(directions, captures, strict=True):
            write_json(path / "capture.json", metrics)
    if case.get("wire_samples"):
        save_intervals(zip(directions, captures, strict=True))
    results = [summarize(cases[i], path, transmitters[i],
                         transmitters[1 - i]["counters"], captures[i] if live else None)
               for i, path in enumerate(directions)]
    # Controller time includes SSH latency but avoids host clock skew.
    wire_bytes = sum(tx["counters"]["rx_bytes_phy"] + 20 * tx["counters"]["rx_packets_phy"]
                     for tx in transmitters)
    overlap = max(0, sum(tx["seconds"] for tx in transmitters) - elapsed)
    summary = dict(aggregate_gbps=wire_bytes * 8e-9 / elapsed, elapsed=elapsed,
                   overlap_lower_bound_s=overlap,
                   qualified=overlap >= .95 * case["seconds"] and all(r["qualified"] for r in results))
    if live:
        summary["reconciled"] = all(r["reconciled"] for r in results)
        summary["complete"] = summary["qualified"] and all(r["complete"] for r in results)
    write_json(out / "summary.json", summary)
    print(out, json.dumps(summary), flush=True)
    return summary


def campaign(args):
    if args.projection == "parquet" and not args.calibrate_only and find_spec("duckdb") is None:
        raise RuntimeError("Parquet readback requires the Python duckdb package on the controller")
    args.out.mkdir(parents=True, exist_ok=False)
    status = 0
    incomplete = False
    for index in range(1, args.repeat + 1):
        case = prepare(args)
        calibration = case
        if args.calibration_seconds is not None:
            calibration = dict(case, seconds=args.calibration_seconds, capture_seconds=args.seconds)
        baseline = trial(calibration, args.out / f"{index}-baseline", live=False)
        if not baseline["qualified"]:
            status = max(status, 2)
            continue
        if not args.calibrate_only:
            if prepare(args) != case:
                raise RuntimeError("link, isolation or CPU selection changed after calibration")
            result = trial(case, args.out / f"{index}-capture", live=True)
            if not result["qualified"]:
                status = max(status, 2)
            if not result["reconciled"]:
                status = 3
            if args.require_complete and not result["complete"]:
                incomplete = True
    return status or (4 if incomplete else 0)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("sender", "receiver", "tx", "rx", "workdir"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--cpus", type=lambda s: list(map(int, s.split(","))),
                        help="sender CPU IDs (default: up to 32 CPUs with TX queues)")
    parser.add_argument("--size", default="caida-b", metavar="PROFILE|BYTES",
                        help=f"{', '.join(SIZES)} or 64–9018 frame bytes including FCS")
    parser.add_argument("--burst", type=int, choices=[1, 2, 4, 8, 16], default=1)
    parser.add_argument("--pktgen-unshared", action="store_true",
                        help="disable Linux pktgen buffer sharing with --burst 1")
    parser.add_argument("--pktgen-no-timestamp", action="store_true",
                        help="omit the Linux pktgen payload timestamp")
    parser.add_argument("--rate", type=float, required=True, help="offered Gb/s")
    parser.add_argument("--seconds", type=int, default=5,
                        help="window duration, 1–300 s or up to 3600 s for live verbs TX")
    parser.add_argument("--calibration-seconds", type=int,
                        help="capture-off duration, same as --seconds or up to 10 s for runs over 300 s")
    parser.add_argument("--active-timeout", type=int,
                        help="force periodic flow turnover during capture (whole seconds)")
    parser.add_argument("--warmup-udp", action="store_true",
                        help="send four distinct-port IPv4 UDP warm-up frames before each window")
    parser.add_argument("--prime", help="sender link-local IPv6 to ping from RX before sampling")
    refresh = parser.add_mutually_exclusive_group()
    refresh.add_argument("--refresh-prime-at", type=int, metavar="SECONDS",
                         help="repeat --prime this many seconds into each live sender command")
    refresh.add_argument("--refresh-prime-every", type=int, metavar="SECONDS",
                         help="repeat --prime at this interval during each live sender command")
    parser.add_argument("--binary", default="rustiflow", help="executable in the receiver workdir")
    parser.add_argument("--duplex", action="store_true", help="send concurrently in both directions")
    parser.add_argument("--verbs-flows", type=int,
                        help=f"use verbs TX with 1–{MAX_VERBS_FLOWS} randomized tuples")
    parser.add_argument("--verbs-seed", type=int,
                        help="nonzero 32-bit seed for untagged verbs UDP tuple selection")
    parser.add_argument("--verbs-hot-percent", type=int,
                        help="target share of untagged verbs UDP on the first tuple (1–99)")
    parser.add_argument("--verbs-tagged", action="store_true",
                        help="add checksummed packet IDs to fixed-size UDP or mixed streams and sessions")
    parser.add_argument("--verbs-empw", action="store_true",
                        help="use the mlx5 multi-packet verbs_tx_empw sender")
    parser.add_argument("--verbs-profile", choices=("udp", "tcp-pairs", "mixed-pairs", *STREAM_PROFILES),
                        default="udp", help="generate one-way UDP or both IP directions of each tuple")
    parser.add_argument("--verbs-session-packets", type=int, choices=[1 << i for i in range(5, 13)],
                        help="TCP packets per connection including controls in mixed-sessions (default 1024)")
    parser.add_argument("--verbs-windows", choices=("fixed", "endpoint", "sliding", "zero"),
                        help="advertised TCP window pattern for mixed-sessions (default fixed)")
    parser.add_argument("--verbs-tcp-options", choices=("none", "mss", "timestamp"),
                        help="TCP options for mixed-sessions (default none)")
    parser.add_argument("--verbs-queues", type=int, choices=range(1, 33), metavar="N",
                        help="divert unicast IP traffic to hardware queues on an isolated receiver")
    parser.add_argument("--verbs-striding", metavar="COUNTxBYTES",
                        help="use a striding hardware receive queue, e.g. 131072x256")
    parser.add_argument("--reserve-per-queue", type=int, help="initial flow capacity per verbs queue")
    parser.add_argument("--reorder-ns", type=int, default=0,
                        help="sort raw completions by hardware time within this window (default off)")
    parser.add_argument("--rx-cpus", type=lambda s: list(map(int, s.split(","))),
                        help="receiver CPU IDs in verbs queue order")
    parser.add_argument("--poll-nice", type=int,
                        help="set Linux nice value on the verbs polling threads only")
    parser.add_argument("--separate-aux", action="store_true",
                        help="move other receiver threads to CPUs outside the polling set")
    parser.add_argument("--runtime-workers", type=int, help="receiver Tokio worker thread count")
    parser.add_argument("--staged-lookup", action="store_true",
                        help="request prefetch on a staged-flow-lookup build")
    parser.add_argument("--export", dest="projection", choices=("csv", "parquet"), default="csv",
                        help="full output format (Parquet readback needs local DuckDB)")
    parser.add_argument("--rotate-mib", type=rotation_size,
                        help="rotate and archive complete output files at this soft MiB target")
    parser.add_argument("--csv-queue-capacity", type=int, help="pending CSV records per encoder")
    parser.add_argument("--parquet-queue-capacity", type=int,
                        help="pending Parquet records per shard, default inline projection")
    parser.add_argument("--latency", action="store_true", help="sample live feature update age")
    parser.add_argument("--age-bound", action="store_true",
                        help="also bound the feature age of every update group on verbs ingress")
    parser.add_argument("--wire-samples", action="store_true",
                        help="record physical RX counters about once per second in both windows")
    parser.add_argument("--csv-visibility-ms", type=int, metavar="MS",
                        help="sample CSV file size against the RX hardware clock through shutdown")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--calibrate-only", action="store_true")
    mode.add_argument("--require-complete", action="store_true",
                      help="also fail if any qualified and reconciled capture is incomplete")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        sizes = frame_mix(args.size)
    except ValueError as error:
        parser.error(str(error))
    maximum = 3600 if args.verbs_flows and not args.calibrate_only else 300
    if not 1 <= args.seconds <= maximum or not 1 <= args.rate <= 800:
        parser.error(f"use 1–{maximum} seconds and 1–800 Gb/s")
    if args.seconds > 300:
        args.wire_samples = True
        if args.calibration_seconds is None:
            # Keep even a minimum-frame calibration below 2^32 offered packets.
            args.calibration_seconds = min(10, int(((1 << 32) - 1) * 84 * 8 / (args.rate * 1e9)))
    if args.calibration_seconds is not None:
        if not 1 <= args.calibration_seconds <= 300:
            parser.error("--calibration-seconds must be in 1–300")
        if args.calibrate_only:
            parser.error("use --seconds for the duration of a --calibrate-only run")
    if args.active_timeout is not None and args.active_timeout < 1:
        parser.error("--active-timeout must be positive")
    if args.duplex and (not args.verbs_flows or args.cpus is None):
        parser.error("--duplex requires --verbs-flows and explicit --cpus on both machines")
    if args.verbs_flows is not None and (args.pktgen_unshared or args.pktgen_no_timestamp):
        parser.error("pktgen flags cannot be combined with --verbs-flows")
    if args.pktgen_unshared and args.burst != 1:
        parser.error("--pktgen-unshared requires --burst 1")
    if args.verbs_tagged:
        stream = args.verbs_profile in STREAM_PROFILES and min(n for n, _ in sizes) >= 86
        if not args.verbs_flows or (args.verbs_profile != "udp" and not stream):
            parser.error("--verbs-tagged requires fixed-size verbs UDP or mixed streams/sessions >= 86 bytes")
    if args.verbs_empw and not args.verbs_flows:
        parser.error("--verbs-empw requires --verbs-flows")
    if args.verbs_seed is not None or args.verbs_hot_percent is not None:
        if not args.verbs_flows or args.verbs_tagged or args.verbs_profile != "udp":
            parser.error("--verbs-seed and --verbs-hot-percent require untagged verbs UDP")
        if args.verbs_seed is not None and not 1 <= args.verbs_seed < 2**32:
            parser.error("--verbs-seed must be a nonzero 32-bit unsigned integer")
        if args.verbs_hot_percent is not None and (args.verbs_flows < 2 or not 1 <= args.verbs_hot_percent < 100):
            parser.error("--verbs-hot-percent requires 1–99 and at least two tuples")
    if args.verbs_profile != "udp" and not args.verbs_flows:
        parser.error("paired profiles require --verbs-flows")
    if args.verbs_session_packets is not None and args.verbs_profile != "mixed-sessions":
        parser.error("--verbs-session-packets requires --verbs-profile mixed-sessions")
    if args.verbs_windows is not None and args.verbs_profile != "mixed-sessions":
        parser.error("--verbs-windows requires --verbs-profile mixed-sessions")
    if args.verbs_tcp_options is not None and args.verbs_profile != "mixed-sessions":
        parser.error("--verbs-tcp-options requires --verbs-profile mixed-sessions")
    if args.verbs_tcp_options == "timestamp":
        minimum = 98 if args.verbs_tagged else 91
        if min(n for n, _ in sizes) < minimum:
            parser.error(f"TCP timestamps require data frames >= {minimum} bytes")
    if args.verbs_flows is not None:
        if (not 1 <= args.verbs_flows <= MAX_VERBS_FLOWS or (args.cpus and len(args.cpus) > 32)
                or args.burst != 1):
            parser.error(f"verbs TX requires at most 32 CPUs, 1–{MAX_VERBS_FLOWS} tuples and --burst 1")
        if args.verbs_profile == "mixed-sessions" and args.active_timeout is not None:
            parser.error("mixed-sessions checks intact TCP sessions and requires the default active timeout")
        if args.verbs_profile in STREAM_PROFILES:
            if min(n for n, _ in sizes) < 79 or (args.cpus and len(args.cpus) > args.verbs_flows):
                parser.error("stream data needs frames of at least 79 bytes and one or more flows per CPU")
        elif len(sizes) != 1:
            parser.error("variable frame sizes with verbs TX require mixed-streams or mixed-sessions")
    if args.verbs_striding is not None:
        valid = {f"{1 << k}x{width}" for k in range(15, 21) for width in (64, 256)}
        valid.add("2097152x64")
        if not args.verbs_queues or args.verbs_striding not in valid:
            parser.error("--verbs-striding requires --verbs-queues and 32768 to 1048576 "
                         "power-of-two strides of 64 or 256 bytes, or 2097152x64")
    if args.reserve_per_queue is not None and (args.reserve_per_queue < 0 or not args.verbs_queues):
        parser.error("--reserve-per-queue requires --verbs-queues and nonnegative capacity")
    if args.reorder_ns and (not args.verbs_queues or not 1 <= args.reorder_ns <= 1_000_000):
        parser.error("--reorder-ns requires --verbs-queues and a window from 0 to 1000000 ns")
    if args.age_bound:
        if not args.verbs_queues:
            parser.error("--age-bound requires --verbs-queues")
        args.latency = True
    if (args.rx_cpus or args.separate_aux) and not args.verbs_queues:
        parser.error("receiver CPU selection requires --verbs-queues")
    if args.poll_nice is not None and (not args.verbs_queues or not -20 <= args.poll_nice <= 19):
        parser.error("--poll-nice requires --verbs-queues and a Linux nice value from -20 to 19")
    if args.rx_cpus and (len(args.rx_cpus) != args.verbs_queues or
                         len(set(args.rx_cpus)) != args.verbs_queues or min(args.rx_cpus) < 0):
        parser.error("select one distinct nonnegative receiver CPU per queue")
    if args.runtime_workers is not None and args.runtime_workers < 1:
        parser.error("--runtime-workers must be positive")
    for kind in ("csv", "parquet"):
        capacity = getattr(args, f"{kind}_queue_capacity")
        if capacity is not None and capacity < 1:
            parser.error(f"--{kind}-queue-capacity must be positive")
        if capacity is not None and args.projection != kind:
            parser.error(f"--{kind}-queue-capacity requires --export {kind}")
    if args.cpus is not None and (len(set(args.cpus)) != len(args.cpus) or min(args.cpus) < 0):
        parser.error("select distinct nonnegative CPUs")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", args.binary):
        parser.error("--binary must be a filename inside the receiver workdir")
    if args.warmup_udp and (args.duplex or args.verbs_profile != "udp"):
        parser.error("--warmup-udp requires one-way IPv4 UDP traffic")
    if args.prime and not ipaddress.IPv6Address(args.prime).is_link_local:
        parser.error("--prime requires the sender's link-local IPv6 address")
    for interval in (args.refresh_prime_at, args.refresh_prime_every):
        if interval is None:
            continue
        if not args.prime or args.duplex or args.calibrate_only:
            parser.error("reverse refresh requires --prime and a one-way live trial")
        if not 0 < interval < args.seconds:
            parser.error("reverse refresh must fall inside the live window")
    if args.rotate_mib and (args.calibrate_only or args.csv_visibility_ms is not None):
        parser.error("--rotate-mib requires live capture without --csv-visibility-ms")
    if args.csv_visibility_ms is not None:
        if (not args.verbs_queues or args.projection != "csv" or args.calibrate_only
                or not 1 <= args.csv_visibility_ms <= 1000):
            parser.error("--csv-visibility-ms requires live direct verbs CSV and 1 to 1000 ms")
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    return args


if __name__ == "__main__":
    if sys.argv[1:2] == ["--receive"]:
        receive(json.loads(sys.argv[2]))
    elif sys.argv[1:2] == ["--archive"]:
        stream_archive(*sys.argv[2:])
    elif sys.argv[1:2] == ["--wire-only"]:
        print(json.dumps(observe_window(json.loads(sys.argv[2]))))
    else:
        sys.exit(campaign(parse_args(sys.argv[1:])))

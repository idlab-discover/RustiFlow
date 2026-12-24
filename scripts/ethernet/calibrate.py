#!/usr/bin/env python3
"""Measure split-host Ethernet delivery on an isolated, directly cabled link."""
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from gauntlet import NET, PG, configure_pktgen, frame_mix, target_pps, wire_bytes, worker_totals

STREAM_PROFILES = ("mixed-streams", "mixed-sessions")
SESSION_PACKETS = 1024
PRIORITY_DISCARD = re.compile(r"rx_prio\d+_(?:buf|cong)_discard")


def guarded(rules, device, destination, length):
    drop = dict(src="all", action="blackhole", dst=destination, dstlen=length)
    for candidate in rules:
        rank = candidate["priority"]
        if candidate != dict(drop, iif=device, priority=rank):
            continue
        # A rule at the same priority can run first. Accept only the standard
        # local lookup and identical test drops for other dedicated ports.
        return all(r["priority"] > rank or r == dict(priority=0, src="all", table="local")
                   or r == dict(drop, iif=r.get("iif"), priority=r["priority"]) for r in rules)
    return False


def check_isolation(device, net=NET, sysctl=Path("/proc/sys/net")):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", device):
        raise ValueError("invalid interface")
    if (net / device / "master").is_symlink():
        raise ValueError(f"{device} belongs to a master device, use a dedicated port")
    modes = {}
    for version, destination, length in [(4, "198.18.0.0", 15), (6, "2001:db8::", 32)]:
        family = f"ipv{version}"
        ip = ["ip", "-j", f"-{version}"]
        routes = json.loads(subprocess.check_output(
            [*ip, "route", "show", "table", "all", "default"], text=True))
        for route in routes:
            if route.get("nhid") or any(hop.get("dev") == device
                                        for hop in [route, *route.get("nexthops", [])]):
                raise ValueError(f"{device} may carry a default route, use a dedicated port")
        conf = sysctl / family / "conf"
        flags = [(conf / name / "forwarding").read_text().strip() for name in (device, "all")]
        if all(flag == "0" for flag in flags):
            modes[family] = "off"
            continue
        rules = json.loads(subprocess.check_output([*ip, "rule", "show"], text=True))
        if not guarded(rules, device, destination, length):
            raise ValueError(f"{device} has {family} forwarding without an early input blackhole "
                             f"for {destination}/{length}, see docs/ethernet-gauntlet.md")
        modes[family] = "blackhole"
    return modes


def session_totals(counts, session_packets=SESSION_PACKETS, tcp_options=None):
    """Derive control-frame counts from TX counts, including unfinished sessions."""
    flows = len(counts) // 2
    controls = [0, 0]
    syns = [0, 0]
    sessions = handshakes = 0
    for i in range(1, flows, 2):
        complete, tail = divmod(counts[i] + counts[flows + i], session_packets)
        sessions += complete
        handshakes += complete + (tail >= 3)
        v6 = bool(i & 2)
        controls[v6] += 7 * complete + min(3, tail) + max(0, tail - (session_packets - 4))
        syns[v6] += 2 * complete + min(2, tail)
    totals = dict(tcp_sessions=sessions, tcp_handshakes=handshakes,
                  control_ipv4=controls[0], control_ipv6=controls[1])
    if tcp_options in ("mss", "timestamp"):
        totals.update(syn_ipv4=syns[0], syn_ipv6=syns[1])
    return totals


def control_frames(tx, tcp_options):
    """Ethernet bytes including FCS and packet share of each control size."""
    if not tx["sent"]:
        return []
    sizes = {"mss": (4, 0), "timestamp": (20, 12)}
    syn_extra, other_extra = sizes.get(tcp_options, (0, 0))
    frames = []
    for family, base in (("ipv4", 58), ("ipv6", 78)):
        controls = tx.get("control_" + family, 0)
        syns = tx.get("syn_" + family, 0)
        for count, extra in ((syns, syn_extra), (controls - syns, other_extra)):
            if count:
                frames.append((max(64, base + extra), count / tx["sent"]))
    return frames


def counters(raw):
    return {name: int(value) for name, value in
            re.findall(r"^\s*(\w+): (\d+)$", raw, re.M)
            if name.endswith("_phy") or PRIORITY_DISCARD.fullmatch(name)
            or re.fullmatch(r"(?:rx|tx)_vport_(?:uni|multi|broad)cast_(?:packets|bytes)", name)
            or re.fullmatch(r"rx_prio\d+_discards", name)
            or name in ("rx_packets", "tx_packets", "rx_out_of_buffer", "rx_steer_missed_packets",
                        "rx_global_pause_duration", "tx_global_pause_duration",
                        "outbound_pci_stalled_rd_events", "outbound_pci_stalled_wr_events")}


def delta(before, after):
    result = {k: after[k] - v for k, v in before.items()}
    decreased = [key for key, value in result.items() if value < 0]
    if decreased:
        raise ValueError(f"counter reset or wrap during trial ({', '.join(decreased)})")
    return result


def port_sample(interface, start, verbs_misses=None):
    before = time.monotonic()
    stats = counters(subprocess.check_output(["ethtool", "-S", interface], text=True, timeout=5))
    sample = dict(packets=stats["rx_packets_phy"], bytes=stats["rx_bytes_phy"],
                  pauses=stats["tx_pause_ctrl_phy"], discards=stats["rx_discards_phy"])
    sample.update((key, value) for key, value in stats.items()
                  if "_vport_" in key or key in ("tx_packets_phy", "tx_bytes_phy",
                                                   "tx_multicast_phy", "tx_broadcast_phy"))
    if "rx_out_of_buffer" in stats:
        sample["netdev_buffer_misses"] = stats["rx_out_of_buffer"]
    # Keep priorities separate until after the reset check in delta().
    sample.update((key, value) for key, value in stats.items() if PRIORITY_DISCARD.fullmatch(key))
    if verbs_misses is not None:
        sample["port_buffer_misses"] = int(verbs_misses.read_text())
    after = time.monotonic()
    return dict(seconds=(before + after) / 2 - start, probe_s=after - before, **sample)


def wire_intervals(samples):
    intervals = []
    for left, right in zip(samples, samples[1:]):
        period = right["seconds"] - left["seconds"]
        if period <= 0:
            raise ValueError("non-increasing wire sample time")
        changes = delta({k: v for k, v in left.items() if k not in ("seconds", "probe_s")}, right)
        if changes["packets"] >= 1 << 32 and ("netdev_buffer_misses" in changes or
                                              "port_buffer_misses" in changes):
            raise ValueError("too many frames between samples to exclude a buffer counter wrap")
        priority = [key for key in changes if PRIORITY_DISCARD.fullmatch(key)]
        if priority:
            changes["priority_discards"] = sum(changes.pop(key) for key in priority)
        wire = changes["bytes"] + 20 * changes["packets"]
        intervals.append(dict(end_s=right["seconds"], period_s=period, probe_s=right["probe_s"],
                              gbps=wire * 8e-9 / period, mpps=changes["packets"] / period / 1e6,
                              **changes))
    return intervals


def check_histogram(size, rx, controls=()):
    """Match mlx5 physical size buckets, coalescing bins shared by two IMIX sizes."""
    bins = {64: "64", 127: "65_to_127", 255: "128_to_255", 511: "256_to_511",
            1023: "512_to_1023", 1518: "1024_to_1518", 2047: "1519_to_2047",
            4095: "2048_to_4095", 8191: "4096_to_8191", 10239: "8192_to_10239"}
    expected = {}
    data_share = 1 - sum(share for _, share in controls)
    shares = [(frame, share * data_share) for frame, share in frame_mix(size)]
    shares.extend((frame, 100 * share) for frame, share in controls)
    for frame, share in shares:
        bucket = next(label for upper, label in bins.items() if frame <= upper)
        key = f"rx_{bucket}_bytes_phy"
        expected[key] = expected.get(key, 0) + share
    count = rx["rx_packets_phy"]
    # These buckets are disjoint. A per-bucket tolerance alone can hide a
    # stale counter or a sizeable unexpected tail spread across a mix.
    observed = {f"rx_{label}_bytes_phy": rx.get(f"rx_{label}_bytes_phy", 0)
                for label in bins.values()}
    return (count > 0 and sum(observed.values()) == count and expected.keys() <= rx.keys()
            and all(abs(frames * 100 / count - expected.get(key, 0)) <= .5
                    for key, frames in observed.items()))


def pktgen_flags_match(case, reports):
    """Verify opt-in sender settings on every queue, including older remote workers."""
    if set(reports) != {f"{case['tx']}@{cpu}" for cpu in case["cpus"]}:
        return False
    for report in reports.values():
        lines = re.findall(r"^\s*Flags:[ \t]*(.*)$", report, re.MULTILINE)
        if len(lines) != 1:
            return False
        flags = set(lines[0].split())
        if ("UDPDST_RND" not in flags
                or ("SHARED" in flags) == case.get("pktgen_unshared", False)
                or ("NO_TIMESTAMP" in flags) != case.get("pktgen_no_timestamp", False)):
            return False
    return True


def assess(case, tx, rx):
    elapsed = tx["seconds"]
    sent = tx["sent"]
    port = tx["counters"]
    received = rx["rx_packets_phy"]
    transmitted = port["tx_packets_phy"]
    gbps = (rx["rx_bytes_phy"] + 20 * received) * 8e-9 / elapsed
    mpps = received / elapsed / 1e6
    issues = []
    options = case.get("verbs_tcp_options") or "none"
    controls = control_frames(tx, options)
    mean = wire_bytes(case["size"]) * (1 - sum(share for _, share in controls))
    mean += sum((frame + 20) * share for frame, share in controls)
    if not check_histogram(case["size"], rx, controls):
        issues.append("frame histogram")
    source = "verbs" if case.get("verbs_flows") else "pktgen"
    if source == "verbs":
        expected = 16 if case.get("verbs_empw") else 1
        if tx.get("frames_per_wqe", 1) != expected:
            issues.append("unexpected verbs sender mode")
        if tx.get("tagged", False) != case.get("verbs_tagged", False):
            issues.append("unexpected payload mode")
        for field in ("seed", "hot_percent"):
            if tx.get(field) != case.get(f"verbs_{field}"):
                issues.append(f"unexpected sender {field}")
        if case.get("verbs_tagged") and case.get("verbs_profile") == "udp":
            if not tx.get("udp_worker_tags") or tx.get("frame_bytes") != frame_mix(case["size"])[0][0]:
                issues.append("unexpected UDP tag format")
        if case.get("verbs_profile") == "mixed-sessions":
            # Older senders always used 1,024 packets. Require an explicit
            # response whenever the controller requests a different length.
            requested = case.get("verbs_session_packets") or SESSION_PACKETS
            if tx.get("session_packets", SESSION_PACKETS) != requested:
                issues.append("unexpected TCP session length")
            if tx.get("windows", "fixed") != (case.get("verbs_windows") or "fixed"):
                issues.append("unexpected TCP window profile")
            if tx.get("tcp_options", "none") != options:
                issues.append("unexpected TCP options profile")
            elif options != "none" and not {"syn_ipv4", "syn_ipv6"} <= tx.keys():
                issues.append("missing SYN counts")
    elif case.get("pktgen_unshared") or case.get("pktgen_no_timestamp"):
        if not pktgen_flags_match(case, tx.get("reports", {})):
            issues.append("unexpected pktgen flags")
    if tx["errors"]:
        issues.append(f"{source} errors")
    if abs(transmitted - sent) > .001 * sent:
        issues.append(f"{source} to TX gap")
    if abs(received - transmitted) > .001 * transmitted:
        issues.append("TX to RX gap")
    if abs(gbps / case["rate"] - 1) > .01:
        issues.append("wire rate")
    if abs(mpps * 1e6 / round(case["rate"] * 1e9 / (8 * mean)) - 1) > .01:
        issues.append("packet rate")
    if received and abs((rx["rx_bytes_phy"] / received + 20) / mean - 1) > .01:
        issues.append("mean frame size")
    summary = dict(gbps=gbps, mpps=mpps, issues=issues, host_gap=received - rx["rx_packets"],
                   buffer_misses=rx["rx_out_of_buffer"], qualified=not issues)
    priority = [value for key, value in rx.items() if PRIORITY_DISCARD.fullmatch(key)]
    if priority:
        summary["priority_discards"] = sum(priority)
    return summary


def default_cpus(allowed, queues):
    """Use one worker per available CPU and queue, up to the calibrated 32."""
    selected = sorted(allowed)[:min(32, queues)]
    if not selected:
        raise ValueError("no eligible CPU/TX queue pairs")
    return selected


def tuple_digest(counts):
    return hashlib.sha256(json.dumps(counts, separators=(",", ":")).encode()).hexdigest()


def verbs_device(interface):
    device, = (NET / interface / "device/infiniband").iterdir()
    port = device / "ports/1/gid_attrs/ndevs/0"
    if port.read_text().strip() != interface:
        raise ValueError("unexpected verbs port")
    return device


def send_verbs(case):
    device = verbs_device(case["tx"])
    empw = case.get("verbs_empw", False)
    exe = Path(__file__).resolve().with_name("verbs_tx_empw" if empw else "verbs_tx")
    sizes = frame_mix(case["size"])
    profile = case.get("verbs_profile", "udp")
    frame = (",".join(f"{size}x{percent}" for size, percent in sizes)
             if profile in STREAM_PROFILES else str(sizes[0][0]))
    cmd = [str(exe), device.name, case["tx_mac"], case["rx_mac"], frame,
           str(case["verbs_flows"]), str(target_pps(case["rate"], case["size"])),
           str(case["seconds"])]
    if profile != "udp":
        cmd.append(profile)
    if case.get("verbs_tagged"):
        cmd.append("--tagged")
    if case.get("verbs_seed"):
        cmd.extend(["--seed", str(case["verbs_seed"])])
    if case.get("verbs_hot_percent"):
        cmd.extend(["--hot-percent", str(case["verbs_hot_percent"])])
    if case.get("verbs_session_packets"):
        cmd.extend(["--session-packets", str(case["verbs_session_packets"])])
    if case.get("verbs_windows"):
        cmd.extend(["--windows", case["verbs_windows"]])
    if case.get("verbs_tcp_options"):
        cmd.extend(["--tcp-options", case["verbs_tcp_options"]])
    cmd.extend(map(str, case["cpus"]))
    stats = ["ethtool", "-S", case["tx"]]
    before = counters(subprocess.check_output(stats, text=True))
    timeout = case["seconds"] + 20
    if case.get("duplex") or case.get("synchronized"):
        # The child inherits the SSH input stream. Only the controller can
        # release its barrier after both machines report readiness.
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True,
                              env={**os.environ, "RUSTIFLOW_TX_SYNC": "1"}) as proc:
            if proc.stdout.readline() != "ready\n":
                raise RuntimeError("sender failed to become ready")
            print("ready", flush=True)
            try:
                output, _ = proc.communicate(timeout=timeout + 40)
            except subprocess.TimeoutExpired:
                proc.kill()
                raise
            if proc.returncode:
                raise RuntimeError("duplex sender failed")
            print("done", flush=True)
            result = json.loads(output)
    else:
        result = json.loads(subprocess.check_output(cmd, timeout=timeout))
    time.sleep(.5)
    result["counters"] = delta(before, counters(subprocess.check_output(stats, text=True)))
    counts = result.pop("counts")
    directions = 1 if profile == "udp" else 2
    if len(counts) != directions * case["verbs_flows"] or sum(counts) != result["sent"]:
        raise ValueError("inconsistent verbs packet totals")
    result["counts_sha256"] = tuple_digest(counts)
    if profile in STREAM_PROFILES or case.get("verbs_tagged"):
        payloads = result.pop("payload_bytes")
        if profile == "udp" and any(n * (sizes[0][0] - 46) != b
                                    for n, b in zip(counts, payloads, strict=True)):
            raise ValueError("inconsistent UDP payload totals")
        if profile == "mixed-sessions":
            result.update(session_totals(counts, case.get("verbs_session_packets") or SESSION_PACKETS,
                                         case.get("verbs_tcp_options")))
        minimum = result["sent"] - result.get("control_ipv4", 0) - result.get("control_ipv6", 0)
        if (len(payloads) != len(counts) or sum(payloads) < minimum or
                (profile == "mixed-streams" and any(b < n for b, n in zip(payloads, counts)))):
            raise ValueError("inconsistent stream payload totals")
        result["payload_bytes"] = sum(payloads)
        result["payload_sha256"] = tuple_digest(payloads)
    result["generator_sha256"] = hashlib.sha256(exe.read_bytes()).hexdigest()
    return result


def send(case):
    if case.get("verbs_flows"):
        return send_verbs(case)
    tx = case["tx"]
    nic = NET / tx
    cpus = case["cpus"]
    if not PG.is_dir() or not all((PG / f"kpktgend_{cpu}").exists() for cpu in cpus):
        raise ValueError("load pktgen and select online CPUs")
    if len(cpus) > len(list((nic / "queues").glob("tx-*"))):
        raise ValueError("one TX queue required per worker")
    if any(re.search(r"^(Running|Stopped):[ \t]*\S+", p.read_text(), re.M)
           for p in PG.glob("kpktgend_*")):
        raise RuntimeError("pktgen is already in use")
    with ExitStack() as stack:
        devices = [configure_pktgen(case, cpu, i, stack, port_min=10000) for i, cpu in enumerate(cpus)]
        before = counters(subprocess.check_output(["ethtool", "-S", tx], text=True))
        ctrl = PG / "pgctrl"
        starter = subprocess.Popen(["sh", "-c", 'echo start > "$1"', "pktgen", str(ctrl)],
                                   start_new_session=True)
        try:
            starter.wait(timeout=case["seconds"])
            raise RuntimeError("pktgen stopped early")
        except subprocess.TimeoutExpired:
            pass
        finally:
            ctrl.write_text("stop\n")
            starter.wait(timeout=15)
        reports = {d.name: d.read_text() for d in devices}
        time.sleep(.5)
        after = counters(subprocess.check_output(["ethtool", "-S", tx], text=True))
    sent, errors, elapsed = worker_totals(reports)
    return dict(sent=sent, errors=errors, seconds=elapsed,
                counters=delta(before, after), reports=reports)


@contextmanager
def sender_lock(case, root=Path("/run")):
    """pktgen controls the entire namespace. Verbs owns one interface."""
    verbs = case.get("verbs_flows")
    interface = case["tx"]
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", interface):
        raise ValueError("invalid interface")
    with ExitStack() as stack:
        def acquire(name, mode):
            lock = stack.enter_context((root / name).open("a"))
            fcntl.flock(lock, mode | fcntl.LOCK_NB)

        acquire("rustiflow-pktgen.lock", fcntl.LOCK_SH if verbs else fcntl.LOCK_EX)
        if verbs:
            acquire(f"rustiflow-verbs-{interface}.lock", fcntl.LOCK_EX)
        yield


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check-isolation"]:
        print(json.dumps(check_isolation(sys.argv[2])))
    elif sys.argv[1:2] == ["--cpus"]:
        queues = len(list((NET / sys.argv[2] / "queues").glob("tx-*")))
        print(json.dumps(default_cpus(os.sched_getaffinity(0), queues)))
    elif sys.argv[1:2] == ["--send"]:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        signal.signal(signal.SIGHUP, lambda *_: sys.exit(129))
        case = json.loads(sys.argv[2])
        with sender_lock(case):
            print(json.dumps(send(case)))
    else:
        sys.exit("Use benchmark.py to run Tier 2 trials")

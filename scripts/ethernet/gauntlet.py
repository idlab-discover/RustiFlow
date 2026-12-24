#!/usr/bin/env python3
"""Tier 1 local pktgen worker and shared Ethernet trial helpers."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tarfile
import time

from metrics import LoadWindow, wait_usage

RATES = (1, 2.5, 5, 10, 20, 40, 100, 200, 400)
# Untagged frame bytes including FCS, and integer packet percentages.
SIZES = {
    "min": [(64, 100)],
    "256": [(256, 100)],
    "364": [(364, 100)],
    "mix-364": [(100, 50), (250, 20), (500, 10), (622, 10), (1518, 10)],
    "512": [(512, 100)],
    "mtu": [(1518, 100)],
    "jumbo": [(9018, 100)],
    "caida-a": [(85, 28), (255, 8), (741, 4), (1286, 14), (1490, 46)],
    "caida-b": [(81, 43), (248, 13), (753, 4), (1247, 8), (1503, 32)],
}
EXPORTS = {
    "baseline": [],
    "basic-csv": ["-f", "basic", "-o", "csv", "--header"],
    "full-csv": ["-f", "rustiflow", "-o", "csv", "--header"],
    "full-parquet": ["-f", "rustiflow", "-o", "parquet"],
    "early-parquet": ["-f", "rustiflow", "-o", "parquet", "--early-export", "2",
                      "--expiration-check-interval", "1"],
}
NET = Path("/sys/class/net")
PG = Path("/proc/net/pktgen")


def guarded(rules, device, destination, length):
    drop = dict(src="all", action="blackhole", dst=destination, dstlen=length)
    for candidate in rules:
        rank = candidate["priority"]
        if candidate != dict(drop, iif=device, priority=rank):
            continue
        # Equal priorities can precede this drop. Allow only local or equivalent drops.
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


def frame_mix(size):
    if size in SIZES:
        return SIZES[size]
    if re.fullmatch(r"[1-9][0-9]{1,3}", size) and 64 <= int(size) <= 9018:
        return [(int(size), 100)]
    raise ValueError(f"--size requires a profile or 64–9018 frame bytes, got {size!r}")


def wire_bytes(size):
    return sum((frame + 20) * weight / 100 for frame, weight in frame_mix(size))


def target_pps(rate, size):
    return round(rate * 1e9 / (8 * wire_bytes(size)))


def create_output(path):
    path.mkdir(parents=True, exist_ok=False)
    if os.geteuid() == 0 and "SUDO_UID" in os.environ:
        fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchown(fd, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
        finally:
            os.close(fd)


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def pg_set(node, command):
    node.write_text(command + "\n")
    if "Result: ERROR" in node.read_text():
        raise RuntimeError(f"{node} rejected {command}")


def configure_pktgen(case, cpu, queue, stack, *, port_min):
    thread = PG / f"kpktgend_{cpu}"
    dev = PG / f"{case['tx']}@{cpu}"
    pg_set(thread, f"add_device {dev.name}")
    stack.callback(pg_set, thread, "rem_device_all")
    mix = frame_mix(case["size"])
    size = ("pkt_size " + str(mix[0][0] - 4) if len(mix) == 1 else
            "imix_weights " + " ".join(f"{n-4},{weight}" for n, weight in mix))
    burst = case["burst"]
    # pktgen paces groups.
    groups = round(target_pps(case["rate"], case["size"]) / burst)
    pps = (groups + queue) // len(case["cpus"])
    # Bound TX even if the controller exits.
    count = pps * burst * (case["seconds"] + 2)
    for cmd in ("clone_skb 0", f"burst {burst}", size, f"count {count}", f"ratep {pps}",
                f"queue_map_min {queue}", f"queue_map_max {queue}", f"dst_mac {case['rx_mac']}",
                "src_min 198.18.0.1", "src_max 198.18.0.1", "dst_min 198.19.0.1",
                "dst_max 198.19.0.1", f"udp_dst_min {port_min}", "udp_dst_max 65535",
                "flag UDPDST_RND"):
        pg_set(dev, cmd)
    if case.get("pktgen_unshared"):
        pg_set(dev, "flag !SHARED")
    if case.get("pktgen_no_timestamp"):
        pg_set(dev, "flag NO_TIMESTAMP")
    return dev


def worker_totals(reports):
    sent = errors = 0
    starts, stops = [], []
    for report in reports.values():
        packets = re.findall(r"pkts-sofar: (\d+)\s+errors: (\d+)", report)
        window = re.findall(r"started: (\d+)us\s+stopped: (\d+)us", report)
        if len(packets) != 1 or len(window) != 1:
            raise RuntimeError("missing worker traffic")
        count, failed = map(int, packets[0])
        if not count:
            raise RuntimeError("missing worker traffic")
        sent += count
        errors += failed
        start, stop = map(int, window[0])
        starts.append(start)
        stops.append(stop)
    if not starts or min(stops) <= max(starts):
        raise RuntimeError("invalid pktgen window")
    elapsed = (max(stops) - min(starts)) / 1e6
    return sent, errors, elapsed


def snapshot(out, phase, names):
    for name in names:
        for label, cmd in [("link", ["ip", "-s", "-j", "link", "show", "dev", name]),
                           ("driver", ["ethtool", "-S", name])]:
            with (out / f"{phase}-{name}-{label}.txt").open("w") as f:
                subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT, check=True)


def finish_capture(proc, out):
    if proc.poll() is not None:
        raise RuntimeError("capture stopped prematurely, see capture.log")
    start = time.monotonic()
    proc.send_signal(signal.SIGINT)
    try:
        usage = wait_usage(proc, 120)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise RuntimeError("capture flush timed out")
    usage["capture_shutdown_s"] = time.monotonic() - start
    write_json(out / "capture-usage.json", usage)
    if proc.returncode:
        raise RuntimeError(f"capture exited with status {proc.returncode}, see capture.log")


def export_path(args):
    extension = "csv" if "csv" in EXPORTS[args.export] else "parquet"
    return args.out / f"flows.{extension}"


def rotation_size(value):
    mib = int(value)
    if not 0 < mib < 1 << 44:
        raise argparse.ArgumentTypeError("expected a positive MiB target fitting in u64 bytes")
    return mib


def member_path(base, index):
    return base.with_name(f"flows.{index:06d}{base.suffix}")


def series_paths(base):
    found = set(base.parent.glob("flows.*"))
    paths = [member_path(base, i + 1) for i in range(len(found))]
    if not paths or set(paths) != found:
        raise ValueError("missing, unexpected or unfinished export member")
    return paths


def open_member(path):
    file = open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK))
    info = os.fstat(file.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size == 0:
        file.close()
        raise ValueError(f"expected a nonempty regular export member: {path}")
    return file


def manifest_digest(members):
    return hashlib.sha256(json.dumps(members, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def export_manifest(base):
    members = []
    for path in series_paths(base):
        with open_member(path) as file:
            members.append(dict(name=path.name, bytes=os.fstat(file.fileno()).st_size,
                                sha256=hashlib.file_digest(file, "sha256").hexdigest()))
    return dict(export_members=members, export_bytes=sum(m["bytes"] for m in members),
                export_sha256=manifest_digest(members))


def stream_archive(trial, kind):
    if kind not in ("csv", "parquet") or not re.fullmatch(r"trial-[A-Za-z0-9_-]+", trial):
        raise ValueError("unexpected archive request")
    directory = Path(__file__).resolve().parent / trial
    if directory.is_symlink():
        raise ValueError("unexpected receiver directory link")
    paths = series_paths(directory / f"flows.{kind}")
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
        for path in paths:
            with open_member(path) as file:
                entry = tarfile.TarInfo(path.name)
                entry.size = os.fstat(file.fileno()).st_size
                archive.addfile(entry, file)


def capture_command(args):
    flags = EXPORTS[args.export]
    threads = ["--threads", str(args.verbs_queues)] if getattr(args, "verbs_queues", None) else []
    timeout = getattr(args, "active_timeout", None)
    expiry = ["--active-timeout", str(timeout)] if timeout is not None else []
    mib = getattr(args, "rotate_mib", None)
    rotation = ["--rotate-mib", str(mib)] if mib is not None else []
    return [args.binary, *threads, *expiry, *flags, *rotation, "--export-path", str(export_path(args)),
            "realtime", args.rx] + ([] if getattr(args, "send_to_peer", False) else ["--ingress-only"])


def start_capture(args, cleanup):
    if args.export == "baseline":
        return None
    log = args.out / "capture.log"
    stream = cleanup.enter_context(log.open("w"))
    proc = subprocess.Popen(capture_command(args), stdout=stream, stderr=subprocess.STDOUT,
                            env={**os.environ, "RUST_LOG": "info"}, start_new_session=True)
    cleanup.callback(finish_capture, proc, args.out)
    deadline = time.monotonic() + 30
    while "Waiting for Ctrl-C" not in log.read_text(errors="replace"):
        if proc.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError(f"capture failed to become ready, see {log}")
        time.sleep(0.05)
    return proc


TC_COUNTERS = r"matched_packets=(\d+), submitted_events=(\d+), dropped_packets=(\d+)"


def tc_segments(log, counters, hooks):
    if "TC segments " not in log:
        return {}
    labels = {f"{hook}-ipv{version}" for hook in hooks for version in (4, 6)}
    matched = re.findall(r"eBPF counters (\S+): " + TC_COUNTERS + "$", log, re.M)
    segments = re.findall(r"TC segments (\S+) grouped_skbs=(\d+) extra_segments=(\d+)$", log, re.M)
    if (len(matched) != len(counters) or len(matched) != len(labels)
            or {k for k, *_ in matched} != labels or len(segments) != len(labels)
            or log.count("TC segments ") != len(labels) or {k for k, _, _ in segments} != labels):
        raise RuntimeError("expected one TC counter and segment report per hook and family")
    events = {}
    for label, total, submitted, dropped in matched:
        if int(total) != int(submitted) + int(dropped):
            raise RuntimeError(f"inconsistent eBPF counters for {label}")
        events[label] = int(total)
    grouped = extra = 0
    for label, count, additional in segments:
        n, m = int(count), int(additional)
        if n > events[label] or n > m or (n == 0) != (m == 0):
            raise RuntimeError(f"inconsistent TC segment counts for {label}")
        grouped += n
        extra += m
    return dict(grouped_skbs=grouped, extra_segments=extra)


def capture_summary(args):
    if args.export == "baseline":
        return {}
    log = (args.out / "capture.log").read_text(errors="replace")
    counters = re.findall(TC_COUNTERS, log)
    base = export_path(args)
    export = (export_manifest(base) if getattr(args, "rotate_mib", None)
              else dict(export_bytes=base.stat().st_size))
    verbs = re.search(r"Verbs received_frames=(\d+), processed_packets=(\d+), port_buffer_misses=(\d+)", log)
    if "Total dropped packets:" not in log or not (counters or verbs) or not export["export_bytes"]:
        raise RuntimeError("missing final capture counters or export")
    totals = dict(zip(("matched", "submitted", "ring_dropped"),
                      map(sum, zip(*(map(int, row) for row in counters)))))
    if verbs:
        totals = dict(received_frames=int(verbs[1]), processed_packets=int(verbs[2]),
                      port_buffer_misses=int(verbs[3]))
    else:
        hooks = ("ingress", "egress") if getattr(args, "send_to_peer", False) else ("ingress",)
        totals.update(tc_segments(log, counters, hooks))
    return {**totals, **export,
            **json.loads((args.out / "capture-usage.json").read_text())}


def run(args):
    tx, rx = args.tx, args.rx
    if tx == rx or any(name not in os.listdir(NET) for name in (tx, rx)):
        raise ValueError("select two distinct host Ethernet interfaces")
    isolation = {}
    for name in (tx, rx):
        isolation[name] = check_isolation(name)
        nic = NET / name
        if (nic / "type").read_text().strip() != "1" or (nic / "carrier").read_text().strip() != "1":
            raise ValueError(f"{name} needs an active Ethernet link")
        if int((nic / "speed").read_text()) < args.rate * 1000:
            raise ValueError(f"{name} negotiated below requested rate")
    cpus = [int(cpu) for cpu in args.cpus.split(",")]
    if len(set(cpus)) != len(cpus) or any(not (PG / f"kpktgend_{c}").exists() for c in cpus):
        raise ValueError("select distinct online pktgen CPUs (load pktgen first)")
    queues = sorted((NET / tx / "queues").glob("tx-*"))
    if len(queues) < len(cpus):
        raise ValueError("select at most one worker per TX queue")
    if any(re.search(r"^(Running|Stopped):[^\S\n]*\S+", line)
           for thread in PG.glob("kpktgend_*") for line in thread.read_text().splitlines()):
        raise ValueError("pktgen already has devices configured in this namespace")

    out = args.out
    create_output(out)
    pps = target_pps(args.rate, args.size)
    mac = (NET / rx / "address").read_text().strip()
    capture = capture_command(args)
    write_json(out / "case.json", {**vars(args), "out": str(out), "target_pps": pps,
               "isolation": isolation, "frame_bytes_percent": SIZES[args.size],
               "rx_mac": mac, "kernel": os.uname().release,
               "capture": capture if args.export != "baseline" else [],
               "environment": {k: v for k, v in os.environ.items() if k.startswith("RUSTIFLOW_")}})
    for name in (tx, rx):
        with (out / f"{name}-config.txt").open("w") as f:
            for opt in ([], ["-i"], ["-k"], ["-l"]):
                subprocess.run(["ethtool", *opt, name], stdout=f, stderr=subprocess.STDOUT)

    case = dict(tx=tx, size=args.size, rate=args.rate, cpus=cpus, rx_mac=mac,
                seconds=args.seconds, burst=1)
    with ExitStack() as cleanup:
        devices = [configure_pktgen(case, cpu, i, cleanup, port_min=1024)
                   for i, cpu in enumerate(cpus)]
        proc = start_capture(args, cleanup)
        snapshot(out, "before", (tx, rx))
        ctrl = PG / "pgctrl"
        window = LoadWindow(proc)
        starter = subprocess.Popen(["sh", "-c", 'echo start > "$1"', "pktgen", str(ctrl)],
                                   start_new_session=True)
        try:
            deadline = time.monotonic() + args.seconds
            while time.monotonic() < deadline:
                if starter.poll() is not None or (proc and proc.poll() is not None):
                    raise RuntimeError("pktgen or capture stopped during the trial")
                time.sleep(0.1)
        finally:
            ctrl.write_text("stop\n")
            starter.wait(timeout=15)
        load_metrics = window.finish()
        time.sleep(1)
        snapshot(out, "after", (tx, rx))
        reports = {dev.name: dev.read_text() for dev in devices}
        for name, report in reports.items():
            (out / f"{name}.txt").write_text(report)
    sent, errors, elapsed = worker_totals(reports)

    def delta(name, direction):
        def counter(phase):
            path = out / f"{phase}-{name}-link.txt"
            link = json.loads(path.read_text())[0]
            return (link.get("stats64") or link["stats"])[direction]["packets"]
        return counter("after") - counter("before")

    rx_packets = delta(rx, "rx")
    summary = {"pktgen_packets": sent, "pktgen_errors": errors,
               "offered_fraction_of_target": sent / elapsed / pps, "tx_netdev_packets": delta(tx, "tx"),
               "rx_netdev_packets": rx_packets, "generator_seconds": elapsed,
               "pktgen_pps": sent / elapsed, "target_pps": pps,
               "estimated_offered_wire_gbps": sent / elapsed * wire_bytes(args.size) * 8 / 1e9}
    summary.update(load_metrics)
    summary.update(capture_summary(args))
    write_json(out / "summary.json", summary)
    print(json.dumps(summary))
    if not rx_packets or (proc and not summary["matched"]):
        raise RuntimeError("no peer traffic observed, check cable, PF steering and counters")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    trial = sub.add_parser("run", help="exercise one dedicated directly cabled pair")
    for name in ("tx", "rx", "cpus"):
        trial.add_argument("--" + name, required=True)
    trial.add_argument("--out", required=True, type=Path)
    trial.add_argument("--rate", type=float, required=True, choices=RATES)
    trial.add_argument("--size", required=True, choices=SIZES)
    trial.add_argument("--export", required=True, choices=EXPORTS)
    trial.add_argument("--rotate-mib", type=rotation_size, help="soft size target for numbered files")
    trial.add_argument("--binary", default="target/release/rustiflow")
    trial.add_argument("--seconds", type=int, default=15)
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("--seconds must be positive")
    if args.rotate_mib and args.export == "baseline":
        parser.error("--rotate-mib requires capture output")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    import fcntl
    with open("/run/rustiflow-pktgen.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run(args)


if __name__ == "__main__":
    main()

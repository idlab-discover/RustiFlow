#!/usr/bin/env python3
"""Measure split-host Ethernet delivery on an isolated, directly cabled link."""
from contextlib import ExitStack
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

from gauntlet import NET, PG, SIZES, configure_pktgen, target_pps, wire_bytes, worker_totals


def counters(raw):
    return {name: int(value) for name, value in
            re.findall(r"^\s*(\w+): (\d+)$", raw, re.M)
            if name.endswith("_phy") or re.fullmatch(r"rx_prio\d+_(?:buf|cong)_discard", name)
            or name in ("rx_packets", "tx_packets", "rx_out_of_buffer", "rx_steer_missed_packets")}


def delta(before, after):
    result = {k: after[k] - v for k, v in before.items()}
    decreased = [key for key, value in result.items() if value < 0]
    if decreased:
        raise ValueError(f"counter reset or wrap during trial ({', '.join(decreased)})")
    return result


def port_sample(interface, start):
    before = time.monotonic()
    stats = counters(subprocess.check_output(["ethtool", "-S", interface], text=True, timeout=5))
    after = time.monotonic()
    return dict(seconds=(before + after) / 2 - start, probe_s=after - before,
                packets=stats["rx_packets_phy"], bytes=stats["rx_bytes_phy"],
                pauses=stats["tx_pause_ctrl_phy"], discards=stats["rx_discards_phy"])


def wire_intervals(samples):
    intervals = []
    for left, right in zip(samples, samples[1:]):
        period = right["seconds"] - left["seconds"]
        changes = delta({key: left[key] for key in ("packets", "bytes", "pauses", "discards")}, right)
        wire = changes["bytes"] + 20 * changes["packets"]
        intervals.append(dict(end_s=right["seconds"], period_s=period, probe_s=right["probe_s"],
                              gbps=wire * 8e-9 / period, mpps=changes["packets"] / period / 1e6,
                              **changes))
    return intervals


def check_histogram(size, rx):
    """Match mlx5 physical size buckets, coalescing bins shared by two IMIX sizes."""
    bins = {64: "64", 127: "65_to_127", 255: "128_to_255", 511: "256_to_511",
            1023: "512_to_1023", 1518: "1024_to_1518", 2047: "1519_to_2047",
            4095: "2048_to_4095", 8191: "4096_to_8191", 10239: "8192_to_10239"}
    expected = {}
    for frame, share in SIZES[size]:
        bucket = next(label for upper, label in bins.items() if frame <= upper)
        key = f"rx_{bucket}_bytes_phy"
        expected[key] = expected.get(key, 0) + share
    count = rx["rx_packets_phy"]
    return count > 0 and all(abs(rx[key] * 100 / count - share) <= .5
                             for key, share in expected.items())


def assess(case, tx, rx):
    elapsed = tx["seconds"]
    sent = tx["sent"]
    port = tx["counters"]
    received = rx["rx_packets_phy"]
    transmitted = port["tx_packets_phy"]
    gbps = (rx["rx_bytes_phy"] + 20 * received) * 8e-9 / elapsed
    mpps = received / elapsed / 1e6
    issues = []
    if not check_histogram(case["size"], rx):
        issues.append("frame histogram")
    source = "verbs" if case.get("verbs_flows") else "pktgen"
    if tx["errors"]:
        issues.append(f"{source} errors")
    if abs(transmitted - sent) > .001 * sent:
        issues.append(f"{source} to TX gap")
    if abs(received - transmitted) > .001 * transmitted:
        issues.append("TX to RX gap")
    if abs(gbps / case["rate"] - 1) > .01:
        issues.append("wire rate")
    if abs(mpps * 1e6 / target_pps(case["rate"], case["size"]) - 1) > .01:
        issues.append("packet rate")
    if received and abs((rx["rx_bytes_phy"] / received + 20) / wire_bytes(case["size"]) - 1) > .01:
        issues.append("mean frame size")
    summary = dict(gbps=gbps, mpps=mpps, issues=issues, host_gap=received - rx["rx_packets"],
                   buffer_misses=rx["rx_out_of_buffer"], qualified=not issues)
    priority = [value for key, value in rx.items()
                if re.fullmatch(r"rx_prio\d+_(?:buf|cong)_discard", key)]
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


def send_verbs(case):
    nic = NET / case["tx"]
    device, = (nic / "device/infiniband").iterdir()
    port = device / "ports/1/gid_attrs/ndevs/0"
    if port.read_text().strip() != case["tx"]:
        raise ValueError("unexpected verbs port")
    exe = Path(__file__).resolve().with_name("verbs_tx")
    sizes = SIZES[case["size"]]
    profile = case.get("verbs_profile", "udp")
    frame = (",".join(f"{size}x{percent}" for size, percent in sizes)
             if profile == "mixed-streams" else str(sizes[0][0]))
    cmd = [str(exe), device.name, case["tx_mac"], case["rx_mac"], frame,
           str(case["verbs_flows"]), str(target_pps(case["rate"], case["size"])),
           str(case["seconds"])]
    if profile != "udp":
        cmd.append(profile)
    cmd.extend(map(str, case["cpus"]))
    stats = ["ethtool", "-S", case["tx"]]
    before = counters(subprocess.check_output(stats, text=True))
    timeout = case["seconds"] + 20
    if case.get("duplex"):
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
    if profile == "mixed-streams":
        payloads = result.pop("payload_bytes")
        if len(payloads) != len(counts) or any(b < n for b, n in zip(payloads, counts)):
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


if __name__ == "__main__":
    if sys.argv[1:2] == ["--cpus"]:
        queues = len(list((NET / sys.argv[2] / "queues").glob("tx-*")))
        print(json.dumps(default_cpus(os.sched_getaffinity(0), queues)))
    elif sys.argv[1:2] == ["--send"]:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        signal.signal(signal.SIGHUP, lambda *_: sys.exit(129))
        with open("/run/rustiflow-pktgen.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(json.dumps(send(json.loads(sys.argv[2]))))
    else:
        sys.exit("Use benchmark.py to run Tier 2 trials")

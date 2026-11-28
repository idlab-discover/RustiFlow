"""Fixed-frame Ethernet trials from an unprivileged peer to local RustiFlow ingress."""
import argparse
from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import shlex
import signal
import sys
import socket
import subprocess
import time

from gauntlet import (EXPORTS, NET, RATES, SIZES, capture_command, capture_summary, create_output,
                      snapshot, start_capture, target_pps, wire_bytes, write_json)
from metrics import LoadWindow


def ssh_command(peer, command):
    # ssh uses a remote shell even when subprocess receives an argv list.
    ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "--", peer, shlex.join(command)]
    if os.environ.get("SUDO_USER") and os.getuid() == 0:
        ssh = ["sudo", "-n", "-u", os.environ["SUDO_USER"], "--", *ssh]
    return ssh


def run(args):
    out = args.out
    create_output(out)
    rx = args.rx
    host = str(ipaddress.IPv4Address(args.local_ip))
    peer = str(ipaddress.IPv4Address(args.peer_ip))
    addr = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show", "dev", rx]))[0]
    if host not in [a["local"] for a in addr["addr_info"]]:
        raise ValueError("local IPv4 address must belong to RX")
    if int((NET / rx / "speed").read_text()) < args.rate * 1000:
        raise ValueError("requested load exceeds local link speed")
    route = json.loads(subprocess.check_output(ssh_command(args.peer, ["ip", "-j", "-4", "route",
                                        "get", host, "from", peer])))[0]
    if "gateway" in route or route["dev"] == "lo":
        raise ValueError("peer must have a directly connected Ethernet route")
    speed = int(subprocess.check_output(ssh_command(args.peer, ["cat", f"/sys/class/net/{route['dev']}/speed"])))
    if speed < args.rate * 1000:
        raise ValueError("requested load exceeds peer link speed")
    with socket.socket() as sock:
        sock.bind((host, args.port))
        port = str(sock.getsockname()[1])
    frame = SIZES[args.size][0][0]
    payload = frame - 46  # FCS + Ethernet + IPv4 + UDP
    rate = round(args.rate * 1e9 * payload / wire_bytes(args.size) / args.streams)
    client = ["iperf3", "-4", "-u", "-c", host, "-B", peer, "-p", port, "-l", str(payload),
              "-P", str(args.streams), "-b", str(rate), "-t", str(args.seconds), "--pacing-timer", "100", "-J"]
    if args.send_to_peer:
        client.append("--reverse")
        (out / "peer").mkdir()
    manifest = {**vars(args), "out": str(out), "route": route, "peer_mbps": speed, "client": client,
                "capture": capture_command(args) if args.export != "baseline" else [],
                "local_kernel": os.uname().release}
    write_json(out / "case.json", manifest)
    def record(phase):
        snapshot(out, phase, [rx])
        if args.send_to_peer:
            for label, cmd in (("link", ["ip", "-j", "-s", "link", "show", "dev", route["dev"]]),
                               ("driver", ["ethtool", "-S", route["dev"]])):
                with (out / "peer" / f"{phase}-{route['dev']}-{label}.txt").open("w") as f:
                    subprocess.run(ssh_command(args.peer, cmd), stdout=f, check=True, timeout=10)

    with ExitStack() as stack:
        proc = start_capture(args, stack)
        stream = stack.enter_context((out / "server.json").open("w"))
        with subprocess.Popen(["iperf3", "-s", "-1", "-B", host, "-p", port, "-J"],
                              stdout=stream, stderr=subprocess.STDOUT) as server:
            try:
                deadline = time.monotonic() + 5
                while not subprocess.check_output(["ss", "-Hln", "sport", "=", port]):
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("iperf3 receiver failed to listen")
                    time.sleep(0.05)
                record("before")
                window = LoadWindow(proc)
                with (out / "client.json").open("w") as f:
                    subprocess.run(ssh_command(args.peer, client), stdout=f, check=True,
                                   timeout=args.seconds + 20)
                usage = window.finish()
                server.wait(timeout=5)
                record("after")
            finally:
                if server.poll() is None:
                    server.kill()
    end = json.loads((out / "client.json").read_text())["end"]
    sent, received = end["sum_sent"], end["sum_received"]
    pps = sent["packets"] / sent["seconds"]
    goal = target_pps(args.rate, args.size)
    drops = received["lost_packets"]
    summary = {**usage, **capture_summary(args), "target_pps": goal,
               "sent_packets": sent["packets"], "received_udp_packets": received["packets"] - drops,
               "udp_lost_packets": drops, "actual_pps": pps, "offered_fraction_of_target": pps / goal,
               "estimated_offered_wire_gbps": pps * wire_bytes(args.size) * 8 / 1e9,
               "sender_cpu_pct": end["cpu_utilization_percent"]["remote_total" if args.send_to_peer else "host_total"],
               "sink_cpu_pct": end["cpu_utilization_percent"]["host_total" if args.send_to_peer else "remote_total"]}
    summary["received_payload_gbps"] = received["bits_per_second"] / 1e9

    def rx_counter(phase):
        path = (out / "peer" / f"{phase}-{route['dev']}-link.txt" if args.send_to_peer
                else out / f"{phase}-{rx}-link.txt")
        link = json.loads(path.read_text())[0]
        return (link.get("stats64") or link["stats"])["rx"]
    before, after = rx_counter("before"), rx_counter("after")
    for key in ("packets", "dropped", "errors"):
        summary[f"rx_netdev_{key}"] = after[key] - before[key]
    write_json(out / "summary.json", summary)
    if summary["received_udp_packets"] <= 0 or (proc and not summary["matched"]):
        raise RuntimeError("missing peer traffic or capture events")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("rx", "local-ip", "peer-ip", "peer"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--send-to-peer", action="store_true")
    p.add_argument("--streams", type=int, default=1)
    p.add_argument("--port", type=int, default=0)
    p.add_argument("--size", choices=[k for k, v in SIZES.items() if len(v) == 1], required=True)
    p.add_argument("--export", choices=EXPORTS, required=True)
    p.add_argument("--rate", choices=RATES, type=float, required=True)
    p.add_argument("--seconds", type=int, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--binary", required=True)
    args = p.parse_args()
    if args.seconds <= 0 or args.streams <= 0:
        p.error("duration and stream count must be positive")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    run(args)

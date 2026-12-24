#!/usr/bin/env python3
"""Compare pcap, TC and verbs on an isolated, directly connected test link."""
import argparse
import ipaddress
import struct
import subprocess
import sys
import time
from pathlib import Path
from struct import pack

TRACE_EPOCH = 1797510000
# TC can observe opposite directions on different NAPI queues. Leave
# enough time for each low-rate packet to reach the hook before its reply.
SPACING_US = 20_000
SEND = """
import socket, sys, time
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
    sock.bind((sys.argv[1], 0))
    for raw in sys.argv[3:]:
        data = bytes.fromhex(raw)
        if sock.send(data) != len(data):
            raise RuntimeError("incomplete frame")
        time.sleep(int(sys.argv[2]) / 1e6)
"""


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(v for v, in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def warmup_frame(tx_mac, rx_mac):
    """Match the UDP generator's IP pair without using a measured port."""
    ethernet = bytes.fromhex((rx_mac + tx_mac).replace(":", ""))
    ip = pack("!BBHHHBBHII", 69, 0, 46, 0, 0, 64, 17, 0, 0xc6120001, 0xc6130001)
    ip = ip[:10] + pack("!H", checksum(ip)) + ip[12:]
    data = pack("!HHHH", 10, 9001, 26, 0) + b"RustiFlow_warmup_1"
    check = checksum(ip[12:] + pack("!BBH", 0, 17, len(data)) + data) or 65535
    return ethernet + pack("!H", 0x0800) + ip + data[:6] + pack("!H", check) + data[8:]


def transport(version, proto, index, reverse):
    src, dst = (443, 30001) if reverse else (30001, 443)
    payload = b"RustiFlow-12345678"
    if proto == 17:
        return pack("!HHHH", src, dst, 8 + len(payload), 0) + payload, 6
    if proto == 6:
        # Handshake, data and a duplicate segment, then a reset.
        flags = [2, 18, 16, 24, 24, 20][index]
        seq = [10, 20, 11, 11, 11, 21][index]
        ack = [0, 11, 21, 21, 21, 11 + len(payload)][index]
        header = pack("!HHIIBBHHH", src, dst, seq, ack, 80, flags, 1024 + index, 0, 0)
        return header + (payload if index in (3, 4) else b""), 16
    kind = ([8, 0] if version == 4 else [128, 129])[index]
    return pack("!BBHHH", kind, 0, 0, 123, 1) + payload, 2


def frames(tx_mac, rx_mac):
    # Both L3 directions arrive on the same RX port and use its unicast MAC.
    ethernet = bytes.fromhex((rx_mac + tx_mac).replace(":", ""))
    for version in (4, 6):
        prefix = "198.18.25." if version == 4 else "2001:db8:18::"
        a, b = [ipaddress.ip_address(prefix + suffix).packed for suffix in ("1", "2")]
        for proto in (17, 6, 1 if version == 4 else 58):
            directions = [False, True, False, False, False, True] if proto == 6 else [False, True]
            for i, reverse in enumerate(directions):
                src, dst = (b, a) if reverse else (a, b)
                body, offset = transport(version, proto, i, reverse)
                pseudo = src + dst + pack("!BBH", 0, proto, len(body))
                if version == 6:
                    pseudo = src + dst + pack("!I3xB", len(body), proto)
                check = checksum(body if proto == 1 else pseudo + body)
                body = body[:offset] + pack("!H", check) + body[offset + 2:]
                if version == 4:
                    ip = pack("!BBHHHBBH", 69, 0, 20 + len(body), i, 0, 64, proto, 0) + src + dst
                    ip = ip[:10] + pack("!H", checksum(ip)) + ip[12:]
                else:
                    ip = pack("!IHBB", 6 << 28, len(body), proto, 64) + src + dst
                ethertype = pack("!H", 0x0800 if version == 4 else 0x86dd)
                yield (ethernet + ethertype + ip + body).ljust(60, b"\0")


def write_trace(path, packets):
    with path.open("xb") as stream:
        stream.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(packets):
            stream.write(pack("<IIII", TRACE_EPOCH, index * SPACING_US, len(packet), len(packet)))
            stream.write(packet)


def check_export(path, *, offline):
    from benchmark import csv_rows

    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    from scripts.verification.ingress import check_rows

    check_rows(csv_rows(path, True), start_us=TRACE_EPOCH * 1_000_000,
               spacing_us=SPACING_US, offline=offline)


def verify(options, out, offline):
    from benchmark import capture, prepare, query, write_json

    case = prepare(options)
    out.mkdir(parents=True, exist_ok=False)
    packets = list(frames(case["tx_mac"], case["rx_mac"]))
    trace, csv_path = out / "fixture.pcap", out / "pcap.csv"
    write_trace(trace, packets)
    subprocess.run([offline, "-f", "rustiflow", "-o", "csv", "--header", "--export-path",
                    csv_path, "pcap", trace], check=True)
    check_export(csv_path, offline=True)
    for mode, queues in [("tc", None), ("verbs", case["verbs_queues"])]:
        if prepare(options) != case:
            raise RuntimeError("link, isolation or CPU selection changed before fixture")
        with capture(dict(case, verbs_queues=queues)) as metrics:
            query(case["sender"], "sudo", "-n", "python3", "-c", SEND, case["tx"],
                  str(SPACING_US), *[p.hex() for p in packets])
            time.sleep(.5)
        write_json(out / f"{mode}.json", metrics)
        path = out / f"{mode}.csv"
        path.write_text(query(case["receiver"], "sudo", "-n", "cat",
                              metrics["remote_dir"] + "/flows.csv"))
        check_export(path, offline=False)
        print(f"{mode} matched all 203 fields for six flows with consistent live timing")


def main():
    from benchmark import parse_args

    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("sender", "receiver", "tx", "rx", "workdir", "out"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--binary", default="rustiflow")
    parser.add_argument("--offline", default="target/release/rustiflow")
    parser.add_argument("--verbs-queues", default="16")
    args = parser.parse_args()
    # Reuse interface, link and executable checks. No traffic generator is needed.
    options = ["--rate", "1", "--cpus", "0", "--latency"]
    for key, value in vars(args).items():
        if key != "offline":
            options.extend(["--" + key.replace("_", "-"), value])
    verify(parse_args(options), Path(args.out), args.offline)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Write a deterministic Ethernet pcap containing bidirectional UDP flows."""

import argparse
import random
import socket
import struct


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def ip_headers(ipv6, source, destination, protocol, length):
    if ipv6:
        ip = struct.pack("!IHBB", 6 << 28, length, protocol, 64) + source + destination
        pseudo = source + destination + struct.pack("!I3xB", length, protocol)
    else:
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + length, 0, 0, 64, protocol, 0)
        ip += source + destination
        ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
        pseudo = source + destination + struct.pack("!BBH", 0, protocol, length)
    return ip, pseudo


def packet(flow, reverse, frame_bytes=None, *, tcp=False, ack_only=False, payload_rng=None):
    # Keep both ports in range. Large veth trials use another address pair
    # for each group beyond the original 90,000-flow pcap fixture.
    group, flow = divmod(flow, 90_000)
    ipv6 = flow % 2
    macs = (bytes.fromhex("020000000001"), bytes.fromhex("020000000002"))
    source_mac, destination_mac = macs[::-1] if reverse else macs
    if ipv6:
        addresses = (f"fd42:{0x641 + group:x}::1", f"fd42:{0x641 + group:x}::2")
        family, ethertype = socket.AF_INET6, 0x86DD
    else:
        addresses = (f"198.18.{241 + group}.1", f"198.18.{241 + group}.2")
        family, ethertype = socket.AF_INET, 0x0800
    source, destination = (
        socket.inet_pton(family, address)
        for address in (addresses[::-1] if reverse else addresses)
    )
    ports = (10000 + flow // 2, 20000 + flow // 2)
    if reverse:
        ports = ports[::-1]
    protocol = socket.IPPROTO_TCP if tcp else socket.IPPROTO_UDP
    header_len = 20 if tcp else 8
    if ack_only:
        # A pure ACK acknowledges the full-sized forward segment.
        assert tcp and reverse and frame_bytes is not None
        payload = b""
    elif frame_bytes is None:
        payload = bytes(24 if flow % 4 < 2 else 448)
    else:
        payload = bytes(frame_bytes - (54 if ipv6 else 34) - header_len)
    if payload_rng is not None:
        payload = payload_rng.randbytes(len(payload))
    length = header_len + len(payload)
    ip, pseudo = ip_headers(ipv6, source, destination, protocol, length)
    # The pseudo-header includes the full segment length. Avoid summing
    # thousands of zero words per jumbo frame in the live test generator.
    checksum_payload = payload if payload_rng is not None else b""
    if tcp:
        # The reply acknowledges the forward segment in this pass.
        acknowledged = frame_bytes - 14 - len(ip) - header_len if ack_only else len(payload)
        ack = 1 + acknowledged if reverse else 1
        flags = 0x5010 if ack_only else 0x5018
        segment = struct.pack("!HHIIHHHH", *ports, 1, ack, flags, 65535, 0, 0)
        check = checksum(pseudo + segment + checksum_payload)
        segment = segment[:16] + struct.pack("!H", check) + segment[18:]
    else:
        segment = struct.pack("!4H", *ports, length, 0)
        check = checksum(pseudo + segment + checksum_payload) or 65535
        segment = segment[:6] + struct.pack("!H", check)
    return destination_mac + source_mac + struct.pack("!H", ethertype) + ip + segment + payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output")
    parser.add_argument("--packets", type=int, default=2_000_000)
    parser.add_argument("--flows", type=int, default=10_000)
    parser.add_argument("--payload-seed", type=int,
                        help="generate repeatable random payloads for storage benchmarks")
    args = parser.parse_args()
    if args.packets < 1 or not 1 <= args.flows <= 90_000:
        parser.error("requires positive packets and 1 to 90000 flows")
    rng = random.Random(args.payload_seed) if args.payload_seed is not None else None
    frames = [
        [packet(flow, reverse, payload_rng=rng) for flow in range(args.flows)]
        for reverse in (False, True)
    ]
    with open(args.output, "wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index in range(args.packets):
            round_number, flow = divmod(index, args.flows)
            frame = frames[round_number % 2][flow]
            seconds, micros = divmod(index, 1_000_000)
            out.write(struct.pack("<4I", 1_700_000_000 + seconds, micros, len(frame), len(frame)))
            out.write(frame)


if __name__ == "__main__":
    main()

"""Generate variable-size synthetic veth frames from CAIDA size histograms."""

from collections import Counter, defaultdict
from itertools import accumulate
import random
import struct

from generate_pcap import checksum, ip_headers

PASSES = 8
# Ethernet, IPv6 and up to 32 bytes of TCP. Keep the two directional
# sequence increments alongside each seed for later cycles, in host order.
HEADER = struct.Struct("=86sHII")
MACS = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")


def histograms(paths):
    counts = defaultdict(Counter)
    for path in paths:
        columns = {}
        rows = 0
        with path.open() as stats:
            for line in stats:
                fields = line.removeprefix(";").split()
                if fields[:2] == ["SIZE", "=IPv4="] and "TCP" in fields:
                    v6 = fields.index("=IPv6=")
                    end_v6 = fields.index("=IPv6t=") if "=IPv6t=" in fields else len(fields)
                    for ipv6, start, end in [(False, 1, v6), (True, v6, end_v6)]:
                        icmp = ("ICMP6", 58) if ipv6 else ("ICMP", 1)
                        for label, number in [("TCP", 6), ("UDP", 17), icmp]:
                            columns[ipv6, number] = fields.index(label, start, end)
                elif fields and fields[0].isdigit() and not line.startswith(";"):
                    if not columns or len(fields) <= max(columns.values()):
                        raise ValueError(f"missing CAIDA size columns in {path}")
                    rows += 1
                    for key, index in columns.items():
                        n = int(fields[index])
                        if n < 0:
                            raise ValueError(f"negative frequency in {path}")
                        if n:
                            counts[key][int(fields[0])] += n
        if not rows:
            raise ValueError(f"missing CAIDA size rows in {path}")
    if not counts:
        raise ValueError("no TCP, UDP or ICMP sizes")
    return counts


def flow_frames(flow, ipv6, protocol, sizes, totals):
    if ipv6:
        addresses = (struct.pack("!QQ", 0x20010db800000000, flow + 1),
                     struct.pack("!QQ", 0x20010db800010000, flow % 256 + 1))
    else:
        addresses = (struct.pack("!I", 0x0a000001 + flow), struct.pack("!I", 0x0b000001 + flow % 256))
    ports = (32768 + flow % 32768, 443 if flow % 4 else 53)
    seq = [1, 1]
    frames = []
    for index, size in enumerate(sizes):
        side = index % 2
        src, dst = addresses[side], addresses[1 - side]
        eth = MACS[1 - side] + MACS[side] + struct.pack("!H", 0x86dd if ipv6 else 0x800)
        offset = 14 + (40 if ipv6 else 20)
        header = 8
        if protocol == 6:
            header = 32 if size >= offset + 32 else 20
        size = max(60, offset + header, min(size, 2048))
        payload = size - offset - header
        if protocol == 6 and payload <= 12:
            payload = 0  # Pure ACK. Keep the short frame's padding outside the IP datagram.
        length = header + payload
        ip, pseudo = ip_headers(ipv6, src, dst, protocol, length)
        pair = ports[side], ports[1 - side]
        if protocol == 6:
            flags = (header // 4 << 12) | (0x18 if payload else 0x10)
            window = (65535, 8192, 3028)[(flow + (index // 2 if flow % 3 == 0 else side)) % 3]
            tcp = struct.pack("!HHIIHHHH", *pair, seq[side], seq[1 - side], flags, window, 0, 0)
            tcp += b"\x01" * (header - 20)
            segment = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
            seq[side] += payload
            totals["psh"] += payload > 0
            totals["window"] += window
            totals["tcp"] += 1
        elif protocol == 17:
            udp = struct.pack("!4H", *pair, length, 0)
            segment = udp[:6] + struct.pack("!H", checksum(pseudo + udp) or 65535)
            totals["udp"] += 1
        else:
            kind = 128 + side if ipv6 else (8, 0)[side]
            icmp = struct.pack("!BBHHH", kind, 0, 0, flow % 65536, index // 2)
            check = checksum((pseudo if ipv6 else b"") + icmp)
            segment = icmp[:2] + struct.pack("!H", check) + icmp[4:]
            totals["icmp"] += 1
        frames.append((eth + ip + segment, size))
        totals["ipv6" if ipv6 else "ipv4"] += 1
        totals["bytes"] += size
        totals["ip_bytes"] += len(ip) + length
        totals["payload"] += payload
        totals["small"] += size <= 128
        totals["large"] += 1400 <= size <= 1536
    for i, (frame, length) in enumerate(frames):
        yield HEADER.pack(frame, length, seq[i % 2] - 1, seq[1 - i % 2] - 1)


def write_frames(path, inputs, flows, passes):
    rng = random.Random(58291)
    counts = histograms(inputs)
    # One family and protocol per flow. Sample sizes conditional on both.
    choices = rng.choices(list(counts), [h.total() for h in counts.values()], k=flows)
    tables = {key: (list(h), list(accumulate(h.values()))) for key, h in counts.items()}
    blocks = [bytearray() for _ in range(2 * PASSES)]
    totals = Counter()
    for flow, key in enumerate(choices):
        lengths, weights = tables[key]
        sizes = rng.choices(lengths, cum_weights=weights, k=2 * PASSES)
        for block, seed in zip(blocks, flow_frames(flow, *key, sizes, totals), strict=True):
            block.extend(seed)
    with path.open("xb") as out:
        out.writelines(blocks)
    print(f"One {PASSES}-pass cycle of {flows} keys, {dict(totals)}")
    return Counter({k: n * (passes // PASSES) for k, n in totals.items()})


def check_totals(rows, totals):
    values = rows.aggregate(
        "sum(payload_len_total), sum(total_ack_flag_count), sum(total_psh_flag_count), "
        "sum(window_size_total), sum(flow_retransmission_count), "
        "sum(case when protocol=6 then packet_count else 0 end), "
        "sum(case when protocol=17 then packet_count else 0 end), "
        "sum(case when protocol in (1,58) then packet_count else 0 end)"
    ).fetchall()[0]
    expected = (totals["payload"], totals["tcp"], totals["psh"], totals["window"], 0,
                totals["tcp"], totals["udp"], totals["icmp"])
    if values != expected:
        raise ValueError(f"unexpected variable-size totals {values}, expected {expected}")

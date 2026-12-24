"""Batch expectations from fixture records, independent of packet decoding and online updates."""

from datetime import datetime, timedelta, timezone
from itertools import accumulate, groupby, pairwise
from math import fsum
from statistics import fmean, pstdev, pvariance

from .traffic import BWD, EPOCH, FWD, ICMP, ICMPV6, TCP


def stats(name, values):
    values = list(values) or [0.0]
    return {
        f"{name}_total": fsum(values),
        f"{name}_mean": fmean(values),
        f"{name}_std": pstdev(values),
        f"{name}_min": float(min(values)),
        f"{name}_max": float(max(values)),
    }


def gaps(packets):
    clock = accumulate((p.us for p in packets), max)
    return [b - a for a, b in pairwise(clock)]


def runs(packets, limit):
    start = 0
    for i, gap in enumerate(gaps(packets), 1):
        if gap > limit:
            yield packets[start:i]
            start = i
    yield packets[start:]


def retransmissions(packets):
    seen = set()
    repeats = 0
    for p in packets:
        length = p.payload + ("S" in p.flags) + ("F" in p.flags)
        occupied = {(p.seq + i) % 2**32 for i in range(length)}
        repeats += bool(seen & occupied)
        seen.update(occupied)
    return repeats


def port_class(port):
    if port < 1024:
        return "well-known"
    return "registered" if port < 49152 else "dynamic"


def expected(flow, clean=False):
    packets = flow.packets
    tcp = flow.protocol == TCP
    echo = flow.protocol in (ICMP, ICMPV6)
    dst_port = 0 if echo else 443
    first = min(p.us for p in packets)
    last = max(p.us for p in packets)
    duration = last - first
    reset = flow.cause == "TCP Reset"

    def header(p):
        return 20 + len(p.options) if tcp else 8

    def length(p):
        return (20 if flow.version == 4 else 40) + header(p) + p.payload

    if clean:
        row = {
            "source_port_iana": port_class(flow.port),
            "destination_port_iana": port_class(dst_port),
        }
    else:
        src, dst = flow.addresses
        epoch = datetime.fromtimestamp(EPOCH, timezone.utc)
        row = {
            "flow_id": f"{src}:{flow.port}-{dst}:{dst_port}-{flow.protocol}",
            "source_ip": src,
            "source_port": flow.port,
            "destination_ip": dst,
            "destination_port": dst_port,
            "timestamp_first": epoch + timedelta(microseconds=first),
            "timestamp_last": epoch + timedelta(microseconds=last),
        }
    row.update(
        protocol=flow.protocol,
        ip_version=flow.version,
        source_ip_scope=flow.ip_scope,
        destination_ip_scope=flow.ip_scope,
        path_locality=flow.locality,
        flow_duration_us=duration,
        flow_expire_cause=flow.cause,
        tcp_handshake_completed=int(flow.handshake),
        tcp_reset_before_handshake=int(reset and not flow.handshake),
        tcp_reset_after_handshake=int(reset and flow.handshake),
        tcp_close_style=flow.close if tcp else "not_applicable",
        icmp_type={ICMP: 8, ICMPV6: 128}.get(flow.protocol, -1),
        icmp_code=0 if echo else -1,
        icmp_echo_request_count=sum(p.direction == FWD for p in packets) if echo else 0,
        icmp_echo_reply_count=sum(p.direction == BWD for p in packets) if echo else 0,
        icmp_error_count=0,
        icmp_destination_unreachable_count=0,
        payload_len_variance=float(pvariance(p.payload for p in packets)),
        subflow_count=1 + sum(g > 1_000_000 for g in gaps(packets)),
        flags="".join(c if any(c in p.flags for p in packets) else "." for c in "UAPRSF"),
    )
    active = [max(p.us for p in r) - r[0].us for r in runs(packets, 5_000_000)]
    row.update(stats("active", (d / 1000 for d in active if d)))
    row.update(stats("idle", (g / 1000 for g in gaps(packets) if g > 5_000_000)))
    bulks = {FWD: [], BWD: []}
    for direction, group in groupby(packets, key=lambda p: p.direction):
        bulks[direction].extend(r for r in runs(list(group), 1_000_000) if len(r) >= 4)

    bits = {
        "F": "fin",
        "S": "syn",
        "R": "rst",
        "P": "psh",
        "A": "ack",
        "U": "urg",
        "E": "ece",
        "C": "cwr",
    }
    for direction in ("flow", FWD, BWD):
        group = [p for p in packets if direction == "flow" or p.direction == direction]
        prefix = "" if direction == "flow" else direction + "_"
        row[prefix + "packet_count"] = len(group)
        row.update(stats(prefix + "packet_len", map(length, group)))
        row.update(stats(prefix + "header_len", map(header, group)))
        row.update(stats(prefix + "payload_len", (p.payload for p in group)))
        row.update(stats(prefix + "iat", (g / 1000 for g in gaps(group))))
        windows = [p.window for p in group] if tcp else []
        row.update(stats(prefix + "window_size", windows))
        total = sum(p.payload for p in group)
        row[direction + "_bytes_s"] = total * 1e6 / duration if duration else 0.0
        row[direction + "_packets_s"] = len(group) * 1e6 / duration if duration else 0.0
        for bit, name in bits.items():
            row[f"{prefix or 'total_'}{name}_flag_count"] = sum(bit in p.flags for p in group)
        if direction == "flow":
            continue

        times = [p.us for p in group]
        row[prefix + "duration_ms"] = (max(times) - min(times)) / 1000 if times else 0.0
        if not clean:
            for label, fn in (("first", min), ("last", max)):
                row[f"{label}_timestamp_{direction}"] = (
                    (EPOCH * 1_000_000 + fn(times)) / 1000 if times else 0.0
                )
        row[prefix + "init_window_size"] = windows[0] if windows else 0
        row[prefix + "zero_window_count"] = windows.count(0)
        row[prefix + "retransmission_count"] = retransmissions(group) if tcp else 0
        acks = [
            (p.ack % 2**32, p.window) if p.flags == "A" and not p.payload else None for p in group
        ]
        row[prefix + "duplicate_ack_count"] = sum(
            a is not None and a == b for a, b in pairwise(acks)
        )
        row[prefix + "non_zero_payload_packets"] = sum(p.payload > 0 for p in group)
        row[prefix + "subflow_packets_mean"] = len(group) / row["subflow_count"]
        row[prefix + "subflow_bytes_mean"] = total / row["subflow_count"]

        series = bulks[direction]
        sizes = [sum(map(length, r)) for r in series]
        spans = [max(p.us for p in r) - min(p.us for p in r) for r in series]
        row[prefix + "bulk_count"] = len(series)
        row[prefix + "bulk_rate_s"] = sum(sizes) * 1e6 / sum(spans) if sum(spans) else 0.0
        row.update(stats(prefix + "bulk_bytes", sizes))
        row.update(stats(prefix + "bulk_packets", map(len, series)))
        row.update(stats(prefix + "bulk_duration", (d / 1000 for d in spans)))
    for name in ("retransmission_count", "duplicate_ack_count", "zero_window_count"):
        row["flow_" + name] = row["fwd_" + name] + row["bwd_" + name]
    row["up_down_ratio"] = (
        row["bwd_packet_count"] / row["fwd_packet_count"] if row["fwd_packet_count"] else 0.0
    )
    return row

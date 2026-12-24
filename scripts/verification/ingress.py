"""Independent record model for the six fixed ingress flows."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import pairwise, permutations

from .features import expected
from .readback import csv_values, differences
from .traffic import BWD, EPOCH, FWD, ICMP, ICMPV6, TCP, UDP, Flow, Packet

BASE = datetime.fromtimestamp(EPOCH, timezone.utc)


class IngressFlow(Flow):
    ip_scope = "global"
    locality = "public"

    @property
    def addresses(self):
        if self.version == 4:
            return "198.18.25.1", "198.18.25.2"
        return "2001:db8:18::1", "2001:db8:18::2"


def fixture(start_us, spacing_us):
    times = (start_us - EPOCH * 1_000_000 + i * spacing_us for i in range(20))

    def pair():
        return Packet(next(times), FWD, payload=18), Packet(next(times), BWD, payload=18)

    for version in (4, 6):
        yield IngressFlow(version, UDP, 30001, pair())
        tcp = (
            Packet(next(times), FWD, "S", 10),
            Packet(next(times), BWD, "SA", 20, 11),
            Packet(next(times), FWD, "A", 11, 21),
            Packet(next(times), FWD, "PA", 11, 21, 18),
            Packet(next(times), FWD, "PA", 11, 21, 18),
            Packet(next(times), BWD, "RA", 21, 29),
        )
        packets = tuple(replace(p, window=1024 + i) for i, p in enumerate(tcp))
        yield IngressFlow(version, TCP, 30001, packets, "TCP Reset", True, "reset")
        yield IngressFlow(version, ICMP if version == 4 else ICMPV6, 0, pair())


def live_times(row, protocol):
    first, last = (
        (row[name] - BASE) // timedelta(microseconds=1)
        for name in ("timestamp_first", "timestamp_last")
    )
    if protocol != TCP:
        yield first, last
        return

    # Four forward packets give three gaps. The extrema and sum determine
    # their multiset. The two backward observations bracket the interior.
    second = round(row["first_timestamp_bwd"] * 1000) - EPOCH * 1_000_000
    fifth = round(row["last_timestamp_fwd"] * 1000) - EPOCH * 1_000_000
    low, high = (round(row["fwd_iat_" + k] * 1000) for k in ("min", "max"))
    other = fifth - first - low - high
    for left, _, right in sorted(set(permutations((low, other, high)))):
        yield first, second, first + left, fifth - right, fifth, last


def check_rows(reader, *, start_us, spacing_us, offline):
    flows = list(fixture(start_us, spacing_us))
    pending = {expected(f)["flow_id"]: f for f in flows}
    schema = {k: type(v) for k, v in expected(flows[0]).items()}
    for row in csv_values(reader, schema):
        if not any(
            row[k].startswith(("198.18.25.", "2001:db8:18:"))
            for k in ("source_ip", "destination_ip")
        ):
            continue
        key = row["flow_id"]
        flow = pending.pop(key, None)
        if flow is None:
            raise ValueError(f"unexpected or split flow {key}")
        schedules = (
            [tuple(p.us for p in flow.packets)] if offline else live_times(row, flow.protocol)
        )
        best = None
        for times in schedules:
            if any(a >= b for a, b in pairwise(times)):
                continue
            packets = tuple(replace(p, us=t) for p, t in zip(flow.packets, times, strict=True))
            delta = differences(row, expected(replace(flow, packets=packets)))
            if not delta:
                break
            if best is None or len(delta) < len(best):
                best = delta
        else:
            raise ValueError(f"invalid {key}: {best or 'no ordered timestamps'}")
    if pending:
        raise ValueError(f"missing flows {sorted(pending)}")

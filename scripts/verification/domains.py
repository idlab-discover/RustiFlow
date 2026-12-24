"""One ordered list of observations for each logical domain, tagged by input link."""

from dataclasses import replace

from scripts import generate_pcap_fixtures as pcap

from .traffic import BWD, EPOCH, FWD, ICMP, ICMPV6, TCP, UDP, Flow, Packet, frame


class LinkFlow(Flow):
    ip_scope = "global"
    locality = "public"

    @property
    def addresses(self):
        n = self.port % 251 + 1
        if self.version == 4:
            return f"198.18.96.{n}", "198.19.96.1"
        return f"2001:db8:18:d::{n:x}", "2001:db8:19:d::1"


def sessions(index=0):
    syn = Packet(0, FWD, "S", 100, options=bytes.fromhex("020405b4"))
    synack = Packet(10, BWD, "SA", 10, 101)
    request = Packet(30, FWD, "PA", 101, 11, 40)
    reply = Packet(61, BWD, "PA", 11, 141, 200 + index)
    data = (
        syn,
        synack,
        Packet(20, FWD, "A", 101, 11),
        request,
        replace(request, us=41),
        Packet(50, BWD, "A", 11, 141, window=0),
        reply,
    )
    fin = (
        Packet(70, FWD, "FA", 141, 211 + index),
        Packet(80, BWD, "FA", 211 + index, 142),
        Packet(90, FWD, "A", 142, 212 + index),
    )
    reset = Packet(75, FWD, "RA", 141, 211 + index)
    echo = (Packet(5, FWD, payload=59), Packet(36, BWD, payload=59))
    datagrams = tuple(
        Packet(9 * i, FWD if i < 5 else BWD, payload=n)
        for i, n in enumerate((18, 30, 147, 513, 902, 23, 121, 24)[: 7 + index])
    )
    return (
        LinkFlow(4, TCP, 49170, data + fin, "TCP Normal Termination", True, "four_way_fin"),
        LinkFlow(6, TCP, 49171, data + (reset,), "TCP Reset", True, "reset"),
        LinkFlow(4, UDP, 49172, datagrams),
        LinkFlow(6, UDP, 49173, datagrams),
        LinkFlow(4, ICMP, 0, echo),
        LinkFlow(6, ICMPV6, 0, echo),
    )


def traces():
    for lane in (0, 1):
        flows = sessions(lane)
        yield f"independent-{lane}", flows, observations(flows, lambda _p, _i: lane)
    flows = sessions()
    yield "asymmetric", flows, observations(flows, lambda p, _i: int(p.direction == BWD))
    yield "striped", flows, observations(flows, lambda _p, i: i % 2)
    # Span two 64-entry polls. Vary final ACK times to distinguish even clean rows.
    tcp = flows[0]
    *start, ack = tcp.packets
    concurrent = tuple(
        replace(tcp, port=52000 + i, packets=(*start, replace(ack, us=ack.us + i)))
        for i in range(129)
    )
    yield "backlogged", concurrent, observations(concurrent, lambda p, _i: int(p.direction == BWD))
    mirrored = tuple(
        replace(f, packets=tuple(p for p in f.packets for _ in range(2)))
        for f in flows
        if f.protocol == UDP
    )
    yield "mirrored", mirrored, observations(mirrored, lambda _p, i: i % 2)


def observations(flows, lane):
    records = [(lane(p, i), f, p) for f in flows for i, p in enumerate(f.packets)]
    return sorted(records, key=lambda record: record[2].us)


def trace_bytes(records):
    out = bytearray(pcap.ng_shb() + pcap.ng_idb(1) + pcap.ng_idb(1, tsresol=9))
    for lane, flow, packet in records:
        timestamp = (EPOCH * 1_000_000 + packet.us) * (1000 if lane else 1)
        out.extend(pcap.ng_epb(lane, timestamp, frame(flow, packet)))
    return bytes(out)

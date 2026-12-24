"""Small checksummed Ethernet traces. Time offsets are microseconds in arrival order."""

from dataclasses import dataclass
from ipaddress import ip_address
from struct import iter_unpack, pack
from zlib import crc32

from scripts import generate_pcap_fixtures as pcap

EPOCH = 1_700_000_000
ICMP, TCP, UDP, ICMPV6 = 1, 6, 17, 58
FWD, BWD = "fwd", "bwd"
MAC = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")


@dataclass(frozen=True)
class Packet:
    us: int
    direction: str
    flags: str = ""
    seq: int = 0
    ack: int = 0
    payload: int = 0
    window: int = 4096
    options: bytes = b""


@dataclass(frozen=True)
class Flow:
    version: int
    protocol: int
    port: int
    packets: tuple[Packet, ...]
    cause: str = "Exporter Shutdown"
    handshake: bool = False
    close: str = "none"

    ip_scope = "private"
    locality = "private"

    @property
    def addresses(self):
        return {4: ("10.42.0.91", "10.42.0.1"), 6: ("fd42::91", "fd42::1")}[self.version]


def checksum(data):
    words = iter_unpack("!H", data + bytes(len(data) % 2))
    value = sum(word for (word,) in words)
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return pack("!H", value ^ 0xFFFF)


def frame(flow, packet):
    src, dst = (ip_address(ip).packed for ip in flow.addresses)
    sport, dport = flow.port, 443
    src_mac, dst_mac = MAC
    if packet.direction == BWD:
        src, dst = dst, src
        sport, dport = dport, sport
        src_mac, dst_mac = dst_mac, src_mac

    if flow.protocol == TCP:
        flags = sum(1 << "FSRPAUEC".index(flag) for flag in packet.flags)
        header = (
            pack(
                "!HHIIBBHHH",
                sport,
                dport,
                packet.seq % 2**32,
                packet.ack % 2**32,
                (5 + len(packet.options) // 4) << 4,
                flags,
                packet.window,
                0,
                0,
            )
            + packet.options
        )
        offset = 16
    elif flow.protocol == UDP:
        header = pack("!HHHH", sport, dport, 8 + packet.payload, 0)
        offset = 6
    else:
        request, reply = {ICMP: (8, 0), ICMPV6: (128, 129)}[flow.protocol]
        header = pack("!BBHHH", request if packet.direction == FWD else reply, 0, 0, 42, 1)
        offset = 2
    segment = header + bytes(packet.payload)
    size = len(segment)
    if flow.version == 4:
        ethertype = 0x0800
        pseudo = src + dst + pack("!xBH", flow.protocol, size)
        ip = pack("!BBHHHBBH", 0x45, 0, 20 + size, 1, 0x4000, 64, flow.protocol, 0) + src + dst
        ip = ip[:10] + checksum(ip) + ip[12:]
    else:
        ethertype = 0x86DD
        pseudo = src + dst + pack("!I3xB", size, flow.protocol)
        ip = pack("!IHBB", 6 << 28, size, flow.protocol, 64) + src + dst
    digest = checksum(segment if flow.protocol == ICMP else pseudo + segment)
    if flow.protocol == UDP and digest == b"\0\0":
        digest = b"\xff\xff"
    segment = segment[:offset] + digest + segment[offset + 2 :]
    return (dst_mac + src_mac + pack("!H", ethertype) + ip + segment).ljust(60, b"\0")


def capture(flows, kind="pcap"):
    packets = [(p, frame(f, p)) for f in flows for p in f.packets]
    if kind == "pcapng":
        out = bytearray(pcap.ng_shb() + pcap.ng_idb(1) + pcap.ng_idb(1, tsresol=9))
        for packet, data in packets:
            us = EPOCH * 1_000_000 + packet.us
            if packet.direction == BWD:
                out.extend(pcap.ng_epb(1, us * 1000 + 999, pcap.vlan(data)))
            else:
                out.extend(pcap.ng_epb(0, us, data))
        return bytes(out)
    records = []
    for packet, data in packets:
        if kind == "fcs":
            data += pack("<I", crc32(data))
        sec, us = divmod(packet.us, 1_000_000)
        records.append((EPOCH + sec, us, data))
    linktype = {"pcap": pcap.LINKTYPE_ETHERNET, "fcs": 0x24000001}[kind]
    return pcap.classic(records, linktype)

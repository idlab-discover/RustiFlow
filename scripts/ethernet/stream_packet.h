// Wire format for the isolated Tier 2 traffic profiles. Header construction
// is independent of the NIC so checksum and sequence tests can run offline.
#ifndef RUSTIFLOW_STREAM_PACKET_H
#define RUSTIFLOW_STREAM_PACKET_H

#include <arpa/inet.h>
#include <endian.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <string.h>

enum packet_profile { UDP, TCP_PAIRS, MIXED_PAIRS, MIXED_STREAMS, MIXED_SESSIONS };
enum window_profile { FIXED_WINDOW, ENDPOINT_WINDOWS, SLIDING_WINDOWS, ZERO_WINDOWS };
enum { PORTS = 55535, SESSION_PACKETS = 1024, MAX_FLOWS = 600000, TAG_ORDINAL_BITS = 42 };
_Static_assert(MAX_FLOWS <= (1u << 20), "tuple ID exceeds the payload tag");

struct segment {
    unsigned size, reverse;
    uint32_t seq, ack;
    uint8_t flags;
};

// Each tuple is owned by one TX queue. SYN and FIN each consume one byte
// of sequence space in addition to the accumulated data in that direction.
// packets is a validated power of two including the seven control packets.
static inline struct segment sized_session_segment(unsigned id, uint64_t ordinal, unsigned size,
                                                   unsigned reverse, uint64_t client,
                                                   uint64_t server, unsigned packets) {
    unsigned step = ordinal & (packets - 1);
    unsigned left = packets - step;
    uint32_t base = 1 + 2 * (ordinal >> __builtin_ctz(packets));
    uint32_t a = base + client + (step > 0) + (left < 4);
    uint32_t b = base + server + (step > 1) + (left < 2);
    // Logical length excludes FCS and Ethernet padding.
    unsigned control = id & 2 ? 74 : 54;
    switch (step) {
    case 0: return (struct segment){control, 0, a, 0, TH_SYN};
    case 1: return (struct segment){control, 1, b, a, TH_SYN | TH_ACK};
    case 2: return (struct segment){control, 0, a, b, TH_ACK};
    }
    switch (left) {
    case 4: return (struct segment){control, 0, a, b, TH_FIN | TH_ACK};
    case 3: return (struct segment){control, 1, b, a, TH_ACK};
    case 2: return (struct segment){control, 1, b, a, TH_FIN | TH_ACK};
    case 1: return (struct segment){control, 0, a, b, TH_ACK};
    default: return (struct segment){size, reverse, reverse ? b : a, reverse ? a : b, TH_ACK};
    }
}

static inline struct segment session_segment(unsigned id, uint64_t ordinal, unsigned size,
                                             unsigned reverse, uint64_t client, uint64_t server) {
    return sized_session_segment(id, ordinal, size, reverse, client, server, SESSION_PACKETS);
}

// Window-only controls leave the random tuple and byte streams unchanged.
static inline uint16_t advertised_window(enum window_profile profile, unsigned reverse,
                                         unsigned step) {
    unsigned base = reverse ? 20480 : 8192;
    switch (profile) {
    case ENDPOINT_WINDOWS: return base;
    case SLIDING_WINDOWS: return base + 256 * ((step / 3) % 16);
    case ZERO_WINDOWS: return step % 13 == 9 ? 0 : 8192;
    case FIXED_WINDOW: return 8192;
    }
    return 8192;
}

// Called only on even-sized headers and pseudo-headers. Zero-filled
// payloads, including those with an odd byte count, add nothing.
static uint32_t word_sum(const void *data, size_t length) {
    const uint8_t *bytes = data;
    uint32_t sum = 0;
    for (size_t i = 0; i < length; i += 2)
        sum += (bytes[i] << 8) | bytes[i + 1];
    return sum;
}

static uint16_t checksum(const void *data, size_t length, uint32_t sum) {
    sum += word_sum(data, length);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return htons(~sum);
}

// The caller provides zero-initialized storage. Fixed templates are built
// once. Dynamic slots can have held a longer header on the previous lap.
static unsigned build_window_frame(uint8_t *frame, struct ether_header eth, enum packet_profile profile,
                                   unsigned id, struct segment seg, uint16_t window) {
    int streams = profile == MIXED_STREAMS || profile == MIXED_SESSIONS;
    unsigned reverse = seg.reverse;
    int tcp = profile == TCP_PAIRS || (profile != UDP && (id & 1));
    int v6 = streams && (id & 2);
    unsigned proto = tcp ? IPPROTO_TCP : IPPROTO_UDP;
    uint16_t port = 10000 + id % PORTS;
    uint16_t src = htons(reverse ? port : 9), dst = htons(reverse ? 9 : port);
    if (streams)
        memset(frame, 0, sizeof(eth) + sizeof(struct ip6_hdr) + sizeof(struct tcphdr));
    eth.ether_type = htons(v6 ? ETHERTYPE_IPV6 : ETHERTYPE_IP);
    memcpy(frame, &eth, sizeof(eth));
    uint8_t *body = frame + sizeof(eth);
    unsigned length = seg.size - sizeof(eth);
    uint32_t pseudo;
    if (v6) {
        // One address pair per tuple for address-only IPv6 RSS.
        struct in6_addr a = {.s6_addr = {0x20, 1, 0x0d, 0xb8, 0, 0x18}};
        struct in6_addr b = {.s6_addr = {0x20, 1, 0x0d, 0xb8, 0, 0x19, [15] = 1}};
        uint32_t key = htonl(id + 1);
        memcpy(a.s6_addr + 12, &key, sizeof(key));
        length -= sizeof(struct ip6_hdr);
        struct ip6_hdr ip = {.ip6_flow = htonl(6u << 28),
                             .ip6_plen = htons(length),
                             .ip6_nxt = proto,
                             .ip6_hlim = 64,
                             .ip6_src = reverse ? b : a,
                             .ip6_dst = reverse ? a : b};
        pseudo = word_sum(&a, sizeof(a)) + word_sum(&b, sizeof(b));
        memcpy(body, &ip, sizeof(ip));
        body += sizeof(ip);
    } else {
        uint32_t a = 0xc6120001 + id / PORTS, b = 0xc6130001;
        struct iphdr ip = {.version = 4,
                           .ihl = 5,
                           .tot_len = htons(length),
                           .ttl = 64,
                           .protocol = proto,
                           .saddr = htonl(reverse ? b : a),
                           .daddr = htonl(reverse ? a : b)};
        ip.check = checksum(&ip, sizeof(ip), 0);
        pseudo = (a >> 16) + (a & 0xffff) + (b >> 16) + (b & 0xffff);
        memcpy(body, &ip, sizeof(ip));
        body += sizeof(ip);
        length -= sizeof(ip);
    }
    pseudo += proto + length;
    if (tcp) {
        struct tcphdr segment = {.source = src, .dest = dst, .seq = htonl(seg.seq),
                                 .ack_seq = htonl(seg.ack), .doff = 5, .window = htons(window),
                                 .ack = !!(seg.flags & TH_ACK), .syn = !!(seg.flags & TH_SYN),
                                 .fin = !!(seg.flags & TH_FIN)};
        segment.check = checksum(&segment, sizeof(segment), pseudo);
        memcpy(body, &segment, sizeof(segment));
        return length - sizeof(segment);
    }
    struct udphdr udp = {.source = src, .dest = dst, .len = htons(length)};
    if (streams) {
        udp.check = checksum(&udp, sizeof(udp), pseudo);
        if (!udp.check) udp.check = 0xffff;
    }
    memcpy(body, &udp, sizeof(udp));
    return length - sizeof(udp);
}

static inline unsigned build_frame(uint8_t *frame, struct ether_header eth, enum packet_profile profile,
                                   unsigned id, struct segment seg) {
    return build_window_frame(frame, eth, profile, id, seg, 8192);
}

// The first eight payload bytes identify a complete data packet within
// its tuple. Both directions share a position, including control records.
// Keep the low 19 ID bits and direction in their original positions.
// ID bit 19 uses bit 42, above the bounded per-tuple packet ordinal.
static inline void tag_payload(uint8_t *frame, unsigned id, struct segment seg, uint64_t ordinal,
                               unsigned length) {
    if (!length) return; // SYN, FIN and pure ACK segments have no payload.
    uint64_t tag = UINT64_C(1) << 63 | (uint64_t)(id & 0x7ffff) << 44 |
                   (uint64_t)seg.reverse << 43 | (uint64_t)(id >> 19) << TAG_ORDINAL_BITS | ordinal;
    uint8_t *body = frame + seg.size - length;
    uint64_t word = htobe64(tag);
    memcpy(body, &word, sizeof(word));
    // Generate the rest from the tag. A counter-based mixer means no
    // mutable PRNG state or shared payload buffer on the sending path.
    for (unsigned i = 8; i < length; i += 8) {
        uint64_t x = tag + (i / 8) * UINT64_C(0x9e3779b97f4a7c15);
        x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
        x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
        word = htobe64(x ^ (x >> 31));
        memcpy(body + i, &word, length - i < 8 ? length - i : 8);
    }

    // build_frame has already checksummed the headers and pseudo-header
    // for a zero body. Include every data byte, padding an odd tail only
    // in the checksum. These fixed headers end 4 (TCP) or 2 (UDP) bytes
    // after their checksum field.
    uint8_t *field = body - ((id & 1) ? 4 : 2);
    uint16_t old;
    memcpy(&old, field, sizeof(old));
    uint32_t sum = 0xffff - ntohs(old);
    if (length & 1) sum += (uint32_t)body[length - 1] << 8;
    uint16_t updated = checksum(body, length & ~1u, sum);
    if (!(id & 1) && !updated) updated = 0xffff;
    memcpy(field, &updated, sizeof(updated));
}

#endif

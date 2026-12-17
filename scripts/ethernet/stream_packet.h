// Wire format for the isolated Tier 2 traffic profiles. Header construction
// is independent of the NIC so checksum and sequence tests can run offline.
#ifndef RUSTIFLOW_STREAM_PACKET_H
#define RUSTIFLOW_STREAM_PACKET_H

#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <string.h>

enum packet_profile { UDP, TCP_PAIRS, MIXED_PAIRS, MIXED_STREAMS };
enum { PORTS = 55535 };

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
static unsigned build_frame(uint8_t *frame, struct ether_header eth, unsigned size,
                            enum packet_profile profile, unsigned id, unsigned reverse,
                            uint64_t sent_bytes, uint64_t peer_bytes) {
    int streams = profile == MIXED_STREAMS;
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
    unsigned length = size - sizeof(eth);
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
        struct tcphdr segment = {.source = src, .dest = dst, .seq = htonl(1 + sent_bytes),
                                 .ack_seq = htonl(1 + peer_bytes), .doff = 5, .ack = 1,
                                 .window = htons(8192)};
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

#endif

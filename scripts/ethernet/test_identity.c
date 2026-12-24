#define main identity_main
#include "identity_rx.c"
#undef main
#include "stream_packet.h"
#include <assert.h>

static uint8_t packet[9014];

static void setup(unsigned count, unsigned max, unsigned length) {
    free(seen);
    free(tuples);
    free(expected);
    free(orders);
    free(states);
    states = NULL;
    flows = count;
    limit = max;
    session = length;
    nqueues = 2;
    allocate();
    memset(pollers, 0, sizeof(pollers));
    pollers[1].queue = 1;
}

static unsigned data(unsigned id, uint64_t ordinal, unsigned reverse) {
    struct segment s = {139, reverse, 1, 1, TH_ACK};
    unsigned bytes = build_frame(packet, (struct ether_header){0}, MIXED_STREAMS, id, s);
    tag_payload(packet, id, s, ordinal, bytes);
    return s.size;
}

static void sessions(unsigned packets, enum option_profile options, int corrupt, FILE *out) {
    setup(4, 65, 32);
    for (unsigned id = 0; id < flows; id++) {
        struct expected *e = &expected[id];
        for (unsigned i = 0; i < packets; i++) {
            struct segment s = {139, i & 1, 1, 1, TH_ACK};
            if (id & 1)
                s = sized_session_segment(id, i, 139, i & 1, e->payload[0], e->payload[1], session);
            unsigned dir = s.reverse;
            unsigned n = build_option_frame(packet, (struct ether_header){0}, MIXED_SESSIONS, id,
                    &s, 8192, options, 1500, e->packets[dir], e->packets[1 - dir]);
            tag_payload(packet, id, s, i, n);
            e->packets[dir]++;
            e->payload[dir] += n;
            if (corrupt && id == 1 && i == 0) continue;
            unsigned size = s.size < ETH_ZLEN ? ETH_ZLEN : s.size;
            inspect(&pollers[id % 2], packet, size, 0);
            if (corrupt && id == 1 && i == 2) inspect(&pollers[1], packet, size, 0);
        }
    }
    assert(summarize(out) == !corrupt);
}

static int read_targets(char *text) {
    FILE *f = fmemopen(text, strlen(text), "r");
    assert(f);
    int ok = targets(f);
    fclose(f);
    return ok;
}

static void gaps(void) {
    setup(4, 13, 0);
    assert(!read_targets("RFTX1 4 32 12\n"));
    assert(!read_targets("RFTX1 4 0 14\n7 7 0 0\n"));
    assert(!read_targets("RFTX1 4 0 12\n4 4 388 388\n"));
    assert(read_targets("RFTX1 4 0 12\n4 4 388 388\n2 0 170 0\n1 1 77 77\n0 0 0 0\n"));
    inspect(&pollers[0], packet, data(0, 1, 0), 0);
    inspect(&pollers[1], packet, data(0, 4, 1), 0);
    inspect(&pollers[0], packet, data(0, 3, 0), 0);
    inspect(&pollers[0], packet, data(0, 3, 1), 0);
    inspect(&pollers[0], packet, data(0, 10, 0), 0);
    inspect(&pollers[0], packet, data(2, 0, 0), 0);
    inspect(&pollers[0], packet, data(2, 1, 1), 0);
    assert(!summarize(stdout));
}

static void integrity(void) {
    setup(1, 4, 0);
    assert(read_targets("RFTX1 1 0 4\n4 0 388 0\n"));
    struct poller *q = &pollers[0];
    unsigned n = data(0, 0, 0);
    for (unsigned i = 0; i < n; i++) inspect(q, packet, i, 0);
    assert(q->counts[UNEXPECTED] == n);
    memset(q->counts, 0, sizeof(q->counts));
    packet[0] = 2;
    inspect(q, packet, n, 0);
    inspect(q, packet, data(0, 0, 0), 0);
    n = data(0, 1, 0);
    packet[22] ^= 1;
    inspect(q, packet, n, 0);
    n = data(0, 2, 0);
    packet[40] ^= 1;
    inspect(q, packet, n, 0);
    n = data(0, 3, 0);
    uint8_t tmp = packet[50];
    packet[50] = packet[52];
    packet[52] = tmp;
    inspect(q, packet, n, 0);
    assert(q->counts[BAD_TRANSPORT] == 1 && q->counts[BAD_PAYLOAD] == 1);
    n = data(0, 3, 0);
    packet[42] ^= 0x80;
    inspect(q, packet, n, 0);
    inspect(q, packet, data(0, (UINT64_C(1) << 42) - 1, 0), 0);
    assert(!summarize(stdout));
}

static void check_payload_tails(void) {
    for (unsigned len = 8; len <= 128; len++) {
        struct segment s = {42 + len, 0, 1, 1, TH_ACK};
        unsigned n = build_frame(packet, (struct ether_header){0}, MIXED_STREAMS, 0, s);
        tag_payload(packet, 0, s, len, n);
        uint64_t tag = (UINT64_C(1) << 63) | len;
        uint8_t *body = packet + 42;
        assert(valid_body(body, n, tag));
        for (unsigned i = 8; i < len; i++) {
            body[i] ^= 1;
            assert(!valid_body(body, n, tag));
            body[i] ^= 1;
        }
    }
}

static void ordering(void) {
    setup(1, 9, 0);
    assert(read_targets("RFTX1 1 0 9\n4 5 388 485\n"));
    const unsigned ordinals[] = {1, 0, 3, 2, 5, 4, 6, 8, 7};
    const unsigned directions[] = {0, 0, 0, 1, 1, 0, 1, 1, 1};
    const uint64_t ns[] = {110, 100, 200, 240, 300, 300, 280, 370, 430};
    for (unsigned i = 0; i < 9; i++)
        inspect(&pollers[0], packet, data(0, ordinals[i], directions[i]), ns[i]);
    assert(!summarize(stdout));
}

static void fixed_udp(unsigned size, int corrupt, FILE *out) {
    // Independent, precomputed xorshift selections for seven tuples and two TX queues.
    static const unsigned choices[2][32] = {
        {2, 6, 3, 0, 6, 6, 5, 6, 4, 4, 0, 6, 3, 1, 0, 1, 0, 3, 0, 6, 3, 4, 3, 0, 4, 1, 5, 2, 6, 6, 4, 3},
        {4, 5, 6, 5, 5, 4, 4, 3, 2, 5, 0, 3, 2, 4, 5, 6, 2, 0, 0, 4, 0, 1, 1, 0, 1, 2, 3, 5, 5, 3, 4, 1},
    };
    udp_workers = 2;
    setup(7, 32, 0);
    assert(!read_targets("RFTU1 7 2 64 64\n33 31\n"));
    assert(!read_targets("RFTU1 7 1 64 64\n"));
    assert(read_targets("RFTU1 7 2 64 64\n32 32\n11 0 198 0\n7 0 126 0\n6 0 108 0\n"
                        "10 0 180 0\n11 0 198 0\n9 0 162 0\n10 0 180 0\n"));
    frame_bytes = size;
    struct tagged_udp headers[7];
    for (unsigned id = 0; id < flows; id++) {
        prepare_udp(&headers[id], (struct ether_header){0}, id, size - 4);
        expected[id].payload[0] = expected[id].packets[0] * (size - 46);
    }
    memset(packet, 0, sizeof(packet));
    for (unsigned w = 0; w < 2; w++) {
        for (unsigned i = 0; i < 32; i++) {
            unsigned id = choices[w][i];
            assert(udp_tuple(w, i) == id);
            if (corrupt && !w && (i == 0 || i == 12 || i == 31)) continue;
            if (corrupt && w && i == 15) id = (id + 1) % flows;
            tag_udp(packet, &headers[id], id, i * 2 + w);
            if (corrupt && w && i == 24) packet[size - 5] = 1;
            inspect(&pollers[id % 2], packet, size - 4, i);
            if (corrupt && w && i == 1) inspect(&pollers[id % 2], packet, size - 4, i);
            packet[size - 5] = 0;
        }
    }
    assert(summarize(out) == !corrupt);
    udp_workers = 0;
}

int main(void) {
    FILE *sink = fopen("/dev/null", "w");
    assert(sink);
    for (unsigned options = NO_OPTIONS; options <= TIMESTAMP_OPTIONS; options++)
        for (unsigned n = 1; n <= 65; n++) sessions(n, options, 0, sink);
    fixed_udp(65, 0, sink);
    fixed_udp(1518, 0, sink);
    fixed_udp(9018, 0, sink);
    fclose(sink);
    sessions(35, TIMESTAMP_OPTIONS, 0, stdout);
    sessions(32, NO_OPTIONS, 1, stdout);
    gaps();
    integrity();
    check_payload_tails();
    ordering();
    fixed_udp(64, 0, stdout);
    fixed_udp(64, 1, stdout);
    setup(524291, 5, 0);
    for (unsigned id = 524287; id <= 524290; id++) {
        inspect(&pollers[0], packet, data(id, 4, 1), 0);
        assert(tuples[id].packets[1] == 1 && orders[id].end == 5);
    }
    assert(pollers[0].counts[DATA] == 4 && !pollers[0].counts[UNEXPECTED]);
    free(seen);
    free(tuples);
    free(expected);
    free(orders);
    free(states);
}

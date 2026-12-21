// Fixed numerical oracles complement the host/device byte comparison.
#include <assert.h>
#include "ordered.h"

static void test_bulks(void) {
    Row row = {0};
    Packet p = {.key = {.proto = 17}, .length = 100, .payload = 72};
    for (U32 j = 0; j < 4; ++j) {
        p.us = 1000 * j;
        accumulate(&row, &p, 0, 0);
    }
    p.us += 1000000;
    accumulate(&row, &p, 0, 0);
    assert(row.extra.subflows == 1 && row.extra.bulk.packets == 5);
    accumulate(&row, &p, 0, 1);
    Direction *fwd = &row.extra.sides[0];
    assert(fwd->bulk_bytes.sum == 500 && fwd->bulk_packets.sum == 5);
    assert(fwd->bulk_ms.n == 1 && fwd->bulk_ms.sum == 1003);
    assert(fwd->nonempty == 5 && fwd->header.mean == 8);
    assert(row.direction[1].first == 1003000);
    assert(row.all.gap.n == 5 && row.all.gap.minimum == 0 && row.all.gap.maximum == 1000);
    p.us += 5000000;
    accumulate(&row, &p, 0, 1);
    assert(!row.extra.idle_ms.n && row.extra.subflows == 2);
    p.us += 5001000;
    accumulate(&row, &p, 0, 1);
    assert(row.extra.idle_ms.sum == 5001 && row.extra.active_ms.sum == 6003);
    assert(row.extra.subflows == 3 && !row.extra.sides[1].bulk_packets.n);
}

static void test_serials(void) {
    Row row = {0};
    Packet p = {.key = {.proto = 6}, .length = 40, .flags = 2,
                .window = 8192, .seq = 0xffffffffu};
    Direction *fwd = &row.extra.sides[0];
    accumulate(&row, &p, 0, 0);
    assert(fwd->sequence_valid && !fwd->next_seq && fwd->flags[1] == 1);
    p.flags = 16;
    p.seq = 0;
    p.ack = 17;
    accumulate(&row, &p, 0, 0);
    accumulate(&row, &p, 0, 1);
    accumulate(&row, &p, 0, 0);
    p.window = 0;
    accumulate(&row, &p, 0, 0);
    assert(fwd->duplicates == 1 && fwd->zero_window == 1 && fwd->initial_window == 8192);
    p.payload = 32;
    p.length = 72;
    p.flags |= 1;
    accumulate(&row, &p, 0, 0);
    assert(fwd->next_seq == 33 && !fwd->discontinuities && !fwd->candidate_valid);
    accumulate(&row, &p, 0, 0);
    assert(fwd->discontinuities == 1 && fwd->flags[0] == 2);
    assert(row.direction[0].length.n == 6 && row.direction[0].length.sum == 304);
    assert(row.all.length.n == 7 && row.all.payload.sum == 64);
}

int main(void) {
    test_bulks();
    test_serials();
}

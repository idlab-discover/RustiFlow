// Independent serial reference. Always update length moments, including
// the constant prefix. Only conversion to the ABI removes constant lengths.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "jobs.h"

static void check(int status) {
    if (status) {
        fprintf(stderr, "%s (%d)\n", rf_gpu_error(status), status);
        exit(1);
    }
}

static void moments(RfMoments *m, double sample, uint64_t count) {
    double delta = sample - m->mean;
    m->mean += delta / (double)count;
    m->m2 += delta * (sample - m->mean);
}

static void series(RfSeries *s, double x) {
    if (!s->count || x < s->min) s->min = x;
    if (!s->count || x > s->max) s->max = x;
    s->total += x;
    moments(&s->moments, x, ++s->count);
}

static void interval(RfIntervals *s, uint32_t us, uint32_t count) {
    if (!count) return;
    if (count == 1 || us < s->min) s->min = us;
    if (count == 1 || us > s->max) s->max = us;
    s->total += (double)us / 1000;
    moments(&s->moments, (double)us / 1000, count);
}

static void reference(RfSummary *s, const RfFold *f) {
    if (f->reset) {
        memset(s, 0, sizeof(*s));
        s->offset = f->offset;
        s->header = f->header;
    }
    for (unsigned j = 0; j < f->count; ++j) {
        uint32_t word = f->samples[j], forward = word >> 31;
        uint32_t d = !forward, n = s->counts[0] + s->counts[1];
        uint32_t length = (word >> 20) & 2047, payload = length - f->offset;
        uint32_t gap = word & 1048575, time = s->open_last + gap;
        if (!n) s->first_length = length;
        if (length != s->first_length) s->varying = 1;
        interval(&s->aggregate, gap, n);
        interval(&s->direction[d], time - s->last[d], s->counts[d]);
        if (!s->counts[d]) s->first[d] = time;
        s->last[d] = time;
        RfSizes *sizes = &s->dir[d];
        if (!s->counts[d] || sizes->min > length) sizes->min = length;
        if (sizes->max < length) sizes->max = length;
        sizes->bytes += length;
        sizes->nonempty += payload > 0;
        ++s->counts[d];
        moments(&sizes->packet, length, s->counts[d]);
        moments(&sizes->payload, payload, s->counts[d]);
        moments(&s->payload, payload, n + 1);
        if (s->open_count && forward == s->open_forward && gap <= 1000000) {
            ++s->open_count;
            s->open_bytes += length;
        } else {
            if (s->open_count > 3) {
                RfBulk *b = &s->bulk[!s->open_forward];
                series(&b->duration, (double)(s->open_last - s->open_start) / 1000);
                series(&b->bytes, (double)s->open_bytes);
                series(&b->packets, s->open_count);
            }
            s->open_count = 1;
            s->open_start = time;
            s->open_bytes = length;
            s->open_forward = forward;
        }
        s->open_last = time;
    }
}

static void verify(void *engine, const RfSummary *states, const uint32_t *ids, unsigned n) {
    RfSummary *returned = calloc(n, sizeof(*returned));
    assert(returned);
    check(rf_gpu_gather(engine, ids, n, returned));
    for (unsigned i = 0; i < n; ++i) {
        RfSummary expected = states[ids[i]];
        if (!expected.varying) {
            memset(expected.dir, 0, sizeof(expected.dir));
            memset(&expected.payload, 0, sizeof(expected.payload));
        }
        if (memcmp(&expected, &returned[i], sizeof(expected))) {
            for (size_t j = 0; j < sizeof(expected); ++j) {
                if (((unsigned char *)&expected)[j] != ((unsigned char *)&returned[i])[j]) {
                    fprintf(stderr, "mismatch at slot %u, byte %zu\n", ids[i], j);
                    exit(1);
                }
            }
        }
    }
    free(returned);
}

static uint32_t random_value(void) {
    static uint32_t state = 0xcafe;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

static void exercise(void) {
    enum { SLOTS = 67, BATCH = 257 };
    void *engine;
    check(rf_gpu_create(SLOTS, BATCH, &engine));
    RfSummary expected[SLOTS] = {0};
    RfFold folds[BATCH] = {0};
    uint32_t ids[BATCH];
    check(rf_gpu_submit(engine, NULL, 0));
    check(rf_gpu_gather(engine, NULL, 0, NULL));
    for (unsigned round = 0; round < 128; ++round) {
        unsigned n = round ? 1 + random_value() % BATCH : SLOTS;
        for (unsigned i = 0; i < n; ++i) {
            unsigned id = round ? random_value() % SLOTS : i;
            RfFold *f = &folds[i];
            f->slot = id;
            f->reset = !round || (round > 3 && random_value() % 101 == 0);
            f->header = id % 2 ? 20 : 8;
            f->offset = (id % 4 >= 2 ? 40 : 20) + f->header;
            f->count = round ? 1 + random_value() % 16 : 16;
            for (unsigned k = 0; k < f->count; ++k) {
                unsigned length = f->offset;
                if (round > 2 && id > 0) length += random_value() % (2048 - length);
                uint32_t gap = random_value() % 5000;
                if (k == 4) gap = 1000000;
                if (k == 9) gap = 1000001;
                if (k == 12) gap = 1048575;
                if (k == 13 || (f->reset && !k)) gap = 0;
                uint32_t forward = id % 3 == 0 ? 1 : (id % 3 == 1 ? 0 : random_value() & 1);
                f->samples[k] = (forward << 31) | (length << 20) | gap;
            }
            reference(&expected[id], f);
        }
        check(rf_gpu_submit(engine, folds, n));
        memset(folds, 0xaa, sizeof(folds)); // user buffer is immediately reusable
        if (round <= 3 || round % 7 == 0 || round == 127) {
            for (unsigned i = 0; i < BATCH; ++i) ids[i] = (i * 13) % SLOTS;
            verify(engine, expected, ids, BATCH);
            verify(engine, expected, ids, BATCH);
        }
    }
    check(rf_gpu_sync(engine));
    check(rf_gpu_destroy(engine));
}

static void reused_slot(void) {
    // All four requests share a slot. The third starts a new flow with a
    // different layout. A stale previous generation must leave no trace.
    void *engine;
    check(rf_gpu_create(1, 4, &engine));
    RfFold folds[4] = {
        {.slot = 0, .reset = 1, .header = 20, .offset = 60,
         .samples = {0xffffffffu, 0x83c00000u}, .count = 2},
        {.slot = 0, .header = 20, .offset = 60, .samples = {0x13c00000u}, .count = 1},
        {.slot = 0, .reset = 1, .header = 8, .offset = 28, .samples = {0x81c00000u}, .count = 1},
        {.slot = 0, .header = 8, .offset = 28, .samples = {0x03c00001u}, .count = 1},
    };
    check(rf_gpu_submit(engine, folds, 4));
    uint32_t ids[] = {0, 0};
    RfSummary expected = {0};
    reference(&expected, &folds[2]);
    reference(&expected, &folds[3]);
    verify(engine, &expected, ids, 2);
    check(rf_gpu_destroy(engine));
}

static void failures(void) {
    void *engine;
    assert(rf_gpu_create(0, 1, &engine) == RF_ARGUMENT && !engine);
    assert(rf_gpu_create(1, 0, &engine) == RF_ARGUMENT && !engine);
    check(rf_gpu_create(1, 2, &engine));
    RfFold request = {.slot = 1, .count = 1, .samples = {40u << 20}, .offset = 40, .reset = 1};
    assert(rf_gpu_submit(engine, &request, 1) == RF_ARGUMENT);
    request.slot = 0;
    assert(rf_gpu_submit(engine, &request, 3) == RF_ARGUMENT);
    request.count = 17;
    assert(rf_gpu_submit(engine, &request, 1) == RF_ARGUMENT);
    uint32_t id = 1;
    RfSummary result;
    assert(rf_gpu_gather(engine, &id, 1, &result) == RF_ARGUMENT);
    id = 0;
    assert(rf_gpu_gather(engine, &id, 1, &result) == RF_EMPTY);
    assert(rf_gpu_destroy(engine) == RF_EMPTY);

    check(rf_gpu_create(1, 2, &engine));
    request.count = 1;
    check(rf_gpu_submit(engine, &request, 1));
    ++request.header;
    request.reset = 0;
    check(rf_gpu_submit(engine, &request, 1));
    assert(rf_gpu_sync(engine) == RF_LAYOUT);
    assert(rf_gpu_destroy(engine) == RF_LAYOUT);

    check(rf_gpu_create(1, 1, &engine));
    request.reset = 1;
    request.samples[0] = 39u << 20;
    check(rf_gpu_submit(engine, &request, 1));
    memset(&result, 0xab, sizeof(result));
    assert(rf_gpu_gather(engine, &id, 1, &result) == RF_RANGE);
    assert(result.first_length == 0xabab);
    assert(rf_gpu_destroy(engine) == RF_RANGE);

    check(rf_gpu_create(1, 257, &engine));
    RfFold overflow[257] = {0};
    for (unsigned i = 0; i < 257; ++i) {
        overflow[i].count = 16;
        overflow[i].reset = !i;
        for (unsigned k = 0; k < 16; ++k) overflow[i].samples[k] = 0xffffffffu;
    }
    check(rf_gpu_submit(engine, overflow, 257));
    assert(rf_gpu_destroy(engine) == RF_RANGE);
}

int main(void) {
    assert(rf_gpu_abi_v1(sizeof(RfFold), sizeof(RfSummary)) == 0);
    assert(rf_gpu_abi_v1(sizeof(RfFold) - 1, sizeof(RfSummary)) == RF_LAYOUT);
    assert(rf_gpu_abi_v1(sizeof(RfFold), sizeof(RfSummary) + 1) == RF_LAYOUT);
    exercise();
    reused_slot();
    failures();
    puts("Ordered fold and failure tests passed");
}

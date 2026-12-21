// Device service capacity with batched snapshots and slot reuse. Generate
// requests before timing and audit every returned count after timing.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "folds.h"

typedef struct {
    uint32_t count[2];
    uint64_t bytes[2];
} Audit;

static void check(int result) {
    if (result) {
        fprintf(stderr, "%s (%d)\n", rf_gpu_error(result), result);
        exit(1);
    }
}

static uint32_t number(const char *arg, uint32_t min, uint32_t max) {
    char *end;
    unsigned long value = strtoul(arg, &end, 10);
    if (!arg[0] || *end || value < min || value > max) {
        fprintf(stderr, "expected %u..%u, got '%s'\n", min, max, arg);
        exit(1);
    }
    return value;
}

static void *reserve(size_t n, size_t width) {
    void *p = calloc(n ? n : 1, width);
    if (!p) {
        perror("calloc");
        exit(1);
    }
    return p;
}

static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(1);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static uint32_t pick(uint32_t limit) {
    static uint32_t seed = 42;
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    return ((uint64_t)seed * limit) >> 32;
}

static void generate(RfFold *f, Audit *a, uint32_t slot, unsigned reset) {
    f->slot = slot;
    f->count = 16;
    f->header = slot & 1 ? 20 : 8;
    f->offset = (slot & 2 ? 40 : 20) + f->header;
    f->reset = reset;
    if (reset) memset(a, 0, sizeof(*a));
    for (unsigned i = 0; i < 16; ++i) {
        uint32_t r = pick(100);
        uint32_t length = (r < 50 ? 100 : r < 70 ? 250 : r < 80 ? 500 : r < 90 ? 622 : 1518) - 18;
        if ((slot & 1) && pick(1024) < 7) length = f->offset;
        uint32_t d = pick(2), gap = reset && i == 0 ? 0 : pick(9200);
        f->samples[i] = gap | (length << 20) | ((1 - d) << 31);
        ++a->count[d];
        a->bytes[d] += length;
    }
}

static void verify(const Audit *a, const RfSummary *r) {
    for (unsigned d = 0; d < 2; ++d) {
        uint64_t bytes = r->varying ? r->dir[d].bytes : (uint64_t)r->counts[d] * r->first_length;
        if (r->counts[d] != a->count[d] || bytes != a->bytes[d]) {
            fprintf(stderr, "incorrect directional count or byte total\n");
            exit(1);
        }
    }
}

static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s slots batch submissions folds_per_read_or_zero\n", argv[0]);
        return 2;
    }
    uint32_t slots = number(argv[1], 1, 2000000);
    uint32_t batch = number(argv[2], 1, 65536);
    uint32_t repeats = number(argv[3], 1, 16777216 / batch);
    uint32_t period = number(argv[4], 0, 16777216);
    uint32_t total = batch * repeats, reads = period ? total / period : 0;
    RfFold *warmup = reserve(batch, sizeof(*warmup));
    RfFold *inputs = reserve(total, sizeof(*inputs));
    Audit *expected = reserve(slots, sizeof(*expected));
    Audit *snapshots = reserve(reads, sizeof(*snapshots));
    uint32_t *ids = reserve(reads, sizeof(*ids));
    RfSummary *returned = reserve(reads, sizeof(*returned));
    RfSummary *final = reserve(batch, sizeof(*final));
    uint32_t *final_ids = reserve(batch, sizeof(*final_ids));
    uint64_t *latencies = reserve(repeats, sizeof(*latencies));
    unsigned char *renew = reserve(slots, 1);
    void *engine;
    uint64_t setup = now();
    check(rf_gpu_create(slots, batch, &engine));
    double setup_ms = (now() - setup) / 1e6;
    for (uint32_t i = 0; i < slots; i += batch) {
        uint32_t n = slots - i < batch ? slots - i : batch;
        for (uint32_t j = 0; j < n; ++j) generate(&warmup[j], &expected[i+j], i+j, 1);
        check(rf_gpu_submit(engine, warmup, n));
    }
    check(rf_gpu_sync(engine));
    for (uint32_t i = 0; i < total; i += batch) {
        for (uint32_t j = 0; j < batch; ++j) {
            uint32_t id = pick(slots);
            generate(&inputs[i+j], &expected[id], id, renew[id]);
            renew[id] = 0;
        }
        if (period) {
            for (uint32_t k = i / period; k < (i + batch) / period; ++k) {
                uint32_t id = inputs[(k + 1) * period - 1].slot;
                ids[k] = id;
                snapshots[k] = expected[id];
                renew[id] = 1;
            }
        }
    }

    // Only the service loop is timed. Inputs are ordinary pageable RAM.
    uint64_t started = now();
    for (uint32_t i = 0; i < total; i += batch) {
        uint64_t before = now();
        check(rf_gpu_submit(engine, inputs + i, batch));
        if (period) {
            uint32_t off = i / period, count = (i + batch) / period - off;
            if (count) check(rf_gpu_gather(engine, ids + off, count, returned + off));
        }
        latencies[i / batch] = now() - before;
    }
    uint64_t queued = now();
    check(rf_gpu_sync(engine));
    uint64_t end = now();

    uint64_t download = 0;
    for (uint32_t i = 0; i < slots; i += batch) {
        uint32_t n = slots - i < batch ? slots - i : batch;
        for (uint32_t j = 0; j < n; ++j) final_ids[j] = i + j;
        uint64_t before = now();
        check(rf_gpu_gather(engine, final_ids, n, final));
        download += now() - before;
        for (uint32_t j = 0; j < n; ++j) verify(&expected[i+j], &final[j]);
    }
    for (uint32_t j = 0; j < reads; ++j) verify(&snapshots[j], &returned[j]);
    check(rf_gpu_destroy(engine));
    qsort(latencies, repeats, sizeof(*latencies), compare);
    double seconds = (end - started) / 1e9;
    printf("{\"slots\":%u,\"batch\":%u,\"submissions\":%u,\"folds\":%u,\"packets\":%u,"
           "\"folds_per_read\":%u,\"snapshots\":%u,\"setup_ms\":%.3f,\"wall_ms\":%.3f,"
           "\"million_folds_s\":%.3f,\"mpps\":%.3f,\"service_p50_us\":%.3f,"
           "\"service_p99_us\":%.3f,\"service_max_us\":%.3f,\"drain_us\":%.3f,"
           "\"final_read_ms\":%.3f,\"verified\":true}\n",
           slots, batch, repeats, total, total * 16, period, reads, setup_ms, seconds * 1e3,
           total / seconds / 1e6, total * 16 / seconds / 1e6, latencies[(repeats-1)/2] / 1e3,
           latencies[(99 * repeats - 1)/100] / 1e3, latencies[repeats-1] / 1e3,
           (end - queued) / 1e3, download / 1e6);
    free(warmup);
    free(inputs);
    free(expected);
    free(snapshots);
    free(ids);
    free(returned);
    free(final);
    free(final_ids);
    free(latencies);
    free(renew);
}

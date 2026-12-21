// Standalone ordered grouping benchmark. Does not open a NIC or export CSV.
#include <cuda.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "../stream_packet.h"
#include "ordered.h"

_Static_assert(sizeof(Packet) == 64 && sizeof(Row) == ROW_BYTES, "host/device layout");

static void check(CUresult rc, const char *call) {
    if (rc == CUDA_SUCCESS) return;
    const char *error = "unknown";
    cuGetErrorString(rc, &error);
    fprintf(stderr, "%s: %s (%d)\n", call, error, rc);
    exit(1);
}
#define CUDA(call) check((call), #call)

static U64 now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) exit(1);
    return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static U32 number(const char *arg, U32 limit) {
    char *end;
    unsigned long value = strtoul(arg, &end, 10);
    if (!value || value > limit || *end) {
        fprintf(stderr, "Expected integer in 1..%u, got '%s'\n", limit, arg);
        exit(1);
    }
    return value;
}

static void *reserve(size_t n, size_t width) {
    void *p = calloc(n, width);
    if (!p) {
        perror("calloc");
        exit(1);
    }
    return p;
}

static U32 random_below(U32 *seed, U32 bound) {
    U32 x = *seed;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *seed = x;
    return ((U64)x * bound) >> 32;
}

// Generate only descriptors, outside the timed interval. Reuse the wire
// generator's TCP exchange and header lengths. A single random source
// deliberately permits a key to appear repeatedly within a batch.
static void generate(Packet *packets, U32 *oracle, U32 n, U32 keys) {
    struct Progress { U64 ordinal, bytes[2]; };
    struct Progress *flows = reserve(keys, sizeof(*flows));
    U32 seed = 42;
    for (U32 j = 0; j < keys; ++j) flows[j].ordinal = random_below(&seed, SESSION_PACKETS);
    for (U32 i = 0; i < n; ++i) {
        U32 choice = random_below(&seed, 2 * keys);
        U32 id = choice / 2, reverse = choice % 2, bucket = random_below(&seed, 100);
        U32 size = bucket < 50 ? 100 : bucket < 70 ? 250 : bucket < 80 ? 500 :
                   bucket < 90 ? 622 : 1518;
        struct Progress *flow = &flows[id];
        int tcp = id & 1, v6 = id & 2;
        struct segment s = tcp ? session_segment(id, flow->ordinal, size - 4, reverse,
                                                  flow->bytes[0], flow->bytes[1])
                               : (struct segment){size - 4, reverse, 0, 0, 0};
        ++flow->ordinal;
        uint8_t frame[1518] = {0};
        U32 payload = build_frame(frame, (struct ether_header){0}, MIXED_SESSIONS, id, s);
        flow->bytes[s.reverse] += payload;
        Packet *p = &packets[i];
        *p = (Packet){
            .key = {.proto = tcp ? 6 : 17, .family = v6 ? 6 : 4},
            .us = (U64)i * 4 / 261, .seq = s.seq, .ack = s.ack, .length = s.size - 14,
            .payload = payload, .window = tcp ? 8192 : 0, .flags = s.flags, .ttl = 64
        };
        const uint8_t *ip = frame + 14;
        const uint8_t *ports = ip + (v6 ? 40 : 20);
        size_t addr = v6 ? 16 : 4;
        memcpy(p->key.src, ports - 2 * addr, addr);
        memcpy(p->key.dst, ports - addr, addr);
        memcpy(&p->key.sport, ports, 2);
        memcpy(&p->key.dport, ports + 2, 2);
        oracle[i] = (id << 1) | s.reverse; // Never copied to the device.
    }
    free(flows);
}

static int compare_keys(const void *a, const void *b) {
    return memcmp(a, b, sizeof(Key));
}

static int compare_times(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

// Direct-index oracle independent of device hashing, ownership, ordering,
// direction choice and packet grouping. Compare every state byte after drain.
static void verify(Row *received, U32 count, const Packet *packets, const U32 *oracle,
                   U32 keys, U32 n, U32 laps, U64 period) {
    Row *expected = reserve(keys, sizeof(Row));
    unsigned char *first = reserve(keys, 1);
    for (U32 lap = 0; lap < laps; ++lap) {
        for (U32 i = 0; i < n; ++i) {
            U32 id = oracle[i] / 2, reverse = oracle[i] & 1;
            Row *row = &expected[id];
            if (!row->all.length.n) {
                row->first = packets[i].key;
                first[id] = reverse;
            }
            accumulate(row, &packets[i], lap * period, reverse ^ first[id]);
        }
    }
    U32 live = 0;
    for (U32 j = 0; j < keys; ++j) {
        if (expected[j].all.length.n) expected[live++] = expected[j];
    }
    if (live != count) {
        fprintf(stderr, "Expected %u rows, received %u\n", live, count);
        exit(1);
    }
    qsort(expected, count, sizeof(Row), compare_keys);
    qsort(received, count, sizeof(Row), compare_keys);
    for (U32 j = 0; j < count; ++j) {
        if (memcmp(&expected[j], &received[j], sizeof(Row))) {
            fprintf(stderr, "State mismatch at sorted row %u, expected %llu packets, got %llu\n",
                    j, expected[j].all.length.n, received[j].all.length.n);
            exit(1);
        }
    }
    free(first);
    free(expected);
}

typedef struct {
    CUdeviceptr packets;
    CUevent start, uploaded, begin, classified, done;
} Slot;

typedef struct {
    CUstream copy, compute;
    CUfunction classify, reduce;
    CUdeviceptr cells, rows, status, owners, links;
    U32 keys, mask;
    Slot slots[2];
} Pipeline;

static CUdeviceptr allocate(size_t bytes) {
    CUdeviceptr p;
    CUDA(cuMemAlloc(&p, bytes));
    return p;
}

static void reset(Pipeline *p) {
    CUDA(cuMemsetD8Async(p->cells, 0, (p->mask + 1) * sizeof(Cell), p->compute));
    CUDA(cuMemsetD8Async(p->rows, 0, p->keys * sizeof(Row), p->compute));
    CUDA(cuMemsetD8Async(p->status, 0, sizeof(Status), p->compute));
    CUDA(cuStreamSynchronize(p->compute));
}

static void submit(Pipeline *p, Slot *s, Packet *packets, U32 n, U64 epoch) {
    CUDA(cuEventRecord(s->start, p->copy));
    CUDA(cuMemcpyHtoDAsync(s->packets, packets, n * sizeof(Packet), p->copy));
    CUDA(cuEventRecord(s->uploaded, p->copy));
    CUDA(cuStreamWaitEvent(p->compute, s->uploaded, 0));
    // Both kernels share the same ordered compute stream across slots.
    U32 grid = (n + 127) / 128;
    void *assign[] = {&s->packets, &n, &p->cells, &p->mask, &p->rows,
                      &p->owners, &p->links, &p->status};
    void *reduce[] = {&s->packets, &n, &p->cells, &p->rows, &p->keys,
                      &p->owners, &p->links, &p->status, &epoch};
    CUDA(cuEventRecord(s->begin, p->compute));
    CUDA(cuLaunchKernel(p->classify, grid, 1, 1, 128, 1, 1, 0, p->compute, assign, NULL));
    CUDA(cuEventRecord(s->classified, p->compute));
    CUDA(cuLaunchKernel(p->reduce, grid, 1, 1, 128, 1, 1, 0, p->compute, reduce, NULL));
    CUDA(cuEventRecord(s->done, p->compute));
}

typedef struct {
    double upload, classify, reduce;
    double *latency;
    U32 samples;
} Times;

static double elapsed(CUevent start, CUevent end) {
    float ms;
    CUDA(cuEventElapsedTime(&ms, start, end));
    return (double)ms * 1000;
}

static void retire(Slot *s, Times *times) {
    CUDA(cuEventSynchronize(s->done));
    times->upload += elapsed(s->start, s->uploaded);
    times->classify += elapsed(s->begin, s->classified);
    times->reduce += elapsed(s->classified, s->done);
    times->latency[times->samples++] = elapsed(s->start, s->done);
}

int main(int argc, char **argv) {
    if (argc != 7) {
        fprintf(stderr, "usage: %s ordered.cubin keys packets_per_lap laps batch depth\n", argv[0]);
        return 2;
    }
    U32 keys = number(argv[2], 1000000), n = number(argv[3], 1u << 24);
    U32 laps = number(argv[4], 128), batch = number(argv[5], n), depth = number(argv[6], 2);
    U32 slots = 2;
    while (slots < keys * 2) slots *= 2;
    U32 batches = ((n + batch - 1) / batch) * laps;
    if (batches > (1u << 22)) {
        fprintf(stderr, "Too many latency samples\n");
        return 2;
    }
    U64 total = (U64)n * laps, period = (U64)n * 4 / 261 + 1;
    U64 setup = now_ns();
    CUDA(cuInit(0));
    int driver;
    CUdevice device;
    CUcontext context;
    CUmodule module;
    char name[256];
    CUDA(cuDriverGetVersion(&driver));
    CUDA(cuDeviceGet(&device, 0));
    CUDA(cuDeviceGetName(name, sizeof(name), device));
    CUDA(cuDevicePrimaryCtxRetain(&context, device));
    CUDA(cuCtxSetCurrent(context));
    CUDA(cuModuleLoad(&module, argv[1]));
    CUdeviceptr layout;
    size_t size;
    U32 row_bytes;
    CUDA(cuModuleGetGlobal(&layout, &size, module, "row_bytes"));
    if (size != sizeof(row_bytes)) return 1;
    CUDA(cuMemcpyDtoH(&row_bytes, layout, sizeof(row_bytes)));
    if (row_bytes != sizeof(Row)) {
        fprintf(stderr, "Expected %zu-byte rows, module uses %u bytes\n", sizeof(Row), row_bytes);
        return 1;
    }
    Pipeline p = {.keys = keys, .mask = slots - 1};
    CUDA(cuModuleGetFunction(&p.classify, module, "classify"));
    CUDA(cuModuleGetFunction(&p.reduce, module, "reduce"));
    CUDA(cuStreamCreate(&p.copy, CU_STREAM_NON_BLOCKING));
    CUDA(cuStreamCreate(&p.compute, CU_STREAM_NON_BLOCKING));
    Packet *corpus;
    CUDA(cuMemAllocHost((void **)&corpus, n * sizeof(Packet)));
    U32 *oracle = reserve(n, sizeof(U32));
    p.cells = allocate(slots * sizeof(Cell));
    p.rows = allocate(keys * sizeof(Row));
    p.status = allocate(sizeof(Status));
    p.owners = allocate(batch * sizeof(U32));
    p.links = allocate((batch + 1) * sizeof(U32));
    for (U32 j = 0; j < depth; ++j) {
        Slot *s = &p.slots[j];
        s->packets = allocate(batch * sizeof(Packet));
        CUDA(cuEventCreate(&s->start, 0));
        CUDA(cuEventCreate(&s->uploaded, 0));
        CUDA(cuEventCreate(&s->begin, 0));
        CUDA(cuEventCreate(&s->classified, 0));
        CUDA(cuEventCreate(&s->done, 0));
    }
    size_t device_bytes = slots * sizeof(Cell) + keys * sizeof(Row) + sizeof(Status)
                        + (2 * batch + 1) * sizeof(U32) + depth * batch * sizeof(Packet);
    double setup_ms = (now_ns() - setup) / 1e6;
    generate(corpus, oracle, n, keys);
    reset(&p);
    submit(&p, &p.slots[0], corpus, batch, 0);
    CUDA(cuStreamSynchronize(p.compute));
    reset(&p);
    Times times = {.latency = reserve(batches, sizeof(double))};
    U32 queued = 0;
    U64 start = now_ns();
    for (U32 lap = 0; lap < laps; ++lap) {
        for (U32 i = 0; i < n; i += batch) {
            Slot *s = &p.slots[queued % depth];
            if (queued >= depth) retire(s, &times);
            submit(&p, s, corpus + i, n - i < batch ? n - i : batch, lap * period);
            ++queued;
        }
    }
    U64 submitted = now_ns();
    while (times.samples < queued) retire(&p.slots[times.samples % depth], &times);
    U64 end = now_ns();
    Status status;
    CUDA(cuMemcpyDtoH(&status, p.status, sizeof(Status)));
    if (status.failed || status.rows > keys) {
        fprintf(stderr, "Device grouping failed\n");
        return 1;
    }
    Row *rows = reserve(status.rows, sizeof(Row));
    U64 readback = now_ns();
    CUDA(cuMemcpyDtoH(rows, p.rows, status.rows * sizeof(Row)));
    double download_ms = (now_ns() - readback) / 1e6;
    verify(rows, status.rows, corpus, oracle, keys, n, laps, period);
    qsort(times.latency, batches, sizeof(double), compare_times);
    double wall_us = (end - start) / 1e3;
    printf("{\"gpu\":\"%s\",\"cuda_driver\":%d,\"keys\":%u,\"seen\":%u,\"batch\":%u,\"depth\":%u,"
           "\"packets_per_lap\":%u,\"laps\":%u,\"packets\":%llu,\"batches\":%u,"
           "\"row_bytes\":%u,\"device_bytes\":%zu,\"pinned_bytes\":%zu,\"setup_ms\":%.3f,"
           "\"wall_ms\":%.3f,\"mpps\":%.3f,\"upload_ms\":%.3f,\"upload_GBps\":%.3f,"
           "\"classify_ms\":%.3f,\"reduce_ms\":%.3f,\"batch_p50_us\":%.3f,\"batch_p99_us\":%.3f,"
           "\"batch_max_us\":%.3f,\"drain_us\":%.3f,\"download_ms\":%.3f,\"verified\":true}\n",
           name, driver, keys, status.rows, batch, depth, n, laps, total, batches,
           row_bytes, device_bytes, n * sizeof(Packet), setup_ms, wall_us / 1e3, total / wall_us,
           times.upload / 1e3, total * sizeof(Packet) / (times.upload * 1e3),
           times.classify / 1e3, times.reduce / 1e3, times.latency[(batches - 1) / 2],
           times.latency[(99 * batches - 1) / 100], times.latency[batches - 1],
           (end - submitted) / 1e3, download_ms);
    free(times.latency);
    free(rows);
    free(oracle);
    CUDA(cuMemFreeHost(corpus));
    for (U32 j = 0; j < depth; ++j) {
        Slot *s = &p.slots[j];
        CUDA(cuEventDestroy(s->start));
        CUDA(cuEventDestroy(s->uploaded));
        CUDA(cuEventDestroy(s->begin));
        CUDA(cuEventDestroy(s->classified));
        CUDA(cuEventDestroy(s->done));
        CUDA(cuMemFree(s->packets));
    }
    CUDA(cuMemFree(p.links));
    CUDA(cuMemFree(p.owners));
    CUDA(cuMemFree(p.status));
    CUDA(cuMemFree(p.rows));
    CUDA(cuMemFree(p.cells));
    CUDA(cuStreamDestroy(p.compute));
    CUDA(cuStreamDestroy(p.copy));
    CUDA(cuModuleUnload(module));
    CUDA(cuDevicePrimaryCtxRelease(device));
}

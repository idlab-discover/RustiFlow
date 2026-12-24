// Tier 2 Ethernet source for an isolated test cable.
// Randomized flows with batched doorbells. Stream TX assigns each flow to one worker.
#define _GNU_SOURCE
#include "stream_packet.h"
#include <errno.h>
#include <inttypes.h>
#include <infiniband/verbs.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { BATCH = 32, DEPTH = 1024, MAX_WORKERS = 32, MAX_SECONDS = 3600, MAX_PPS = 1200000000 };
_Static_assert((uint64_t)MAX_PPS * MAX_SECONDS + MAX_WORKERS * BATCH <=
               (UINT64_C(1) << TAG_ORDINAL_BITS), "fixed UDP tags must cover the entire run");
#ifdef RUSTIFLOW_EMPW
#include "empw.h"
#else
enum { FRAMES_PER_WQE = 1 };
#endif

struct worker {
    struct ibv_cq *cq;
    struct ibv_qp *qp;
    uint64_t *counts;
    uint64_t *eligible;
    uint64_t sent, completed, completion_events;
    uint64_t finish, drain_ns;
    unsigned cpu, rng;
    pthread_t thread;
#ifdef RUSTIFLOW_EMPW
    struct empw_queue empw;
#endif
};

static struct worker workers[MAX_WORKERS];
static struct ibv_mr *mr;
static unsigned size, stride, flows, templates, nworkers, seconds;
static unsigned hot_percent;
static enum packet_profile profile;
static unsigned session_packets = SESSION_PACKETS;
static enum window_profile windows;
static const char *const window_names[] = {
    [FIXED_WINDOW] = "fixed", [ENDPOINT_WINDOWS] = "endpoint",
    [SLIDING_WINDOWS] = "sliding", [ZERO_WINDOWS] = "zero"
};
static enum option_profile options;
static const char *const option_names[] = {
    [NO_OPTIONS] = "none", [MSS_OPTIONS] = "mss", [TIMESTAMP_OPTIONS] = "timestamp"
};
static int tagged;
static struct ether_header eth;
static uint64_t *payloads;
static struct tagged_udp *udp_headers;
static unsigned mix[100];
static uint64_t pps, bytes_per_second, start;
static pthread_barrier_t ready;

static void die(const char *what) {
    perror(what);
    exit(1);
}

static uint64_t now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) die("clock_gettime");
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static unsigned number(const char *text, unsigned min, unsigned max) {
    char *end;
    errno = 0;
    unsigned long val = strtoul(text, &end, 10);
    if (errno || *text < '0' || *text > '9' || *end || val < min || val > max) {
        fprintf(stderr, "invalid argument: %s\n", text);
        exit(1);
    }
    return val;
}

// A limit may apply to an ancestor while this worker's cgroup is unlimited.
static uint64_t cgroup_room(const char *root, const char *group, uint64_t available) {
    for (int n = strlen(group);; ) {
        char path[PATH_MAX + 64];
        int len = snprintf(path, sizeof(path), "%s%.*s", root, n, group);
        if (len < 0 || (size_t)len + sizeof("/memory.current") > sizeof(path)) return 0;
        strcpy(path + len, "/memory.max");
        FILE *file = fopen(path, "r");
        if (file) {
            uint64_t limit, used;
            int finite = fscanf(file, "%" SCNu64, &limit) == 1;
            fclose(file);
            if (finite) {
                strcpy(path + len, "/memory.current");
                file = fopen(path, "r");
                if (!file) return 0;
                int ok = fscanf(file, "%" SCNu64, &used) == 1;
                fclose(file);
                if (!ok || used >= limit) return 0;
                if (limit - used < available) available = limit - used;
            }
        } else if (errno != ENOENT) {
            return 0;
        }
        if (!n) return available;
        while (n && group[--n] != '/') {}
    }
}

static uint64_t available_memory(void) {
    char line[PATH_MAX];
    uint64_t kib = 0;
    FILE *file = fopen("/proc/meminfo", "r");
    if (!file) die("read /proc/meminfo");
    while (fgets(line, sizeof(line), file))
        if (sscanf(line, "MemAvailable: %" SCNu64, &kib) == 1) break;
    fclose(file);
    uint64_t available = kib * 1024;
    file = fopen("/proc/self/cgroup", "r");
    if (file) {
        while (fgets(line, sizeof(line), file)) {
            if (strncmp(line, "0::/", 4)) continue;
            char *end = strchr(line, '\n');
            if (!end) {
                available = 0;
                break;
            }
            *end = 0;
            const char *group = strstr(line, "/..") ? "" : line + 3;
            available = cgroup_room("/sys/fs/cgroup", group, available);
            break;
        }
        fclose(file);
    }
    return available;
}

static uint64_t allocation_budget(uint64_t available) {
    uint64_t cap = UINT64_C(12) << 30;
    if (cap > SIZE_MAX) cap = SIZE_MAX;
    return available / 3 < cap ? available / 3 : cap;
}

static uint64_t allocation_bytes(size_t slots, int dynamic) {
    uint64_t bytes = (uint64_t)slots * stride + (uint64_t)nworkers * templates * sizeof(uint64_t);
    if (dynamic) bytes += templates * sizeof(*payloads);
    else if (tagged) bytes += flows * sizeof(*udp_headers);
    if (profile == MIXED_SESSIONS)
        bytes += nworkers * (flows / nworkers + 1) * sizeof(uint64_t);
    return bytes;
}

// Parse the controller's Ethernet lengths including FCS and packet shares.
static void parse_mix(char *text) {
    unsigned used = 0;
    for (char *item = strtok(text, ","); item; item = strtok(NULL, ",")) {
        char *weight = strchr(item, 'x');
        if (!weight || used >= 100) {
            fprintf(stderr, "expected frame_bytes x packet_percent\n");
            exit(1);
        }
        *weight++ = 0;
        // Ethernet + IPv6 + TCP + FCS and either one byte or a full tag.
        unsigned minimum = (tagged ? 86 : 79) + (options == TIMESTAMP_OPTIONS ? 12 : 0);
        unsigned len = number(item, minimum, 9018) - 4;
        unsigned n = number(weight, 1, 100 - used);
        if (len > size) size = len;
        while (n--) mix[used++] = len;
    }
    if (used != 100) {
        fprintf(stderr, "frame percentages must sum to 100\n");
        exit(1);
    }
    if (size < max_stream_header(options)) size = max_stream_header(options);
    // When control packets replace data, pace the actual Ethernet bytes.
    uint64_t total = 0;
    for (unsigned i = 0; i < used; i++)
        total += mix[i] + 24; // FCS, preamble and interframe gap
    bytes_per_second = pps * total / used;
}

static inline uint32_t random_value(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *state = x;
}

static uint32_t worker_seed(unsigned worker, uint32_t seed) {
    if (!seed) return 0x9e3779b9u * (worker + 1);
    return 1 + (seed - 1 + UINT64_C(0x9e3779b9) * worker) % UINT32_MAX;
}

// Xorshift32 visits 1..UINT32_MAX. Partition the remaining values evenly.
static inline unsigned hot_tuple(uint32_t choice, uint32_t cutoff, unsigned count) {
    if (choice <= cutoff) return 0;
    return 1 + (uint64_t)(choice - cutoff - 1) * (count - 1) / (UINT32_MAX - cutoff);
}

static void setup(struct worker *w, struct ibv_pd *pd) {
    w->counts = calloc(templates, sizeof(uint64_t));
    if (!w->counts) die("counts");
    if (profile == MIXED_SESSIONS) {
        w->eligible = calloc(flows / nworkers + 1, sizeof(uint64_t));
        if (!w->eligible) die("session spacing");
    }
    w->cq = ibv_create_cq(pd->context, DEPTH, NULL, NULL, 0);
    if (!w->cq) die("cq");
#ifdef RUSTIFLOW_EMPW
    w->qp = empw_open(&w->empw, pd, w->cq);
#else
    struct ibv_qp_init_attr qa = {.send_cq = w->cq,
                                  .recv_cq = w->cq,
                                  .qp_type = IBV_QPT_RAW_PACKET,
                                  .cap = {.max_send_wr = DEPTH, .max_send_sge = 1}};
    w->qp = ibv_create_qp(pd, &qa);
#endif
    if (!w->qp) die("qp");
    struct ibv_qp_attr a = {.port_num = 1};
    const enum ibv_qp_state states[] = {IBV_QPS_INIT, IBV_QPS_RTR, IBV_QPS_RTS};
    for (int i = 0; i < 3; i++) {
        a.qp_state = states[i];
        if (ibv_modify_qp(w->qp, &a, IBV_QP_STATE | (i == 0 ? IBV_QP_PORT : 0))) die("qp state");
    }
}

// A successful signaled WR retires the ordered batch on this QP. Physical
// delivery still has to be checked with port counters and receiver output.
static int retire(struct worker *w, const struct ibv_wc *wc) {
    if (wc->status != IBV_WC_SUCCESS || wc->wr_id != w->completed + BATCH ||
        wc->wr_id > w->sent)
        return 0;
    w->completed = wc->wr_id;
    w->completion_events++;
    return 1;
}

static void reap(struct worker *w, uint64_t deadline) {
    struct ibv_wc wc[16];
    int n = ibv_poll_cq(w->cq, 16, wc);
    if (n < 0 || (!n && now() > deadline)) {
        fprintf(stderr, "TX completion %s on CPU %u, completed %" PRIu64 ", sent %" PRIu64 "\n",
                n < 0 ? "poll failed" : "timeout", w->cpu, w->completed, w->sent);
        exit(1);
    }
    for (int i = 0; i < n; i++) {
        if (!retire(w, &wc[i])) {
            fprintf(stderr, "invalid TX completion on CPU %u: %s, ID %" PRIu64
                            ", completed %" PRIu64 ", sent %" PRIu64 "\n",
                    w->cpu, ibv_wc_status_str(wc[i].status), wc[i].wr_id,
                    w->completed, w->sent);
            exit(1);
        }
    }
}

// At most DEPTH sends can be outstanding, retired in BATCH order.
static inline uint8_t *packet_slot(unsigned worker, uint64_t position) {
    size_t slot = worker * DEPTH + position % DEPTH;
    return (uint8_t *)mr->addr + stride * slot;
}

static void *send_loop(void *arg) {
    struct worker *w = arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(w->cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set)) die("CPU pin");
    struct ibv_sge scatter[BATCH];
    for (unsigned i = 0; i < BATCH; i++)
        scatter[i] = (struct ibv_sge){.length = size, .lkey = mr->lkey};
#ifndef RUSTIFLOW_EMPW
    struct ibv_send_wr wr[BATCH], *bad;
    for (unsigned i = 0; i < BATCH; i++) {
        wr[i] = (struct ibv_send_wr){.sg_list = &scatter[i],
                                     .num_sge = 1,
                                     .opcode = IBV_WR_SEND,
                                     .send_flags = i == BATCH - 1 ? IBV_SEND_SIGNALED : 0,
                                     .next = i == BATCH - 1 ? NULL : &wr[i + 1]};
    }
#endif
    // The main thread sets the common start after every worker has pinned.
    pthread_barrier_wait(&ready);
    pthread_barrier_wait(&ready);
    uint64_t end = start + (uint64_t)seconds * 1000000000;
    uint64_t deadline = end + 2000000000;
    uint32_t x = w->rng;
    uint32_t cutoff = (uint64_t)UINT32_MAX * hot_percent / 100;
    unsigned worker = w - workers;
    unsigned first = flows * worker / nworkers;
    unsigned owned = flows * (worker + 1) / nworkers - first;
    unsigned mtu = size > ETH_FRAME_LEN ? size - ETH_HLEN : ETH_DATA_LEN;
    unsigned spacing = owned < 128 ? owned / 2 : 64;
    uint64_t wire = 0;
    for (;;) {
        uint64_t units = profile == MIXED_SESSIONS ? wire : w->sent;
        uint64_t rate = profile == MIXED_SESSIONS ? bytes_per_second : pps;
        uint64_t target = start + ((__uint128_t)units * nworkers * 1000000000) / rate;
        while (w->sent - w->completed >= DEPTH)
            reap(w, deadline);
        uint64_t t;
        while ((t = now()) < target && t < end) {
        }
        if (t >= end) break;
        if (cutoff) {
            for (unsigned i = 0; i < BATCH; i++) {
                unsigned id = hot_tuple(random_value(&x), cutoff, flows);
                w->counts[id]++;
                scatter[i].addr = (uintptr_t)mr->addr + (size_t)stride * id;
            }
        } else for (unsigned i = 0; i < BATCH; i++) {
            uint64_t choice = random_value(&x);
            if (payloads) {
                unsigned pick = (choice * (2 * owned)) >> 32;
                if (w->eligible) {
                    // A control exchange needs time between opposite directions.
                    // Exclude the last few tuples, keeping at least half the
                    // worker's partition eligible even on very small runs.
                    uint64_t position = w->sent + i;
                    while (w->eligible[pick / 2] > position)
                        pick = ((uint64_t)random_value(&x) * (2 * owned)) >> 32;
                    w->eligible[pick / 2] = position + spacing + 1;
                }
                unsigned id = first + pick / 2, reverse = pick & 1;
                unsigned bytes = mix[((uint64_t)random_value(&x) * 100) >> 32];
                struct segment seg;
                uint16_t window = 8192;
                if (profile == MIXED_SESSIONS && (id & 1)) {
                    uint64_t ordinal = w->counts[id] + w->counts[id + flows];
                    seg = sized_session_segment(id, ordinal, bytes, reverse, payloads[id],
                                                payloads[id + flows], session_packets);
                    window = advertised_window(windows, seg.reverse, ordinal & (session_packets - 1));
                } else {
                    seg = (struct segment){bytes, reverse, 1 + payloads[id + reverse * flows],
                                           1 + payloads[id + (1 - reverse) * flows], TH_ACK};
                }
                uint8_t *frame = packet_slot(worker, w->sent + i);
                unsigned index = id + seg.reverse * flows;
                unsigned length;
                if (options == NO_OPTIONS) {
                    length = build_window_frame(frame, eth, profile, id, seg, window);
                } else {
                    unsigned peer = id + (1 - seg.reverse) * flows;
                    length = build_option_frame(frame, eth, profile, id, &seg, window, options,
                                                mtu, w->counts[index], w->counts[peer]);
                }
                if (tagged)
                    tag_payload(frame, id, seg, w->counts[id] + w->counts[id + flows], length);
                payloads[index] += length;
                w->counts[index]++;
                scatter[i].length = seg.size < ETH_ZLEN ? ETH_ZLEN : seg.size;
                wire += scatter[i].length + 24;
                scatter[i].addr = (uintptr_t)frame;
            } else {
                unsigned id = (choice * templates) >> 32;
                w->counts[id]++;
                if (udp_headers) {
                    uint8_t *frame = packet_slot(worker, w->sent + i);
                    tag_udp(frame, &udp_headers[id], id, (w->sent + i) * nworkers + worker);
                    scatter[i].addr = (uintptr_t)frame;
                } else {
                    scatter[i].addr = (uintptr_t)mr->addr + (size_t)stride * id;
                }
            }
        }
#ifdef RUSTIFLOW_EMPW
        int rc = empw_send(&w->empw, scatter, w->sent);
        if (rc) {
            errno = rc;
            die("post eMPW");
        }
#else
        wr[BATCH - 1].wr_id = w->sent + BATCH;
        int rc = ibv_post_send(w->qp, wr, &bad);
        if (rc) {
            errno = rc;
            die("post send");
        }
#endif
        w->sent += BATCH;
    }
    uint64_t drain_start = now();
    while (w->sent != w->completed)
        reap(w, deadline);
    w->finish = now();
    w->drain_ns = w->finish - drain_start;
    return NULL;
}

static void mac(const char *text, uint8_t *dest) {
    if (sscanf(text, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", dest, dest + 1, dest + 2, dest + 3, dest + 4,
               dest + 5) != 6 ||
        dest[0] & 1) {
        fprintf(stderr, "expected unicast MAC\n");
        exit(1);
    }
}

int main(int argc, char **argv) {
    if (argc < 9 || argc > 16 + MAX_WORKERS) {
        fprintf(stderr, "verbs_tx DEVICE SRC_MAC DST_MAC FRAME_BYTES FLOWS PPS SECONDS "
                        "[tcp-pairs|mixed-pairs|mixed-streams|mixed-sessions] [--tagged] "
                        "[--session-packets N] [--windows PROFILE] [--tcp-options PROFILE] CPU...\n"
                        "Untagged fixed UDP accepts [--seed 1..4294967295] "
                        "[--hot-percent 1..99] before CPU IDs.\n");
        return 2;
    }
    mac(argv[2], eth.ether_shost);
    mac(argv[3], eth.ether_dhost);
    flows = number(argv[5], 1, MAX_FLOWS);
    pps = number(argv[6], 1, MAX_PPS);
    seconds = number(argv[7], 1, MAX_SECONDS);
    if (!strcmp(argv[8], "tcp-pairs")) profile = TCP_PAIRS;
    if (!strcmp(argv[8], "mixed-pairs")) profile = MIXED_PAIRS;
    if (!strcmp(argv[8], "mixed-streams")) profile = MIXED_STREAMS;
    if (!strcmp(argv[8], "mixed-sessions")) profile = MIXED_SESSIONS;
    int dynamic = profile == MIXED_STREAMS || profile == MIXED_SESSIONS;
    unsigned first_cpu = profile == UDP ? 8 : 9;
    uint32_t seed = 0;
    while (first_cpu < (unsigned)argc) {
        const char *option = argv[first_cpu];
        int set_seed = !strcmp(option, "--seed");
        if (!set_seed && strcmp(option, "--hot-percent")) break;
        if (profile != UDP || first_cpu + 1 >= (unsigned)argc || (set_seed ? seed : hot_percent)) {
            fprintf(stderr, "%s requires one value and untagged fixed UDP\n", option);
            return 2;
        }
        if (set_seed)
            seed = number(argv[first_cpu + 1], 1, UINT32_MAX);
        else {
            if (flows < 2) {
                fputs("--hot-percent requires at least two tuples\n", stderr);
                return 2;
            }
            hot_percent = number(argv[first_cpu + 1], 1, 99);
        }
        first_cpu += 2;
    }
    if ((dynamic || profile == UDP) && first_cpu < (unsigned)argc && !strcmp(argv[first_cpu], "--tagged")) {
        if (seed || hot_percent) {
            fputs("--seed and --hot-percent require untagged fixed UDP\n", stderr);
            return 2;
        }
        tagged = 1;
        first_cpu++;
    }
    if (profile == MIXED_SESSIONS && first_cpu + 1 < (unsigned)argc &&
        !strcmp(argv[first_cpu], "--session-packets")) {
        session_packets = number(argv[first_cpu + 1], 32, 4096);
        if (session_packets & (session_packets - 1)) {
            fprintf(stderr, "session packet count must be a power of two\n");
            return 2;
        }
        first_cpu += 2;
    }
    if (profile == MIXED_SESSIONS && first_cpu + 1 < (unsigned)argc &&
        !strcmp(argv[first_cpu], "--windows")) {
        unsigned i = 0;
        const unsigned n = sizeof(window_names) / sizeof(window_names[0]);
        while (i < n && strcmp(argv[first_cpu + 1], window_names[i])) i++;
        if (i == n) {
            fprintf(stderr, "invalid TCP window profile\n");
            return 2;
        }
        windows = i;
        first_cpu += 2;
    }
    if (first_cpu < (unsigned)argc && !strcmp(argv[first_cpu], "--tcp-options")) {
        if (profile != MIXED_SESSIONS || first_cpu + 1 >= (unsigned)argc) {
            fprintf(stderr, "--tcp-options requires mixed-sessions and a profile\n");
            return 2;
        }
        unsigned i = 0;
        const unsigned n = sizeof(option_names) / sizeof(option_names[0]);
        while (i < n && strcmp(argv[first_cpu + 1], option_names[i])) i++;
        if (i == n) {
            fprintf(stderr, "invalid TCP options profile\n");
            return 2;
        }
        options = i;
        first_cpu += 2;
    }
    if (dynamic)
        parse_mix(argv[4]);
    else
        size = number(argv[4], 64, 9018) - 4;
    stride = (size + 63) & ~63u;
    nworkers = argc - first_cpu;
    if (!nworkers || nworkers > MAX_WORKERS || (dynamic && nworkers > flows))
        return 2;
    for (unsigned i = 0; i < nworkers; i++)
        workers[i].cpu = number(argv[first_cpu + i], 0, CPU_SETSIZE - 1);
    // At least 84 wire bytes per frame, plus at most one final batch per
    // worker. Also guard direct invocations above the controller's 800 Gb/s.
    uint64_t packet_bound = profile == MIXED_SESSIONS ? bytes_per_second * seconds / (ETH_ZLEN + 24)
                                                     : pps * seconds;
    packet_bound += nworkers * BATCH;
    if (tagged && packet_bound > (UINT64_C(1) << TAG_ORDINAL_BITS)) {
        fprintf(stderr, "requested traffic could overflow the packet tag\n");
        return 2;
    }
    templates = flows * (profile == UDP ? 1 : 2);
    size_t slots = dynamic || tagged ? nworkers * DEPTH : templates;
    uint64_t needed = allocation_bytes(slots, dynamic), budget = allocation_budget(available_memory());
    if (needed > budget) {
        fprintf(stderr, "TX buffers need %" PRIu64 " bytes, budget %" PRIu64
                        " bytes. Reduce flows, frame size or workers.\n", needed, budget);
        return 2;
    }
    struct ibv_device **devices = ibv_get_device_list(NULL);
    if (!devices) die("device list");
    struct ibv_context *ctx = NULL;
    for (int i = 0; devices[i]; i++) {
        if (!strcmp(ibv_get_device_name(devices[i]), argv[1])) {
            ctx = ibv_open_device(devices[i]);
            break;
        }
    }
    if (!ctx) die("device");
    ibv_free_device_list(devices);
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) die("pd");
    uint8_t *buffer = calloc(slots, stride);
    if (!buffer) die("packets");
    if (dynamic) {
        payloads = calloc(templates, sizeof(uint64_t));
        if (!payloads) die("payload counters");
    } else if (tagged) {
        udp_headers = calloc(flows, sizeof(*udp_headers));
        if (!udp_headers) die("UDP templates");
        for (unsigned i = 0; i < flows; i++) prepare_udp(&udp_headers[i], eth, i, size);
    } else {
        for (unsigned i = 0; i < templates; i++)
            build_frame(buffer + i * (size_t)stride, eth, profile, i % flows,
                        (struct segment){size, i >= flows, 1, 1, TH_ACK});
    }
    mr = ibv_reg_mr(pd, buffer, slots * stride, 0);
    if (!mr) die("register packets");
    int err = pthread_barrier_init(&ready, NULL, nworkers + 1);
    if (err) {
        errno = err;
        die("barrier");
    }
    for (unsigned i = 0; i < nworkers; i++) {
        struct worker *w = &workers[i];
        w->rng = worker_seed(i, seed);
        setup(w, pd);
        err = pthread_create(&w->thread, NULL, send_loop, w);
        if (err) {
            errno = err;
            die("thread");
        }
    }
    pthread_barrier_wait(&ready);
    // Both peers must finish registering buffers before a duplex run.
    if (getenv("RUSTIFLOW_TX_SYNC")) {
        puts("ready");
        fflush(stdout);
        if (getchar() != '\n') return 1;
    }
    start = now() + 10000000;
    pthread_barrier_wait(&ready);
    uint64_t finish = 0, sent = 0, completed = 0, events = 0, drain_ns = 0;
    for (unsigned i = 0; i < nworkers; i++) {
        struct worker *w = &workers[i];
        err = pthread_join(w->thread, NULL);
        if (err) {
            errno = err;
            die("join");
        }
        if (w->finish > finish) finish = w->finish;
        if (w->drain_ns > drain_ns) drain_ns = w->drain_ns;
        sent += w->sent;
        completed += w->completed;
        events += w->completion_events;
        if (i)
            for (unsigned j = 0; j < templates; j++)
                workers[0].counts[j] += w->counts[j];
        ibv_destroy_qp(w->qp);
        ibv_destroy_cq(w->cq);
    }
    uint64_t generated = 0;
    for (unsigned j = 0; j < templates; j++) generated += workers[0].counts[j];
    if (generated != sent || completed != sent || events * BATCH != sent) {
        fprintf(stderr, "inconsistent TX accounting\n");
        return 1;
    }
    if (profile == MIXED_SESSIONS)
        printf("{\"requested\":null,\"requested_wire_bytes\":%" PRIu64, bytes_per_second * seconds);
    else
        printf("{\"requested\":%" PRIu64, pps * seconds);
    if (seed) printf(",\"seed\":%" PRIu32, seed);
    if (hot_percent) printf(",\"hot_percent\":%u", hot_percent);
    if (udp_headers) printf(",\"udp_worker_tags\":true,\"frame_bytes\":%u", size + 4);
    printf(",\"generated\":%" PRIu64 ",\"completed\":%" PRIu64 ",\"completion_events\":%" PRIu64
           ",\"start_ns\":%" PRIu64 ",\"finish_ns\":%" PRIu64 ",\"drain_ns\":%" PRIu64
           ",\"workers\":[", generated, completed, events, start, finish, drain_ns);
    for (unsigned i = 0; i < nworkers; i++) {
        const struct worker *w = &workers[i];
        printf("%s{\"cpu\":%u,\"sent\":%" PRIu64 ",\"completed\":%" PRIu64
               ",\"drain_ns\":%" PRIu64 "}", i ? "," : "", w->cpu, w->sent, w->completed, w->drain_ns);
    }
    printf("],\"sent\":%" PRIu64 ",\"seconds\":%.9f,\"errors\":0,\"post_batch\":%d,"
           "\"frames_per_wqe\":%d,\"tagged\":%s,\"session_packets\":%u,\"windows\":\"%s\","
           "\"tcp_options\":\"%s\",\"counts\":[",
           sent, (finish - start) * 1e-9, BATCH, FRAMES_PER_WQE, tagged ? "true" : "false",
           profile == MIXED_SESSIONS ? session_packets : 0, window_names[windows], option_names[options]);
    for (unsigned j = 0; j < templates; j++)
        printf("%s%" PRIu64, j ? "," : "", workers[0].counts[j]);
    if (payloads || udp_headers) {
        printf("],\"payload_bytes\":[");
        for (unsigned i = 0; i < templates; i++) {
            uint64_t bytes = payloads ? payloads[i] : workers[0].counts[i] * (size - UDP4_HEADER);
            printf("%s%" PRIu64, i ? "," : "", bytes);
        }
        free(payloads);
        free(udp_headers);
    }
    puts("]}");
    for (unsigned i = 0; i < nworkers; i++) {
        free(workers[i].eligible);
        free(workers[i].counts);
    }
    pthread_barrier_destroy(&ready);
    ibv_dereg_mr(mr);
    free(buffer);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    return 0;
}

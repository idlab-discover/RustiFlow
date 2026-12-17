// Tier 2 fixed-frame IPv4 source for an isolated test cable.
// One independent random flow selection per packet, batched doorbells.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <infiniband/verbs.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { BATCH = 32, DEPTH = 1024, MAX_WORKERS = 32, PORTS = 55535 };
struct worker {
    struct ibv_cq *cq;
    struct ibv_qp *qp;
    uint64_t *counts;
    uint64_t sent, finish;
    unsigned cpu, rng;
    pthread_t thread;
};

static struct worker workers[MAX_WORKERS];
static struct ibv_mr *mr;
static unsigned size, stride, flows, templates, nworkers, seconds;
static enum { UDP, TCP_PAIRS, MIXED_PAIRS } profile;
static uint64_t pps, start;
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
    unsigned long val = strtoul(text, &end, 10);
    if (!text[0] || *end || val < min || val > max) {
        fprintf(stderr, "invalid argument: %s\n", text);
        exit(1);
    }
    return val;
}

static uint16_t checksum(const void *data, size_t length, uint32_t sum) {
    const uint8_t *bytes = data;
    for (size_t i = 0; i < length; i += 2)
        sum += (bytes[i] << 8) | bytes[i + 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return htons(~sum);
}

static void template(uint8_t *frame, const struct ether_header *eth, unsigned index) {
    unsigned id = index % flows;
    int reverse = index >= flows;
    int tcp = profile == TCP_PAIRS || (profile == MIXED_PAIRS && (id & 1));
    uint32_t a = 0xc6120001 + id / PORTS, b = 0xc6130001;
    uint16_t port = 10000 + id % PORTS;
    uint16_t src = htons(reverse ? port : 9), dst = htons(reverse ? 9 : port);
    struct iphdr ip = {.version = 4,
                       .ihl = 5,
                       .tot_len = htons(size - sizeof(*eth)),
                       .ttl = 64,
                       .protocol = tcp ? IPPROTO_TCP : IPPROTO_UDP,
                       .saddr = htonl(reverse ? b : a),
                       .daddr = htonl(reverse ? a : b)};
    ip.check = checksum(&ip, sizeof(ip), 0);
    memcpy(frame, eth, sizeof(*eth));
    memcpy(frame + sizeof(*eth), &ip, sizeof(ip));
    uint8_t *body = frame + sizeof(*eth) + sizeof(ip);
    unsigned length = size - sizeof(*eth) - sizeof(ip);
    if (tcp) {
        // Repeat one data segment per direction. The all-zero payload
        // contributes zero to the checksum even with an odd byte count.
        struct tcphdr segment = {.source = src, .dest = dst, .seq = htonl(1), .ack_seq = htonl(1),
                                 .doff = 5, .ack = 1, .window = htons(8192)};
        uint32_t pseudo = (a >> 16) + (a & 0xffff) + (b >> 16) + (b & 0xffff) + IPPROTO_TCP + length;
        segment.check = checksum(&segment, sizeof(segment), pseudo);
        memcpy(body, &segment, sizeof(segment));
    } else {
        struct udphdr udp = {.source = src, .dest = dst, .len = htons(length)};
        memcpy(body, &udp, sizeof(udp));
    }
}

static void setup(struct worker *w, struct ibv_pd *pd) {
    w->counts = calloc(templates, sizeof(uint64_t));
    if (!w->counts) die("counts");
    w->cq = ibv_create_cq(pd->context, DEPTH, NULL, NULL, 0);
    if (!w->cq) die("cq");
    struct ibv_qp_init_attr qa = {.send_cq = w->cq,
                                  .recv_cq = w->cq,
                                  .qp_type = IBV_QPT_RAW_PACKET,
                                  .cap = {.max_send_wr = DEPTH, .max_send_sge = 1}};
    w->qp = ibv_create_qp(pd, &qa);
    if (!w->qp) die("qp");
    struct ibv_qp_attr a = {.port_num = 1};
    const enum ibv_qp_state states[] = {IBV_QPS_INIT, IBV_QPS_RTR, IBV_QPS_RTS};
    for (int i = 0; i < 3; i++) {
        a.qp_state = states[i];
        if (ibv_modify_qp(w->qp, &a, IBV_QP_STATE | (i == 0 ? IBV_QP_PORT : 0))) die("qp state");
    }
}

static void reap(struct worker *w, unsigned *outstanding, uint64_t deadline) {
    struct ibv_wc wc[16];
    int n = ibv_poll_cq(w->cq, 16, wc);
    if (n < 0 || (!n && now() > deadline)) {
        fprintf(stderr, "TX completion failure or timeout\n");
        exit(1);
    }
    for (int i = 0; i < n; i++) {
        if (wc[i].status != IBV_WC_SUCCESS) {
            fprintf(stderr, "TX error: %s\n", ibv_wc_status_str(wc[i].status));
            exit(1);
        }
        *outstanding -= BATCH;
    }
}

static void *send_loop(void *arg) {
    struct worker *w = arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(w->cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set)) die("CPU pin");
    struct ibv_sge scatter[BATCH];
    struct ibv_send_wr wr[BATCH], *bad;
    for (unsigned i = 0; i < BATCH; i++) {
        scatter[i] = (struct ibv_sge){.length = size, .lkey = mr->lkey};
        wr[i] = (struct ibv_send_wr){.sg_list = &scatter[i],
                                     .num_sge = 1,
                                     .opcode = IBV_WR_SEND,
                                     .send_flags = i == BATCH - 1 ? IBV_SEND_SIGNALED : 0,
                                     .next = i == BATCH - 1 ? NULL : &wr[i + 1]};
    }
    // The main thread sets the common start after every worker has pinned.
    pthread_barrier_wait(&ready);
    pthread_barrier_wait(&ready);
    uint64_t end = start + (uint64_t)seconds * 1000000000;
    uint64_t deadline = end + 2000000000;
    // The last signaled WR in each ordered batch retires the preceding ones.
    unsigned outstanding = 0;
    uint32_t x = w->rng;
    for (;;) {
        uint64_t target = start + ((__uint128_t)w->sent * nworkers * 1000000000) / pps;
        while (outstanding >= DEPTH)
            reap(w, &outstanding, deadline);
        uint64_t t;
        while ((t = now()) < target && t < end) {
        }
        if (t >= end) break;
        for (unsigned i = 0; i < BATCH; i++) {
            // Xorshift32 with a distinct non-zero seed on each CPU.
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            unsigned id = ((uint64_t)x * templates) >> 32;
            w->counts[id]++;
            scatter[i].addr = (uintptr_t)mr->addr + (size_t)stride * id;
        }
        if (ibv_post_send(w->qp, wr, &bad)) die("post send");
        w->sent += BATCH;
        outstanding += BATCH;
    }
    while (outstanding)
        reap(w, &outstanding, deadline);
    w->finish = now();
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
    if (argc < 9 || argc > 9 + MAX_WORKERS) {
        fprintf(stderr, "verbs_tx DEVICE SRC_MAC DST_MAC FRAME_BYTES FLOWS PPS SECONDS [tcp-pairs|mixed-pairs] CPU...\n");
        return 2;
    }
    struct ether_header eth = {.ether_type = htons(ETHERTYPE_IP)};
    mac(argv[2], eth.ether_shost);
    mac(argv[3], eth.ether_dhost);
    size = number(argv[4], 64, 9018) - 4;
    stride = (size + 63) & ~63u;
    flows = number(argv[5], 1, 300000);
    pps = number(argv[6], 1, 1200000000);
    seconds = number(argv[7], 1, 300);
    if (!strcmp(argv[8], "tcp-pairs")) profile = TCP_PAIRS;
    if (!strcmp(argv[8], "mixed-pairs")) profile = MIXED_PAIRS;
    unsigned first_cpu = profile == UDP ? 8 : 9;
    nworkers = argc - first_cpu;
    if (!nworkers || nworkers > MAX_WORKERS) return 2;
    templates = flows * (profile == UDP ? 1 : 2);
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
    size_t bytes = (size_t)templates * stride;
    uint8_t *buffer = calloc(1, bytes);
    if (!buffer) die("packets");
    for (unsigned i = 0; i < templates; i++)
        template(buffer + i * (size_t)stride, &eth, i);
    mr = ibv_reg_mr(pd, buffer, bytes, 0);
    if (!mr) die("register packets");
    int err = pthread_barrier_init(&ready, NULL, nworkers + 1);
    if (err) {
        errno = err;
        die("barrier");
    }
    for (unsigned i = 0; i < nworkers; i++) {
        struct worker *w = &workers[i];
        w->cpu = number(argv[first_cpu + i], 0, CPU_SETSIZE - 1);
        w->rng = 0x9e3779b9u * (i + 1);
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
    uint64_t finish = 0, sent = 0;
    for (unsigned i = 0; i < nworkers; i++) {
        struct worker *w = &workers[i];
        err = pthread_join(w->thread, NULL);
        if (err) {
            errno = err;
            die("join");
        }
        if (w->finish > finish) finish = w->finish;
        sent += w->sent;
        if (i)
            for (unsigned j = 0; j < templates; j++)
                workers[0].counts[j] += w->counts[j];
        ibv_destroy_qp(w->qp);
        ibv_destroy_cq(w->cq);
    }
    printf("{\"sent\":%" PRIu64 ",\"seconds\":%.9f,\"errors\":0,\"post_batch\":%d,\"counts\":[",
           sent, (finish - start) * 1e-9, BATCH);
    for (unsigned j = 0; j < templates; j++)
        printf("%s%" PRIu64, j ? "," : "", workers[0].counts[j]);
    puts("]}");
    for (unsigned i = 0; i < nworkers; i++)
        free(workers[i].counts);
    pthread_barrier_destroy(&ready);
    ibv_dereg_mr(mr);
    free(buffer);
    ibv_dealloc_pd(pd);
    ibv_close_device(ctx);
    return 0;
}

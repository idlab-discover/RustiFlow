// Optional traffic generator for veth_throughput.py's private network.
// Compile this file for BPF and for the userspace sender linked with libbpf.
#ifndef __BPF__
#define _GNU_SOURCE
#endif
#include <linux/bpf.h>
#include <linux/types.h>

// One seed per flow, direction and position in the cycle. Remaining
// payload bytes stay zero. Keep the fixed-size path's smaller map.
#ifdef PROFILE_PASSES
enum { prefix = 14 + 40 + 32, cycle = PROFILE_PASSES };
#else
enum { prefix = 14 + 40 + 20, cycle = 1 };
#endif
#ifdef FLOW_BURST
enum { passes_per_round = FLOW_BURST / 2 };
#else
enum { passes_per_round = 1 };
#endif

struct header {
    __u16 words[prefix / 2];
#ifdef PROFILE_PASSES
    __u16 length;
    __u32 seq_delta, ack_delta;
#endif
};
struct cursor {
    __u32 first, count, position, pass;
};
struct workload {
    __u32 flows, bytes, peer;
};

#ifdef __BPF__
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1); // Resized by the loader.
    __type(key, __u32);
    __type(value, struct header);
} frames SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct cursor);
} states SEC(".maps");

static volatile const struct workload config;

// Advance SEQ and ACK by the data sent in each direction during prior
// cycles. The fixture's 30,000 pass limit keeps both advances below 2^32.
static __always_inline void advance_tcp(__u16 *tcp, __u32 sent, __u32 received) {
    __u32 seq, ack;
    __builtin_memcpy(&seq, tcp + 2, 4);
    __builtin_memcpy(&ack, tcp + 4, 4);
    seq = bpf_htonl(bpf_ntohl(seq) + sent);
    ack = bpf_htonl(bpf_ntohl(ack) + received);
    __builtin_memcpy(tcp + 2, &seq, 4);
    __builtin_memcpy(tcp + 4, &ack, 4);
    __u32 sum = 0xffff - bpf_ntohs(tcp[8]) + (sent >> 16) + (sent & 0xffff)
                + (received >> 16) + (received & 0xffff);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    tcp[8] = bpf_htons((__u16)~sum);
}

// A veth peer can receive redirected XDP frames with native XDP enabled.
// Let every received frame continue to RustiFlow's normal TC classifiers.
SEC("xdp")
int receive_frame(struct xdp_md *ctx) {
    return XDP_PASS;
}

SEC("xdp")
int send_frame(struct xdp_md *ctx) {
    __u32 zero = 0;
    struct cursor *state = bpf_map_lookup_elem(&states, &zero);
    if (!state || !state->count)
        return XDP_ABORTED;
    __u32 pos = state->position, pass = state->pass;
#ifdef FLOW_BURST
    // Visit each flow in forward/reverse pairs. Preserve its seed order
    // and TCP offsets even when the burst spans several passes.
    pass += (pos % FLOW_BURST) / 2;
    __u32 key = state->first + pos / FLOW_BURST;
    key += ((pass % cycle) * 2 + (pos & 1)) * config.flows;
#else
    // The second half of each pass holds reverse packets.
    __u32 key = (pass % cycle) * config.flows * 2 + state->first + pos;
    if (pos >= state->count)
        key += config.flows - state->count;
#endif
    struct header *seed = bpf_map_lookup_elem(&frames, &key);
    __u16 *data = (void *)(long)ctx->data;
    if (!seed || (void *)(data + prefix / 2) > (void *)(long)ctx->data_end)
        return XDP_ABORTED;
    __builtin_memcpy(data, seed, prefix);
    __u8 *frame = (void *)data;
    int ipv4 = frame[12] == 8;
    if ((ipv4 ? frame[23] : frame[20]) == 6) {
#ifdef PROFILE_PASSES
        advance_tcp(data + (ipv4 ? 17 : 27), pass / cycle * seed->seq_delta,
                    pass / cycle * seed->ack_delta);
#else
        __u32 delta = pass * (config.bytes - (ipv4 ? 54 : 74));
        advance_tcp(data + (ipv4 ? 17 : 27), delta, delta);
#endif
    }
#ifdef PROFILE_PASSES
    if (bpf_xdp_adjust_tail(ctx, (__s32)seed->length - (__s32)config.bytes))
        return XDP_ABORTED;
#endif
    if (++pos == 2 * passes_per_round * state->count) {
        state->pass += passes_per_round;
        pos = 0;
    }
    state->position = pos;
    return bpf_redirect(config.peer, 0);
}

char LICENSE[] SEC("license") = "GPL";

#else
#include "veth_workers.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <net/if.h>
#include <string.h>

static int program, receiver, passes, pace_gbps;
static double average_bytes;
static struct workload config;
static struct cursor *cursors;

static void *send_frames(void *arg) {
    int cpu = ((struct worker *)arg)->cpu;
    pin_worker(cpu);
    struct xdp_md ctx = {.ingress_ifindex = receiver, .data_end = config.bytes};
    unsigned char frame[2048] = {0};
    struct bpf_test_run_opts opts = {
        .sz = sizeof(opts), .data_in = frame, .data_size_in = config.bytes,
        .ctx_in = &ctx, .ctx_size_in = sizeof(ctx),
        .flags = BPF_F_TEST_XDP_LIVE_FRAMES, .batch_size = 64,
    };
    unsigned flows = cursors[cpu].count;
    long long total = 2LL * passes * flows;
    double period = pace_gbps ? 8.0 * average_bytes * config.flows / flows / pace_gbps : 0;
    int burst = pace_gbps ? 2048 : 100000;
    wait_for_start();
    for (long long sent = 0; sent < total;) {
        int n = total - sent > burst ? burst : (int)(total - sent);
        opts.repeat = n;
        check(!bpf_prog_test_run_opts(program, &opts), "XDP live frames");
        sent += n;
        if (pace_gbps)
            pace_until((long long)(sent * period));
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc == 1) {
        printf("%lld\n", now_ns());
        return 0;
    }
    check(argc == 7 && !strcmp(argv[5], "ingress") && !strcmp(argv[6], "1"), "arguments");
    int workers = atoi(argv[1]);
    struct worker assignments[max_workers];
    assign_workers(assignments, workers);
    passes = atoi(argv[2]);
    config.bytes = atoi(argv[3]);
    config.flows = atoi(argv[4]);
    const char *rate = getenv("BENCH_PACE_GBPS");
    pace_gbps = rate ? atoi(rate) : 0;
    check(passes >= 1 && passes <= 30000 && passes % cycle == 0 && passes % passes_per_round == 0 &&
          config.bytes > prefix && config.bytes <= 2048 &&
          config.flows >= 4u * workers && config.flows <= 300000 && config.flows % 4 == 0,
          "fixture dimensions");
    receiver = if_nametoindex("cap0");
    config.peer = if_nametoindex("send0");
    check(receiver && config.peer, "veth pair");

    struct bpf_object *obj = bpf_object__open_file("/bench/sender.o", NULL);
    check(obj != NULL, "open XDP sender");
    struct bpf_map *params = bpf_object__find_map_by_name(obj, ".rodata");
    struct bpf_map *frames = bpf_object__find_map_by_name(obj, "frames");
    struct bpf_map *states = bpf_object__find_map_by_name(obj, "states");
    struct bpf_program *tx = bpf_object__find_program_by_name(obj, "send_frame");
    struct bpf_program *rx = bpf_object__find_program_by_name(obj, "receive_frame");
    unsigned nseeds = config.flows * 2 * cycle;
    check(params && frames && states && tx && rx &&
          !bpf_map__set_initial_value(params, &config, sizeof(config)) &&
          !bpf_map__set_max_entries(frames, nseeds) && !bpf_object__load(obj),
          "load XDP sender");
    program = bpf_program__fd(tx);
    // A native RustiFlow XDP experiment already supplies the receiving program.
    const char *hook = getenv("RUSTIFLOW_EXPERIMENT_INGRESS");
    struct bpf_link *link = NULL;
    if (!hook || strcmp(hook, "xdp-driver")) {
        link = bpf_program__attach_xdp(rx, receiver);
        check(link != NULL, "enable native XDP on cap0");
    }

    FILE *file = fopen("/bench/frames", "rb");
    check(file != NULL, "frame input");
    for (unsigned i = 0; i < nseeds; ++i) {
        struct header seed;
        check(fread(&seed, 1, sizeof(seed), file) == sizeof(seed) &&
              !bpf_map_update_elem(bpf_map__fd(frames), &i, &seed, 0), "seed frame");
#ifdef PROFILE_PASSES
        check(seed.length >= 60 && seed.length <= config.bytes, "seed length");
        average_bytes += seed.length;
#endif
    }
#ifdef PROFILE_PASSES
    average_bytes /= nseeds;
#else
    average_bytes = config.bytes;
#endif
    fclose(file);

    // Divide groups of four across senders so each sees the same family
    // and transport mix. A single pinned thread owns each per-CPU cursor.
    int ncpus = libbpf_num_possible_cpus();
    check(ncpus > 0, "possible CPUs");
    cursors = calloc(ncpus, sizeof(*cursors));
    check(cursors != NULL, "cursors");
    unsigned first = 0, groups = config.flows / 4;
    for (int i = 0; i < workers; ++i) {
        int cpu = assignments[i].cpu;
        check(cpu < ncpus, "CPU id");
        unsigned count = 4 * (groups / workers + ((unsigned)i < groups % workers));
        cursors[cpu] = (struct cursor){first, count, 0, 0};
        first += count;
    }
    unsigned zero = 0;
    check(!bpf_map_update_elem(bpf_map__fd(states), &zero, cursors, 0), "set cursors");
    run_workers(assignments, workers, send_frames, 2LL * passes * config.flows);
    check(!bpf_map_lookup_elem(bpf_map__fd(states), &zero, cursors), "read cursors");
    for (int i = 0; i < workers; ++i) {
        struct cursor state = cursors[assignments[i].cpu];
        check(state.position == 0 && state.pass == (unsigned)passes, "pass count");
    }
    free(cursors);
    if (link)
        bpf_link__destroy(link);
    bpf_object__close(obj);
}
#endif

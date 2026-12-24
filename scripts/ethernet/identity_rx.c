// Diagnostic for the tagged Tier 2 stream profiles on an isolated test port.
#define _GNU_SOURCE
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include "receive.c"

enum { PORT_COUNT = 55535, MAX_TUPLES = 600000, POLL_BATCH = 64 };
enum control { SYN, SYN_ACK, ACK_FWD, ACK_REV, FIN_FWD, FIN_REV, CONTROLS };
enum metric {
    RECEIVED, BACKGROUND, UNEXPECTED, BAD_IP, BAD_TRANSPORT, BAD_TAG, BAD_PAYLOAD,
    OUT_OF_RANGE, DUPLICATE, DIRECTION_CONFLICT, REORDERED, SAME_DIRECTION,
    PHC_EARLIER, PHC_TIED, PHC_LATER, PHC_REGRESSION, DATA, CONTROL, METRICS
};

struct tuple {
    atomic_bool busy;
    uint8_t high_direction;
    uint32_t queues, end;
    uint64_t high_ns;
    uint64_t packets[2], payload[2], control[CONTROLS];
};

struct expected {
    uint64_t packets[2], payload[2];
};

struct poller {
    unsigned queue, cpu;
    pthread_t thread;
    uint64_t counts[METRICS];
    uint64_t max_earlier, max_later, max_gap;
} __attribute__((aligned(128)));

static struct receiver *rx;
static struct poller pollers[MAX_QUEUES];
static unsigned nqueues, flows, limit, session;
static uint8_t src_mac[6], dst_mac[6], *seen;
static struct tuple *tuples;
static struct expected *expected;
static atomic_uint ready;
static atomic_uint_fast64_t detached;

static uint16_t u16(const uint8_t *p) {
    return (p[0] << 8) | p[1];
}

static uint32_t u32(const uint8_t *p) {
    return ((uint32_t)u16(p) << 16) | u16(p + 2);
}

static uint32_t words(const uint8_t *p, unsigned n) {
    uint32_t sum = 0;
    for (unsigned i = 0; i + 1 < n; i += 2) sum += u16(p + i);
    return sum + (n & 1 ? p[n - 1] << 8 : 0);
}

static int valid_checksum(uint32_t sum) {
    while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
    return sum == 65535;
}

static uint64_t payload_word(uint64_t tag, unsigned index) {
    uint64_t x = tag + index * UINT64_C(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return htobe64(x ^ (x >> 31));
}

static int valid_body(const uint8_t *data, unsigned len, uint64_t tag) {
    uint64_t differences = 0;
    for (unsigned i = 1; i < len / 8; i++) {
        uint64_t received;
        memcpy(&received, data + i * 8, 8);
        differences |= received ^ payload_word(tag, i);
    }
    if (differences) return 0;
    if (!(len % 8)) return 1;
    uint64_t tail = payload_word(tag, len / 8);
    return !memcmp(data + len / 8 * 8, &tail, len % 8);
}

// Two direction bits for each ordinal. A tuple can span queues if symmetric
// RSS fails, so even the failure path must serialize updates to that tuple.
static uint8_t *slot(unsigned id, unsigned ordinal) {
    return seen + (size_t)id * ((limit + 3u) / 4u) + ordinal / 4;
}

static int is_control(unsigned id, unsigned ordinal) {
    if (!(id & 1) || !session) return 0;
    unsigned step = ordinal % session;
    return step < 3 || step >= session - 4;
}

static void maximum(uint64_t *value, uint64_t candidate) {
    if (*value < candidate) *value = candidate;
}

static void observe_order(struct poller *q, struct tuple *t, unsigned reverse,
                          unsigned ordinal, uint64_t ns) {
    if (ordinal >= t->end) {
        if (t->end && ns < t->high_ns) q->counts[PHC_REGRESSION]++;
        t->end = ordinal + 1;
        t->high_ns = ns;
        t->high_direction = reverse;
        return;
    }
    // Compare the first copy of a late ordinal to the highest ordinal so far.
    // Timestamp sorting can recover this pair only with a strictly earlier time.
    q->counts[REORDERED]++;
    q->counts[SAME_DIRECTION] += reverse == t->high_direction;
    maximum(&q->max_gap, t->end - 1 - ordinal);
    if (ns < t->high_ns) {
        q->counts[PHC_EARLIER]++;
        maximum(&q->max_earlier, t->high_ns - ns);
    } else if (ns > t->high_ns) {
        q->counts[PHC_LATER]++;
        maximum(&q->max_later, ns - t->high_ns);
    } else {
        q->counts[PHC_TIED]++;
    }
}

static void record(struct poller *q, unsigned id, unsigned reverse, unsigned len,
                   unsigned ordinal, enum control control, uint64_t ns) {
    struct tuple *t = &tuples[id];
    while (atomic_exchange_explicit(&t->busy, 1, memory_order_acquire)) {}
    t->queues |= 1u << q->queue;
    t->packets[reverse]++;
    t->payload[reverse] += len;
    if (len) {
        q->counts[DATA]++;
        uint8_t *byte = slot(id, ordinal);
        unsigned shift = 2 * (ordinal % 4);
        unsigned mask = (*byte >> shift) & 3;
        if (mask) {
            q->counts[DUPLICATE]++;
            if (!(mask & (1u << reverse))) q->counts[DIRECTION_CONFLICT]++;
        } else {
            observe_order(q, t, reverse, ordinal, ns);
        }
        *byte |= 1u << (shift + reverse);
    } else {
        q->counts[CONTROL]++;
        t->control[control]++;
    }
    atomic_store_explicit(&t->busy, 0, memory_order_release);
}

static void inspect(struct poller *q, const uint8_t *frame, unsigned len, uint64_t ns) {
    uint64_t *c = q->counts;
    c[RECEIVED]++;
    if (len < 14) goto unexpected;
    if (memcmp(frame, dst_mac, 6) || memcmp(frame + 6, src_mac, 6)) goto background;
    const uint8_t *ip = frame + 14;
    unsigned type = u16(frame + 12), v6 = type == 0x86dd;
    if (type != 0x0800 && !v6) goto background;
    unsigned header = v6 ? 40 : 20;
    if (len < 14 + header || (v6 ? ip[0] >> 4 != 6 : ip[0] != 0x45)) goto unexpected;
    unsigned proto = ip[v6 ? 6 : 9];
    if (proto == (v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP)) goto background;
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) goto unexpected;
    unsigned total = v6 ? 40 + u16(ip + 4) : u16(ip + 2);
    if (total < header + 8 || len != (total < 46 ? 60 : total + 14)) goto unexpected;
    if (!v6 && (u16(ip + 6) & 0x3fff)) goto unexpected;
    const uint8_t *segment = ip + header;
    unsigned bytes = total - header;
    unsigned tcp = proto == IPPROTO_TCP;
    if (tcp && bytes < 20) goto unexpected;
    unsigned offset = tcp ? (segment[12] >> 4) * 4 : 8;
    if (tcp ? offset < 20 || offset > bytes : u16(segment + 4) != bytes) goto unexpected;
    if (!v6 && !valid_checksum(words(ip, 20))) c[BAD_IP]++;
    uint32_t pseudo = words(ip + (v6 ? 8 : 12), v6 ? 32 : 8) + proto + bytes;
    if ((!tcp && !u16(segment + 6)) || !valid_checksum(pseudo + words(segment, bytes)))
        c[BAD_TRANSPORT]++;

    unsigned reverse = u16(segment + 2) == 9;
    unsigned port = u16(segment + (reverse ? 0 : 2));
    if (u16(segment + (reverse ? 2 : 0)) != 9 || port < 10000 || port > 65534)
        goto unexpected;
    unsigned id;
    if (v6) {
        const uint8_t a[12] = {0x20, 1, 0x0d, 0xb8, 0, 0x18};
        const uint8_t b[16] = {0x20, 1, 0x0d, 0xb8, 0, 0x19, [15] = 1};
        const uint8_t *addr = ip + (reverse ? 24 : 8);
        if (memcmp(addr, a, 12) || memcmp(ip + (reverse ? 8 : 24), b, 16)) goto unexpected;
        id = u32(addr + 12) - 1;
        if (port != 10000 + id % PORT_COUNT) goto unexpected;
    } else {
        uint32_t index = u32(ip + (reverse ? 16 : 12)) - 0xc6120001;
        if (index > flows / PORT_COUNT || u32(ip + (reverse ? 12 : 16)) != 0xc6130001)
            goto unexpected;
        id = index * PORT_COUNT + port - 10000;
    }
    if (id >= flows || (id & 3) != (v6 * 2 + tcp)) goto unexpected;
    unsigned payload = bytes - offset;
    if (!payload) {
        if (!tcp || !session) goto unexpected;
        enum control kind;
        switch (segment[13]) {
        case 0x02: if (reverse) goto unexpected; kind = SYN; break;
        case 0x12: if (!reverse) goto unexpected; kind = SYN_ACK; break;
        case 0x10: kind = reverse ? ACK_REV : ACK_FWD; break;
        case 0x11: kind = reverse ? FIN_REV : FIN_FWD; break;
        default: goto unexpected;
        }
        record(q, id, reverse, 0, 0, kind, ns);
        return;
    }
    if (payload < 8 || (tcp && segment[13] != 0x10)) goto unexpected;
    const uint8_t *body = segment + offset;
    uint64_t tag = ((uint64_t)u32(body) << 32) | u32(body + 4);
    unsigned tagged_id = ((tag >> 44) & 0x7ffff) | (((tag >> 42) & 1) << 19);
    uint64_t ordinal = tag & ((UINT64_C(1) << 42) - 1);
    if (!(tag >> 63) || tagged_id != id || ((tag >> 43) & 1) != reverse) {
        c[BAD_TAG]++;
        goto unexpected;
    }
    if (ordinal >= limit) {
        c[OUT_OF_RANGE]++;
        goto unexpected;
    }
    if (is_control(id, ordinal)) goto unexpected;
    if (!valid_body(body, payload, tag)) c[BAD_PAYLOAD]++;
    record(q, id, reverse, payload, ordinal, CONTROLS, ns);
    return;
background:
    c[BACKGROUND]++;
    return;
unexpected:
    c[UNEXPECTED]++;
}

static int targets(FILE *in) {
    uint64_t n, length, sent, sum = 0;
    if (fscanf(in, "RFTX1 %" SCNu64 " %" SCNu64 " %" SCNu64, &n, &length, &sent) != 3 ||
        n != flows || length != session || !sent)
        return 0;
    for (unsigned id = 0; id < flows; id++) {
        struct expected *e = &expected[id];
        if (fscanf(in, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
                   &e->packets[0], &e->packets[1], &e->payload[0], &e->payload[1]) != 4)
            return 0;
        if (e->packets[0] > limit || e->packets[1] > limit ||
            e->packets[0] + e->packets[1] > limit ||
            e->payload[0] > e->packets[0] * 9014 || e->payload[1] > e->packets[1] * 9014)
            return 0;
        sum += e->packets[0] + e->packets[1];
    }
    return sum == sent;
}

static int summarize(FILE *out) {
    uint64_t c[METRICS] = {0}, sent = 0, prefix = 0, interior = 0, suffix = 0, absent = 0;
    uint64_t missing_controls = 0, extra_controls = 0, extra_data = 0;
    unsigned split = 0, both = 0, wrong_counts = 0, wrong_bytes = 0;
    uint64_t earlier = 0, later = 0, gap_max = 0;
    for (unsigned i = 0; i < nqueues; i++) {
        for (unsigned m = 0; m < METRICS; m++) c[m] += pollers[i].counts[m];
        maximum(&earlier, pollers[i].max_earlier);
        maximum(&later, pollers[i].max_later);
        maximum(&gap_max, pollers[i].max_gap);
    }
    fprintf(out, "{\"queue_by_flow\":[");
    for (unsigned id = 0; id < flows; id++) {
        struct tuple *t = &tuples[id];
        struct expected *e = &expected[id];
        unsigned n = e->packets[0] + e->packets[1];
        sent += n;
        int queue = t->queues ? __builtin_ctz(t->queues) : -1;
        if (t->queues & (t->queues - 1)) {
            queue = -2;
            split++;
        }
        fprintf(out, "%s%d", id ? "," : "", queue);
        both += t->packets[0] && t->packets[1];
        wrong_counts += !!memcmp(t->packets, e->packets, sizeof(t->packets));
        wrong_bytes += !!memcmp(t->payload, e->payload, sizeof(t->payload));
        unsigned gap = 0, found = 0;
        for (unsigned j = 0; j < n || j < t->end; j++) {
            if (is_control(id, j)) continue;
            unsigned present = (*slot(id, j) >> (2 * (j % 4))) & 3;
            if (j >= n) {
                extra_data += !!present;
            } else if (!present) {
                gap++;
            } else {
                if (found) interior += gap;
                else prefix += gap;
                gap = 0;
                found = 1;
            }
        }
        if (found) suffix += gap;
        else absent += gap;

        if (session && (id & 1)) {
            unsigned full = n / session, r = n % session;
            unsigned want[CONTROLS] = {
                [SYN] = full + (r > 0), [SYN_ACK] = full + (r > 1),
                [ACK_FWD] = 2 * full + (r > 2), [ACK_REV] = full + (r > session - 3),
                [FIN_FWD] = full + (r > session - 4), [FIN_REV] = full + (r > session - 2),
            };
            for (unsigned j = 0; j < CONTROLS; j++) {
                if (t->control[j] < want[j]) missing_controls += want[j] - t->control[j];
                else extra_controls += t->control[j] - want[j];
            }
        }
    }
    uint64_t missing = prefix + interior + suffix + absent;
    int match = !(missing || missing_controls || extra_controls || extra_data || split ||
                  wrong_counts || wrong_bytes || c[UNEXPECTED] || c[BAD_IP] || c[BAD_TRANSPORT] ||
                  c[BAD_PAYLOAD] || c[DUPLICATE] || c[REORDERED]);
    fprintf(out, "],\"queue_frames\":[");
    for (unsigned i = 0; i < nqueues; i++)
        fprintf(out, "%s%" PRIu64, i ? "," : "", pollers[i].counts[RECEIVED]);
    fprintf(out, "],\"ordering\":{\"same_direction\":%" PRIu64 ",\"opposite_direction\":%" PRIu64
            ",\"phc_earlier\":%" PRIu64 ",\"phc_equal\":%" PRIu64 ",\"phc_later\":%" PRIu64
            ",\"max_earlier_ns\":%" PRIu64 ",\"max_later_ns\":%" PRIu64 ",\"max_ordinal_gap\":%" PRIu64
            ",\"phc_regressions_on_advance\":%" PRIu64 "}",
            c[SAME_DIRECTION], c[REORDERED] - c[SAME_DIRECTION], c[PHC_EARLIER], c[PHC_TIED],
            c[PHC_LATER], earlier, later, gap_max, c[PHC_REGRESSION]);
    fprintf(out, ",\"matched\":%s,\"completed_tx\":%" PRIu64 ",\"received\":%" PRIu64
            ",\"background\":%" PRIu64 ",\"unexpected\":%" PRIu64 ",\"data\":%" PRIu64
            ",\"controls\":%" PRIu64 ",\"bad_ip_checksums\":%" PRIu64
            ",\"bad_transport_checksums\":%" PRIu64 ",\"bad_tags\":%" PRIu64
            ",\"bad_payloads\":%" PRIu64 ",\"out_of_range\":%" PRIu64
            ",\"duplicates\":%" PRIu64 ",\"direction_conflicts\":%" PRIu64
            ",\"reordered\":%" PRIu64 ",\"missing_data\":%" PRIu64
            ",\"missing_prefix\":%" PRIu64 ",\"missing_interior\":%" PRIu64
            ",\"missing_suffix\":%" PRIu64 ",\"entirely_absent_data\":%" PRIu64
            ",\"extra_data\":%" PRIu64 ",\"missing_controls\":%" PRIu64
            ",\"extra_controls\":%" PRIu64 ",\"control_identity\":\"counts_by_flags_and_direction\""
            ",\"split_flows\":%u,\"bidirectional_flows\":%u,"
            "\"packet_count_mismatches\":%u,\"payload_byte_mismatches\":%u}\n",
            match ? "true" : "false", sent, c[RECEIVED], c[BACKGROUND], c[UNEXPECTED], c[DATA],
            c[CONTROL], c[BAD_IP], c[BAD_TRANSPORT], c[BAD_TAG], c[BAD_PAYLOAD], c[OUT_OF_RANGE],
            c[DUPLICATE], c[DIRECTION_CONFLICT], c[REORDERED], missing, prefix, interior, suffix,
            absent, extra_data, missing_controls, extra_controls, split, both, wrong_counts, wrong_bytes);
    if (fflush(out) || ferror(out)) {
        perror("write summary");
        exit(1);
    }
    return match;
}

static void fail(const char *what) {
    perror(what);
    exit(1);
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) fail("clock");
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void *poll_frames(void *arg) {
    struct poller *q = arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(q->cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set)) fail("pin RX worker");
    atomic_fetch_add(&ready, 1);
    struct frame frames[POLL_BATCH];
    uint64_t quiet = 0;
    for (;;) {
        int n = rf_poll(rx, q->queue, frames, POLL_BATCH);
        if (n < 0) {
            errno = -n;
            fail("poll RX");
        }
        for (int i = 0; i < n; i++) inspect(q, frames[i].bytes, frames[i].len, frames[i].ns);
        if (n && (errno = rf_repost(rx, q->queue, frames, n))) fail("repost RX");
        uint64_t stop = atomic_load(&detached);
        if (!stop) continue;
        uint64_t now = monotonic_ns();
        if (now - stop > 2000000000) {
            fputs("RX drain timed out\n", stderr);
            exit(1);
        }
        if (n) quiet = 0;
        else if (!quiet) quiet = now;
        else if (now - quiet >= 10000000) break;
    }
    return NULL;
}

static unsigned number(const char *text, unsigned min, unsigned max) {
    char *end;
    errno = 0;
    unsigned long n = strtoul(text, &end, 10);
    if (errno || *end || *text < '0' || *text > '9' || n < min || n > max) {
        fprintf(stderr, "expected %u to %u, got '%s'\n", min, max, text);
        exit(2);
    }
    return n;
}

static void address(const char *text, uint8_t *p) {
    char trailing;
    if (strlen(text) != 17 || sscanf(text, "%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx%c",
            p, p + 1, p + 2, p + 3, p + 4, p + 5, &trailing) != 6 || (p[0] & 1)) {
        fputs("expected a unicast MAC\n", stderr);
        exit(2);
    }
}

static void allocate(void) {
    size_t bitmap = (size_t)flows * ((limit + 3u) / 4u);
    if (bitmap + flows * (sizeof(*tuples) + sizeof(*expected)) > (256u << 20)) {
        fputs("identity tracking would exceed 256 MiB, reduce flows or MAX_PER_FLOW\n", stderr);
        exit(2);
    }
    tuples = calloc(flows, sizeof(*tuples));
    expected = calloc(flows, sizeof(*expected));
    seen = calloc(1, bitmap);
    if (!tuples || !expected || !seen) fail("allocate tracker");
    for (unsigned i = 0; i < flows; i++) atomic_init(&tuples[i].busy, 0);
}

int main(int argc, char **argv) {
    if (argc < 9 || argc > 8 + MAX_QUEUES) {
        fputs("identity_rx DEVICE TX_MAC RX_MAC FLOWS MAX_PER_FLOW SESSION_PACKETS STRIDES CPU...\n"
              "Use 0 for mixed-streams or ordinary non-striding queues. "
              "Pipe identity_expect.py output after ready.\n", stderr);
        return 2;
    }
    address(argv[2], src_mac);
    address(argv[3], dst_mac);
    flows = number(argv[4], 1, MAX_TUPLES);
    limit = number(argv[5], 1, 1u << 30);
    session = number(argv[6], 0, 4096);
    unsigned depth = number(argv[7], 0, 2097152);
    if ((session && (session < 32 || (session & (session - 1)))) ||
        (depth && !valid_striding(64, depth))) {
        fputs("invalid session length or stride count\n", stderr);
        return 2;
    }
    nqueues = argc - 8;
    size_t ring = depth ? (size_t)depth * (64 + 2 * 64) : (size_t)DEPTH * (2048 + 2 * 64);
    if ((ring + sizeof(struct queue)) * nqueues > (UINT64_C(4) << 30)) {
        fputs("estimated RX queue storage exceeds 4 GiB\n", stderr);
        return 2;
    }
    for (unsigned i = 0; i < nqueues; i++) {
        pollers[i].queue = i;
        pollers[i].cpu = number(argv[i + 8], 0, CPU_SETSIZE - 1);
        for (unsigned j = 0; j < i; j++)
            if (pollers[i].cpu == pollers[j].cpu) {
                fputs("duplicate CPU\n", stderr);
                return 2;
            }
    }
    allocate();
    rx = rf_open(argv[1], nqueues, 2048, depth ? 64 : 0, depth);
    if (!rx) fail("open RX");
    for (unsigned i = 0; i < nqueues; i++)
        if ((errno = pthread_create(&pollers[i].thread, NULL, poll_frames, &pollers[i])))
            fail("start worker");
    while (atomic_load(&ready) != nqueues) sched_yield();
    if ((errno = rf_attach(rx, dst_mac))) fail("attach RX");
    alarm(360);
    puts("ready");
    if (fflush(stdout)) fail("ready");
    int valid = targets(stdin);
    alarm(0);
    if (valid) usleep(250000);
    if ((errno = rf_detach(rx))) fail("detach RX");
    atomic_store(&detached, monotonic_ns());
    for (unsigned i = 0; i < nqueues; i++)
        if ((errno = pthread_join(pollers[i].thread, NULL))) fail("join worker");
    rf_close(rx);
    if (!valid)
        fputs("missing or inconsistent TX totals, check sender profile and MAX_PER_FLOW\n", stderr);
    int status = valid ? (summarize(stdout) ? 0 : 4) : 2;
    free(seen);
    free(expected);
    free(tuples);
    return status;
}

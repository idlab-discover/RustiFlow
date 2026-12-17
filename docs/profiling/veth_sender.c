// Fixed dual-stack fixture for veth_throughput.py's isolated network namespace.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { batch = 128, max_workers = 64, max_header = 14 + 40 + 20, max_frame = 9014 };
enum hook { ingress, egress, generator };
static pthread_barrier_t ready;
static unsigned char *frames;
static unsigned char zeros[max_frame];
static int workers, passes, frame_bytes, flows, prefix_bytes;
static bool both_hooks, short_replies;
static int fanout, pace_gbps;
static long long send_start_ns;

struct tcp_segment {
    unsigned char *header;
    unsigned seq_delta, ack_delta;
};

struct worker {
    int index, cpu;
};

static void check(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "veth sender failed at %s\n", what);
        exit(1);
    }
}

static long long now_ns(void) {
    struct timespec t;
    check(clock_gettime(CLOCK_MONOTONIC, &t) == 0, "clock");
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

// Advance SEQ by our payload and ACK by the peer's payload. Neither wraps
// within the allowed number of passes.
static void advance_tcp(struct tcp_segment segment) {
    unsigned char *header = segment.header;
    uint32_t seq, ack;
    uint16_t check;
    memcpy(&seq, header + 4, sizeof(seq));
    memcpy(&ack, header + 8, sizeof(ack));
    memcpy(&check, header + 16, sizeof(check));
    seq = htonl(ntohl(seq) + segment.seq_delta);
    ack = htonl(ntohl(ack) + segment.ack_delta);
    // Increment the one's complement sum by the two sequence deltas.
    unsigned sum = (0xffff - ntohs(check)) + segment.seq_delta + segment.ack_delta;
    check = htons((uint16_t)~((sum & 0xffff) + (sum >> 16)));
    memcpy(header + 4, &seq, sizeof(seq));
    memcpy(header + 8, &ack, sizeof(ack));
    memcpy(header + 16, &check, sizeof(check));
}

static int open_sender(enum hook hook) {
    // Protocol zero keeps these transmit-only sockets from receiving copies
    // of packets sent by the other workers in the reverse direction.
    int fd = socket(AF_PACKET, SOCK_RAW, 0);
    check(fd >= 0, "socket");
    const char *device = hook == generator ? "gen0" : (hook == ingress ? "send0" : "cap0");
    struct sockaddr_ll addr = {.sll_family = AF_PACKET, .sll_ifindex = (int)if_nametoindex(device)};
    check(addr.sll_ifindex && bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0, device);
    if (hook == ingress) {
        // Only bypass the sender's qdisc. Traffic leaving cap0 must pass TC.
        int enable = 1;
        check(setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &enable, sizeof(enable)) == 0, "qdisc");
    }
    return fd;
}

static void *send_frames(void *arg) {
    struct worker worker = *(struct worker *)arg;
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(worker.cpu, &mask);
    check(sched_setaffinity(0, sizeof(mask), &mask) == 0, "affinity");
    int forward_fd = open_sender(fanout > 1 ? generator : ingress);
    int reverse_fd = both_hooks && fanout == 1 ? open_sender(egress) : forward_fd;

    // Keep both directions on one CPU and assign adjacent IPv4/IPv6 pairs together.
    int capacity = 4 * ((flows / 2 + workers - 1) / workers);
    struct iovec (*iov)[2] = calloc(capacity, sizeof(*iov));
    struct tcp_segment *tcp = calloc(capacity, sizeof(*tcp));
    check(iov && tcp, "allocation");
    int count = 0, segments = 0;
    for (int i = 0; i < 2 * flows; ++i) {
        if ((i % flows / 2) % workers != worker.index)
            continue;
        // All bytes after the longest header are zero. Gather them from
        // one shared buffer so even a large flow set fits in memory.
        unsigned char *frame = frames + i * prefix_bytes;
        iov[count][0] = (struct iovec){frame, prefix_bytes};
        bool reverse = i >= flows;
        int size = short_replies && reverse ? max_header : frame_bytes;
        iov[count][1] = (struct iovec){zeros, size - prefix_bytes};
        count++;
        int ipv6 = frame[12] == 0x86, offset = ipv6 ? 54 : 34;
        if (frame[ipv6 ? 20 : 23] == IPPROTO_TCP) {
            check(frame_bytes > offset + 20, "TCP payload");
            unsigned payload = frame_bytes - offset - 20;
            tcp[segments++] = (struct tcp_segment){
                frame + offset, short_replies && reverse ? 0 : payload,
                short_replies && !reverse ? 0 : payload
            };
        }
    }
    // Divide the aggregate rate in proportion to each worker's flow count.
    // The generator sends both directions of every flow assigned to it.
    double ns_per_byte = pace_gbps ? 8.0 * fanout * (2 * flows) / count / pace_gbps : 0;
    unsigned long long bytes = 0;
    struct mmsghdr messages[batch] = {0};
    pthread_barrier_wait(&ready);
    pthread_barrier_wait(&ready);
    for (int pass = 0; pass < passes; ++pass) {
        if (pass) {
            for (int i = 0; i < segments; ++i)
                advance_tcp(tcp[i]);
        }
        for (int pos = 0; pos < count;) {
            // All forward frames precede the matching reverse frames.
            int end = both_hooks && pos < count / 2 ? count / 2 : count;
            int n = end - pos < batch ? end - pos : batch;
            for (int j = 0; j < n; ++j) {
                messages[j].msg_hdr.msg_iov = iov[pos + j];
                messages[j].msg_hdr.msg_iovlen = iov[pos + j][1].iov_len ? 2 : 1;
            }
            int fd = pos < count / 2 ? forward_fd : reverse_fd;
            int sent = sendmmsg(fd, messages, n, 0);
            check(sent > 0, "sendmmsg");
            if (pace_gbps) {
                for (int j = 0; j < sent; ++j)
                    bytes += messages[j].msg_len;
                // Absolute deadlines avoid adding wakeup delays to every batch.
                long long deadline = send_start_ns + (long long)(bytes * ns_per_byte);
                if (deadline > now_ns()) {
                    struct timespec until = {deadline / 1000000000, deadline % 1000000000};
                    int rc;
                    do {
                        rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &until, NULL);
                    } while (rc == EINTR);
                    check(rc == 0, "pacing");
                }
            }
            pos += sent;
        }
    }
    free(tcp);
    free(iov);
    if (reverse_fd != forward_fd)
        close(reverse_fd);
    close(forward_fd);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc == 1) {
        printf("%lld\n", now_ns());
        return 0;
    }
    check(argc == 7 || argc == 8, "arguments");
    workers = atoi(argv[1]);
    passes = atoi(argv[2]);
    frame_bytes = atoi(argv[3]);
    flows = atoi(argv[4]);
    both_hooks = strcmp(argv[5], "both") == 0;
    fanout = atoi(argv[6]);
    check(fanout >= 1 && fanout <= 128, "fanout");
    const char *rate = getenv("BENCH_PACE_GBPS");
    if (rate) {
        pace_gbps = atoi(rate);
        check(pace_gbps > 0, "pacing rate");
    }
    short_replies = argc == 8;
    check(!short_replies || (strcmp(argv[7], "ack") == 0 && frame_bytes > max_header), "reply mode");
    check(both_hooks || strcmp(argv[5], "ingress") == 0, "hook selection");
    check(workers >= 1 && workers <= max_workers && passes >= 1 && passes <= 30000 &&
          frame_bytes >= 62 && frame_bytes <= max_frame &&
          flows >= 2 * workers && flows <= 300000 && flows % 4 == 0, "fixture dimensions");
    prefix_bytes = frame_bytes < max_header ? frame_bytes : max_header;
    int file = open("/bench/frames", O_RDONLY);
    struct stat st;
    check(file >= 0 && fstat(file, &st) == 0 && st.st_size == 2 * flows * prefix_bytes, "fixture");
    frames = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, file, 0);
    check(frames != MAP_FAILED, "mmap");
    close(file);
    // The launcher selects a possibly non-contiguous set of CPUs. Assign
    // flow pairs by worker index, independently of the physical CPU numbers.
    cpu_set_t allowed;
    check(sched_getaffinity(0, sizeof(allowed), &allowed) == 0, "sender CPU set");
    check(CPU_COUNT(&allowed) >= workers, "too few available sender CPUs");
    pthread_t threads[max_workers];
    struct worker assignments[max_workers];
    check(pthread_barrier_init(&ready, NULL, workers + 1) == 0, "barrier");
    int cpu = 0;
    for (int i = 0; i < workers; ++i) {
        while (!CPU_ISSET(cpu, &allowed))
            ++cpu;
        assignments[i] = (struct worker){i, cpu++};
        check(pthread_create(&threads[i], NULL, send_frames, &assignments[i]) == 0, "thread");
    }
    // Exclude per-worker socket setup and construction of the frame vectors.
    // The second barrier releases every sender after we start the clock.
    pthread_barrier_wait(&ready);
    send_start_ns = now_ns();
    pthread_barrier_wait(&ready);
    for (int i = 0; i < workers; ++i)
        check(pthread_join(threads[i], NULL) == 0, "join");
    printf("start_ns=%lld end_ns=%lld sent=%lld\n", send_start_ns, now_ns(), 2LL * flows * passes);
}

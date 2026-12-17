// Scheduling and timing shared by the isolated veth workload generators.
#pragma once
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

enum { max_workers = 64 };
struct worker {
    int index, cpu;
};

static pthread_barrier_t ready;
static long long send_start_ns;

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

// Absolute deadlines avoid adding wakeup delays to every batch.
static void pace_until(long long elapsed_ns) {
    long long deadline = send_start_ns + elapsed_ns;
    if (deadline > now_ns()) {
        struct timespec until = {deadline / 1000000000, deadline % 1000000000};
        int rc;
        do {
            rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &until, NULL);
        } while (rc == EINTR);
        check(rc == 0, "pacing");
    }
}

static void pin_worker(int cpu) {
    cpu_set_t mask;
    CPU_ZERO(&mask);
    CPU_SET(cpu, &mask);
    check(sched_setaffinity(0, sizeof(mask), &mask) == 0, "affinity");
}

static void wait_for_start(void) {
    pthread_barrier_wait(&ready);
    pthread_barrier_wait(&ready);
}

// The launcher selects a possibly non-contiguous set of CPUs. Assign
// flows by worker index, independently of the physical CPU numbers.
static void assign_workers(struct worker *assignments, int count) {
    cpu_set_t allowed;
    check(count >= 1 && count <= max_workers, "number of senders");
    check(sched_getaffinity(0, sizeof(allowed), &allowed) == 0, "sender CPU set");
    check(CPU_COUNT(&allowed) >= count, "too few available sender CPUs");
    int cpu = 0;
    for (int i = 0; i < count; ++i) {
        while (!CPU_ISSET(cpu, &allowed))
            ++cpu;
        assignments[i] = (struct worker){i, cpu++};
    }
}

static void run_workers(struct worker *assignments, int count, void *(*send_frames)(void *),
                        long long packets) {
    pthread_t threads[max_workers];
    check(pthread_barrier_init(&ready, NULL, count + 1) == 0, "barrier");
    for (int i = 0; i < count; ++i)
        check(pthread_create(&threads[i], NULL, send_frames, &assignments[i]) == 0, "thread");

    // Exclude per-worker setup. The second barrier releases every sender
    // after we start the clock.
    pthread_barrier_wait(&ready);
    send_start_ns = now_ns();
    pthread_barrier_wait(&ready);
    for (int i = 0; i < count; ++i)
        check(pthread_join(threads[i], NULL) == 0, "join");
    printf("start_ns=%lld end_ns=%lld sent=%lld\n", send_start_ns, now_ns(), packets);
}

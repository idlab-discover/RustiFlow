#pragma once
#ifdef __CUDACC_RTC__
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
#else
#include <stdint.h>
#endif

// One to sixteen samples in capture order. Bits 0..19 hold the gap in
// microseconds, bits 20..30 the IP length, and bit 31 is set for forward.
// reset=1 starts a fresh generation in this slot. offset=length-payload.
typedef struct {
    uint32_t slot, samples[16];
    uint16_t offset;
    uint8_t header, count;
    uint32_t reset;
} RfFold;

typedef struct {
    double mean, m2;
} RfMoments;

typedef struct {
    RfMoments moments;
    double total;
    uint32_t min, max;
} RfIntervals;

typedef struct {
    RfMoments packet, payload;
    uint64_t bytes;
    uint16_t min, max;
    uint32_t nonempty;
} RfSizes;

typedef struct {
    RfMoments moments;
    double total, min, max;
    uint64_t count;
} RfSeries;

typedef struct {
    RfSeries packets, bytes, duration;
} RfBulk;

// All [2] arrays use forward, backward order. Timestamp offsets are us.
// Interval extrema and first/last timestamps are us relative to start.
// IAT totals and moments use milliseconds, as do all bulk durations.
// Empty RfSeries have count zero and zero-filled extrema.
typedef struct {
    RfIntervals aggregate, direction[2];
    uint32_t counts[2], first[2], last[2];
    RfSizes dir[2];
    RfMoments payload;
    uint16_t first_length, offset;
    uint8_t header, varying;
    uint16_t reserved;
    RfBulk bulk[2];
    uint64_t open_bytes;
    uint32_t open_start, open_last, open_count, open_forward;
} RfSummary;

#ifndef __CUDACC_RTC__
#ifdef __cplusplus
extern "C" {
#endif
// Call before creating an engine. Incompatible layouts or semantics must
// use a new versioned symbol, even if the two structure sizes stay equal.
int rf_gpu_abi_v1(uint32_t fold_bytes, uint32_t summary_bytes);
// All calls on the creating thread, zero on success. Each submit is copied
// before returning. Gather waits for prior submits and returns in ID order.
// n <= max_batch for submit and gather. Slot zero is valid.
int rf_gpu_create(uint32_t max_slots, uint32_t max_batch, void **out);
int rf_gpu_submit(void *handle, const RfFold *folds, uint32_t n);
int rf_gpu_gather(void *handle, const uint32_t *ids, uint32_t n, RfSummary *out);
int rf_gpu_sync(void *handle);
int rf_gpu_destroy(void *handle);
const char *rf_gpu_error(int status);
#ifdef __cplusplus
}
#endif
#endif

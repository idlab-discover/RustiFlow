#include "jobs.h"

static_assert(sizeof(RfFold) == 76 && sizeof(RfJob) == 80 && sizeof(RfSummary) == 552);
#define INLINE __device__ __forceinline__

// Mirror Rust's per-sample FP64 order. The build disables contraction.
INLINE void add(RfMoments &m, double x, uint32_t n) {
    double delta = x - m.mean;
    if (delta == 0.0) return;
    m.mean += delta / (double)n;
    m.m2 += delta * (x - m.mean);
}

INLINE void interval(RfIntervals &s, uint32_t micros, uint32_t n) {
    if (n == 1 || micros < s.min) s.min = micros;
    if (micros > s.max) s.max = micros;
    double ms = (double)micros / 1000.0;
    s.total += ms;
    add(s.moments, ms, n);
}

INLINE void sample(RfSeries &s, double value) {
    if (!s.count || value < s.min) s.min = value;
    if (!s.count || value > s.max) s.max = value;
    s.total += value;
    ++s.count;
    add(s.moments, value, (uint32_t)s.count);
}

INLINE void bulk(RfSummary &s, uint32_t d, uint32_t age, uint32_t gap, uint32_t length) {
    if (!s.open_count || s.open_forward != (1 - d) || gap > 1000000) {
        if (s.open_count >= 4) {
            RfBulk &b = s.bulk[1 - s.open_forward];
            sample(b.packets, (double)s.open_count);
            sample(b.bytes, (double)s.open_bytes);
            sample(b.duration, (double)(s.open_last - s.open_start) / 1000.0);
        }
        s.open_start = age;
        s.open_forward = 1 - d;
        s.open_count = 0;
        s.open_bytes = 0;
    }
    s.open_last = age;
    ++s.open_count;
    s.open_bytes += length;
}

INLINE void lengths(RfSummary &s, uint32_t d, uint32_t length, uint32_t n) {
    if (!s.varying) {
        if (s.first_length == length) return;
        if (!s.first_length) {
            s.first_length = length;
            return;
        }
        // Expand the exact constant prefix only when the length changes.
        uint32_t payload = s.first_length - s.offset;
        for (uint32_t k = 0; k < 2; ++k) {
            if (!s.counts[k]) continue;
            RfSizes &a = s.dir[k];
            a.packet.mean = (double)s.first_length;
            a.payload.mean = (double)payload;
            a.bytes = (uint64_t)s.counts[k] * s.first_length;
            a.min = a.max = s.first_length;
            a.nonempty = payload ? s.counts[k] : 0;
        }
        s.payload.mean = (double)payload;
        s.varying = 1;
    }
    RfSizes &a = s.dir[d];
    uint32_t payload = length - s.offset;
    add(a.packet, (double)length, s.counts[d] + 1);
    add(a.payload, (double)payload, s.counts[d] + 1);
    add(s.payload, (double)payload, n + 1);
    a.bytes += length;
    if (!s.counts[d] || length < a.min) a.min = length;
    if (length > a.max) a.max = length;
    a.nonempty += payload != 0;
}

INLINE int apply(RfSummary &s, const RfFold &input) {
    if (input.reset) {
        s = RfSummary{};
        s.offset = input.offset;
        s.header = input.header;
    } else if (!s.first_length) {
        return RF_EMPTY;
    } else if (s.offset != input.offset || s.header != input.header) {
        return RF_LAYOUT;
    }
    uint32_t age = s.last[0] > s.last[1] ? s.last[0] : s.last[1];
    uint32_t n = s.counts[0] + s.counts[1];
    for (uint32_t i = 0; i < input.count; ++i, ++n) {
        uint32_t x = input.samples[i];
        uint32_t gap = x & 0xfffff;
        uint32_t length = (x >> 20) & 0x7ff;
        uint32_t d = 1 - (x >> 31);
        if (!length || length < s.offset || age + gap < age || n == 0xffffffffu)
            return RF_RANGE;
        age += gap;
        if (n) interval(s.aggregate, gap, n);
        if (s.counts[d]) interval(s.direction[d], age - s.last[d], s.counts[d]);
        else s.first[d] = age;
        s.last[d] = age;
        lengths(s, d, length, n);
        bulk(s, d, age, gap, length);
        ++s.counts[d];
    }
    return 0;
}

// Request independent word transfers. A monolithic copy otherwise lowers
// to a loop of dependent loads and stores for every 552-byte row.
INLINE void copy_row(RfSummary &dst, const RfSummary &src) {
    dst.aggregate = src.aggregate;
    dst.payload = src.payload;
    dst.first_length = src.first_length;
    dst.offset = src.offset;
    dst.header = src.header;
    dst.varying = src.varying;
    dst.reserved = src.reserved;
    dst.open_bytes = src.open_bytes;
    dst.open_start = src.open_start;
    dst.open_last = src.open_last;
    dst.open_count = src.open_count;
    dst.open_forward = src.open_forward;
    #pragma unroll
    for (unsigned j = 0; j < 2; ++j) {
        dst.direction[j] = src.direction[j];
        dst.counts[j] = src.counts[j];
        dst.first[j] = src.first[j];
        dst.last[j] = src.last[j];
        dst.dir[j] = src.dir[j];
        dst.bulk[j].packets = src.bulk[j].packets;
        dst.bulk[j].bytes = src.bulk[j].bytes;
        dst.bulk[j].duration = src.bulk[j].duration;
    }
}

extern "C" __global__ void fold(const RfJob *jobs, uint32_t n, RfSummary *states, int *error) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n || (jobs[i].next & RF_FOLLOWER)) return;
    // Each lane owns its own row for this entire chain. No lane reads
    // another's scratch. No block-wide barrier is required on a short tail.
    __shared__ RfSummary scratch[RF_FOLD_THREADS];
    RfSummary &s = scratch[threadIdx.x];
    uint32_t slot = jobs[i].input.slot;
    if (!jobs[i].input.reset) copy_row(s, states[slot]);
    for (;;) {
        int failure = apply(s, jobs[i].input);
        if (failure) {
            atomicCAS(error, 0, failure);
            return;
        }
        uint32_t next = jobs[i].next & ~RF_FOLLOWER;
        if (!next) break;
        i = next - 1;
    }
    copy_row(states[slot], s);
}

extern "C" __global__ void gather(const uint32_t *ids, uint32_t n, const RfSummary *states,
                                  RfSummary *output, int *error) {
    uint32_t i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    const RfSummary &s = states[ids[i]];
    if (!s.first_length) atomicCAS(error, 0, RF_EMPTY);
    copy_row(output[i], s);
}

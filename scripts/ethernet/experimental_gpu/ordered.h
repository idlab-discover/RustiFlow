// Fixed-width descriptors shared by the host generator and device kernels.
// No host pointers, tuple IDs, precomputed hashes or direction hints.
#pragma once

#ifdef __CUDACC__
#define LOCAL __device__ __forceinline__
#else
#define LOCAL static inline
#endif

typedef unsigned long long U64;
typedef unsigned int U32;
typedef unsigned short U16;

typedef struct {
    U32 src[4], dst[4];
    U16 sport, dport, proto, family;
} Key;

typedef struct {
    Key key;
    U64 us;
    U32 seq, ack;
    U16 length, payload, window;
    unsigned char flags, ttl;
} Packet;

#ifdef WIDE
typedef double Value;
typedef double Total;
#define ROW_BYTES 1376
#else
typedef U32 Value;
typedef U64 Total;
#define ROW_BYTES 432
#endif

typedef struct {
    U64 n;
    Total sum;
    double mean, m2;
    Value minimum, maximum;
} Samples;

typedef struct {
    Samples length, payload, gap;
    U64 last;
#ifdef WIDE
    U64 first;
#endif
} Side;

typedef struct {
    U32 representative, head;
} Cell;

typedef struct {
    U32 rows, failed;
} Status;

LOCAL void add_sample(Samples *s, Value x) {
    if (!s->n || x < s->minimum) s->minimum = x;
    if (x > s->maximum) s->maximum = x;
    s->sum += x;
    s->n++;
    double delta = (double)x - s->mean;
    s->mean += delta / (double)s->n;
    s->m2 += delta * ((double)x - s->mean);
}

#ifdef WIDE
#include "wide.h"
#endif

typedef struct {
    Key first;
    U64 digest;
    Side all, direction[2];
#ifdef WIDE
    Wide extra;
#endif
} Row;

LOCAL void observe(Side *side, const Packet *p, U64 timestamp) {
#ifdef WIDE
    if (side->length.n) add_sample(&side->gap, (double)(timestamp - side->last) / 1000.0);
    else side->first = timestamp;
#else
    if (side->length.n) add_sample(&side->gap, (U32)(timestamp - side->last));
#endif
    side->last = timestamp;
    add_sample(&side->length, p->length);
    add_sample(&side->payload, p->payload);
}

LOCAL void accumulate(Row *row, const Packet *p, U64 epoch, U32 reverse) {
    U64 timestamp = epoch + p->us;
#ifdef WIDE
    observe_wide(&row->extra, p, timestamp, row->all.last, reverse);
#endif
    observe(&row->all, p, timestamp);
    observe(&row->direction[reverse], p, timestamp);
    // Noncommutative, including packets with the same microsecond timestamp.
    U64 token = ((U64)p->seq << 32) ^ p->ack ^ (timestamp << 1) ^ reverse;
    token ^= ((U64)p->flags << 56) ^ ((U64)p->window << 40) ^ ((U64)p->ttl << 32);
    token ^= ((U64)p->length << 16) ^ p->payload;
    row->digest = (row->digest ^ token) * 0x9e3779b97f4a7c15ULL;
}

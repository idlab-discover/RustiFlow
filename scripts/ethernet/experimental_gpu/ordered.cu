#include "ordered.h"

static_assert(sizeof(Packet) == 64 && sizeof(Row) == ROW_BYTES);

extern "C" {
__device__ __constant__ U32 row_bytes = sizeof(Row);
}

LOCAL U32 mix(U32 x) {
    x ^= x >> 16;
    x *= 0x7feb352d;
    x ^= x >> 15;
    x *= 0x846ca68b;
    return x ^ (x >> 16);
}

LOCAL U32 endpoint(const U32 *addr, U16 port) {
    U32 h = port;
    for (U32 j = 0; j < 4; ++j) h = h * 0x9e3779b9 + addr[j];
    return mix(h);
}

LOCAL U32 hash_key(const Key *k) {
    U32 a = endpoint(k->src, k->sport), b = endpoint(k->dst, k->dport);
    return mix(a + b + (k->proto << 8) + k->family);
}

// The probe hash never determines key identity.
LOCAL int direction(const Key *k, const Key *other) {
    if (k->proto != other->proto || k->family != other->family) return -1;
    bool same = k->sport == other->sport && k->dport == other->dport;
    bool back = k->sport == other->dport && k->dport == other->sport;
    for (U32 j = 0; j < 4; ++j) {
        same &= k->src[j] == other->src[j] && k->dst[j] == other->dst[j];
        back &= k->src[j] == other->dst[j] && k->dst[j] == other->src[j];
    }
    return same ? 0 : (back ? 1 : -1);
}

// Zero denotes an empty cell. A new representative points into this immutable
// batch, an existing one into the immutable prefix of rows. All indices are
// one-based. The first thread adding to a list becomes its sole reducer.
constexpr U32 TAG = 1u << 31;
extern "C" __global__ void classify(const Packet *batch, U32 n, Cell *cells, U32 mask,
                                    const Row *rows, U32 *owners, U32 *links, Status *status) {
    U32 i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n) return;
    const Key *key = &batch[i].key;
    U32 slot = hash_key(key) & mask;
    for (U32 attempts = 0; attempts <= mask; ++attempts) {
        U32 seen = atomicCAS(&cells[slot].representative, 0u, (i + 1) | TAG);
        if (seen) {
            const Key *other = seen & TAG ? &batch[(seen & ~TAG) - 1].key : &rows[seen - 1].first;
            if (direction(key, other) < 0) {
                slot = (slot + 1) & mask;
                continue;
            }
        }
        U32 prev = atomicExch(&cells[slot].head, i + 1);
        links[i + 1] = prev;
        owners[i] = slot | (prev ? 0 : TAG);
        return;
    }
    owners[i] = 0;
    atomicExch(&status->failed, 1u);
}

// Restore *input ordinal* order independently for each linked list. Merge
// runs of 1, 2, 4, ... entries without reserving per-thread scratch or
// imposing a limit on multiplicity. Singleton groups take no sorting pass.
LOCAL U32 restore(U32 head, U32 *links) {
    if (!links[head]) return head;
    for (U32 width = 1;; width *= 2) {
        U32 left = head, tail = 0, merges = 0;
        while (left) {
            ++merges;
            U32 right = left, a = 0, b = width;
            while (a < width && right) {
                right = links[right];
                ++a;
            }
            while (a || (right && b)) {
                U32 next;
                if (a && (!right || !b || left < right)) {
                    next = left;
                    left = links[left];
                    --a;
                } else {
                    next = right;
                    right = links[right];
                    --b;
                }
                if (tail) links[tail] = next;
                else head = next;
                tail = next;
            }
            left = right;
        }
        links[tail] = 0;
        if (merges == 1) return head;
    }
}

extern "C" __global__ void reduce(const Packet *batch, U32 n, Cell *cells, Row *rows,
                                  U32 limit, const U32 *owners, U32 *links,
                                  Status *status, U64 epoch) {
    U32 i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= n || !(owners[i] & TAG)) return;
    Cell *cell = &cells[owners[i] & ~TAG];
    U32 head = restore(cell->head, links);
    cell->head = 0;
    U32 id = cell->representative;
    if (id & TAG) {
        id = atomicAdd(&status->rows, 1u) + 1;
        if (id > limit) {
            // Invalidate this cell before any subsequent launch can read it.
            cell->representative = 0;
            atomicExch(&status->failed, 1u);
            return;
        }
        rows[id - 1].first = batch[head - 1].key;
        cell->representative = id;
    }
    Row *row = &rows[id - 1];
    for (U32 j = head; j; j = links[j]) {
        const Packet *p = &batch[j - 1];
        int reverse = direction(&row->first, &p->key);
        if (reverse < 0) {
            atomicExch(&status->failed, 1u);
            return;
        }
        accumulate(row, p, epoch, (U32)reverse);
    }
}

// Exercise the real CQ consumer without a NIC. Model two 32 KiB blocks,
// start near the end of one and hold its frames across a poll boundary.
#include <assert.h>
#include <errno.h>
#include <infiniband/mlx5dv.h>

static int busy;
static int clock_snapshot(struct ibv_context *ctx, struct mlx5dv_clock_info *clock) {
    (void)ctx;
    if (busy) {
        busy--;
        return EBUSY;
    }
    *clock = (struct mlx5dv_clock_info){.nsec = 100000, .mult = 3, .mask = UINT64_MAX};
    return 0;
}
#define mlx5dv_get_clock_info clock_snapshot
#include "receive.c"
#undef mlx5dv_get_clock_info

static void publish(struct mlx5_cqe64 *ring, uint32_t ci, unsigned block,
                    unsigned start, unsigned used, unsigned len) {
    ring[ci & 7] = (struct mlx5_cqe64){
        .wqe_id = htobe16(block),
        .wqe_counter = htobe16(start),
        .byte_cnt = htobe32((used << 16) | (len ? len : (1u << 31))),
        .timestamp = htobe64(7),
        .op_own = (MLX5_CQE_RESP_SEND << 4) | !!(ci & 8),
    };
}

static void exercise(unsigned width) {
    struct receiver *r = calloc(1, sizeof(*r) + sizeof(struct queue));
    assert(r);
    struct queue *q = r->queues;
    struct striding *m = calloc(1, sizeof(*m) + 2 * sizeof(*m->refs));
    q->multi = m;
    q->bytes = malloc(2 * BLOCK_BYTES);
    assert(m && q->bytes);
    unsigned strides = BLOCK_BYTES / width;
    m->blocks = 2;
    m->width = width;
    m->per_block = strides;
    m->consumed = strides - 3;
    m->read = m->released = UINT32_MAX;
    uint32_t ci = m->ci = UINT32_MAX - 2;
    struct mlx5_cqe64 ring[8] = {0};
    for (unsigned i = 0; i < 8; i++) ring[i].op_own = MLX5_CQE_INVALID << 4;
    uint32_t cq = 0, rq = 0;
    m->completions.cqe_cnt = 8;
    m->completions.buf = ring;
    m->completions.dbrec = &cq;
    m->receive.dbrec = &rq;
    struct frame data[3] = {0};
    assert(!rf_poll(r, 0, data, 3));
    publish(ring, ci++, UINT16_MAX, strides - 3, 1, 60);
    publish(ring, ci++, UINT16_MAX, strides - 2, 2, width + 1);
    publish(ring, ci++, 0, 0, 1, width);
    publish(ring, ci++, 0, 1, strides - 1, 0);
    // A failed clock snapshot must not consume any completions.
    busy = 1024;
    assert(rf_poll(r, 0, data, 3) == -EIO && m->ci == UINT32_MAX - 2);
    busy = 3;
    assert(rf_poll(r, 0, data, 2) == 2);
    assert(data[0].bytes == q->bytes + 2 * BLOCK_BYTES - 3 * width);
    assert(data[0].len == 60 && data[0].ns == 100021 && data[0].slot == 1);
    assert(data[1].bytes == data[0].bytes + width && data[1].len == width + 1);
    assert(m->read == 0 && m->released == UINT32_MAX);
    assert(rf_poll(r, 0, &data[2], 1) == 1);
    assert(data[2].bytes == q->bytes && data[2].len == width);
    assert(!rf_poll(r, 0, data, 3)); // Filler only.
    assert(be32toh(cq) == 1 && m->read == 1 && m->consumed == 0);
    // No block can go back until the oldest held frame is released.
    assert(!rf_repost(r, 0, &data[1], 2));
    assert(!rq && m->released == UINT32_MAX);
    assert(!rf_repost(r, 0, data, 1));
    assert(be32toh(rq) == 3 && m->released == m->read);
    assert(rf_repost(r, 0, data, 1) == EINVAL);
    publish(ring, ci, 1, 0, 1, width + 1);
    assert(rf_poll(r, 0, data, 3) == -EMSGSIZE);
    publish(ring, ci, 1, 0, strides + 1, width);
    assert(rf_poll(r, 0, data, 3) == -EOVERFLOW);
    publish(ring, ci, 0, 0, 1, width);
    assert(rf_poll(r, 0, data, 3) == -ESTALE);
    ring[ci & 7].op_own = MLX5_CQE_RESP_ERR << 4;
    assert(rf_poll(r, 0, data, 3) == -EPROTO);
    assert(m->ci == ci && !m->refs[0] && !m->refs[1]);
    free(q->bytes);
    free(m);
    free(r);
}

int main(void) {
    assert(valid_striding(64, 32768));
    assert(valid_striding(64, 2097152));
    assert(valid_striding(256, 1048576));
    assert(!valid_striding(256, 2097152));
    assert(!valid_striding(64, 4194304));
    assert(!valid_striding(64, 1048577));
    assert(!valid_striding(64, 16384));
    assert(!valid_striding(128, 32768));
    exercise(64);
    exercise(256);
}

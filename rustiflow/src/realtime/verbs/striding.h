// Optional multi-packet receive queues on mlx5. Each work request points to
// one registered 32 KiB block for its entire life. The NIC packs complete
// Ethernet frames into consecutive strides and emits one timestamp per frame.
// mlx5dv_init_obj transfers ownership of both rings to the polling worker.
// Do not use ibv_poll_cq or ibv_post_wq_recv on either ring after that point.
#pragma once

enum { BLOCK_BYTES = 32768 };
_Static_assert(sizeof(struct mlx5_cqe64) == 64, "unexpected mlx5 CQE layout");

struct striding {
    struct mlx5dv_cq completions;
    struct mlx5dv_rwq receive;
    unsigned width, per_block, blocks;
    // Counts wrap independently. The difference between the block counters
    // is bounded by the queue depth, which is much smaller than UINT_MAX.
    uint32_t ci, read, released;
    unsigned consumed;
    uint16_t refs[]; // Held frames, including descriptors in the reorder window.
};

// Validate before allocating the completion ring. At 2^21 x 64 the RQ
// has 4096 blocks, below the existing maximum of 8192 at 2^20 x 256.
static int valid_striding(unsigned width, unsigned depth) {
    unsigned limit = width == 64 ? 2097152 : 1048576;
    return (width == 64 || width == 256) && depth >= 32768 && depth <= limit &&
           !(depth & (depth - 1));
}

static int open_striding(struct ibv_context *ctx, struct queue *q,
                         struct ibv_wq_init_attr *wa, unsigned width, unsigned depth) {
    // The ordering between DMA writes and the owner-byte load is tested on
    // coherent x86-64 hosts only. Other targets can use the normal provider.
#if !defined(__x86_64__)
    return EOPNOTSUPP;
#endif
    struct mlx5dv_context caps = {.comp_mask = MLX5DV_CONTEXT_MASK_STRIDING_RQ};
    int rc = mlx5dv_query_device(ctx, &caps);
    if (rc) return rc;
    struct mlx5dv_striding_rq_caps r = caps.striding_rq_caps;
    unsigned log_bytes = __builtin_ctz(width);
    unsigned per_block = BLOCK_BYTES / width;
    unsigned log_strides = __builtin_ctz(per_block);
    if (!(caps.comp_mask & MLX5DV_CONTEXT_MASK_STRIDING_RQ) ||
        !(r.supported_qpts & (1u << IBV_QPT_RAW_PACKET)) ||
        log_bytes < r.min_single_stride_log_num_of_bytes ||
        log_bytes > r.max_single_stride_log_num_of_bytes ||
        log_strides < r.min_single_wqe_log_num_of_strides ||
        log_strides > r.max_single_wqe_log_num_of_strides)
        return EOPNOTSUPP;
    unsigned blocks = depth / per_block;
    struct striding *m = calloc(1, sizeof(*m) + blocks * sizeof(*m->refs));
    if (!m) return ENOMEM;
    q->multi = m;
    m->blocks = blocks;
    m->width = width;
    m->per_block = per_block;
    struct mlx5dv_wq_init_attr dv = {
        .comp_mask = MLX5DV_WQ_INIT_ATTR_MASK_STRIDING_RQ,
        .striding_rq_attrs = {.single_stride_log_num_of_bytes = log_bytes,
                              .single_wqe_log_num_of_strides = log_strides},
    };
    wa->max_wr = blocks;
    q->wq = mlx5dv_create_wq(ctx, wa, &dv);
    return q->wq ? 0 : (errno ? errno : EIO);
}

static int start_striding(struct queue *q) {
    struct striding *m = q->multi;
    struct mlx5dv_obj obj = {
        .cq = {.in = ibv_cq_ex_to_cq(q->cq), .out = &m->completions},
        .rwq = {.in = q->wq, .out = &m->receive},
    };
    int rc = mlx5dv_init_obj(&obj, MLX5DV_OBJ_CQ | MLX5DV_OBJ_RWQ);
    if (rc) return rc;
    unsigned entries = m->completions.cqe_cnt;
    if (m->receive.wqe_cnt != m->blocks || m->receive.stride != 32 ||
        m->completions.cqe_size != 64 || entries <= m->blocks * m->per_block ||
        (entries & (entries - 1)))
        return EOPNOTSUPP;
    // Each striding RQ descriptor starts with a 16-byte next segment
    // initialized by the provider. Only replace its data segment.
    for (unsigned i = 0; i < m->blocks; i++) {
        uint8_t *start = (uint8_t *)m->receive.buf + i * m->receive.stride;
        struct mlx5_wqe_data_seg *data = (void *)(start + 16);
        mlx5dv_set_data_seg(data, BLOCK_BYTES, q->mr->lkey,
                           (uintptr_t)q->bytes + (size_t)i * BLOCK_BYTES);
    }
    __atomic_store_n(m->receive.dbrec, htobe32(m->blocks), __ATOMIC_RELEASE);
    return 0;
}

// Return whole, consecutive blocks only. A filler can finish a block while
// a descriptor from its beginning still lives in the Rust reorder window.
static void release_blocks(struct striding *m) {
    uint32_t before = m->released;
    while (m->released != m->read && !m->refs[m->released & (m->blocks - 1)])
        m->released++;
    if (before != m->released)
        __atomic_store_n(m->receive.dbrec, htobe32((m->released + m->blocks) & 0xffff),
                         __ATOMIC_RELEASE);
}

static struct mlx5_cqe64 *next_cqe(struct striding *m) {
    unsigned size = m->completions.cqe_cnt;
    struct mlx5_cqe64 *cqes = m->completions.buf;
    struct mlx5_cqe64 *c = &cqes[m->ci & (size - 1)];
    // The device publishes ownership after writing the CQE and packet.
    uint8_t op = __atomic_load_n(&c->op_own, __ATOMIC_ACQUIRE);
    if ((op & 1) != !!(m->ci & size) || (op >> 4) == MLX5_CQE_INVALID) return NULL;
    return c;
}

static int consume(struct queue *q, struct mlx5_cqe64 *c, struct frame *out) {
    struct striding *m = q->multi;
    if (mlx5dv_get_cqe_opcode(c) != MLX5_CQE_RESP_SEND || mlx5dv_get_cqe_format(c))
        return -EPROTO;
    // Striding RQ packs the byte length, stride count and filler bit into
    // byte_cnt. A filler consumes leftover space but is never a packet.
    uint32_t word = be32toh(c->byte_cnt);
    unsigned used = (word >> 16) & 0x3fff;
    unsigned begin = m->consumed;
    unsigned slot = m->read & (m->blocks - 1);
    if (!used || used > m->per_block - begin || m->read - m->released >= m->blocks)
        return -EOVERFLOW;
    int packet = !(word & (1u << 31));
    if (packet) {
        if ((be16toh(c->wqe_id) & (m->blocks - 1)) != slot || be16toh(c->wqe_counter) != begin)
            return -ESTALE;
        unsigned len = word & 0xffff;
        if (!len || len > used * m->width) return -EMSGSIZE;
        const uint8_t *bytes = q->bytes + (size_t)slot * BLOCK_BYTES + begin * m->width;
        __builtin_prefetch(bytes);
        m->refs[slot]++;
        *out = (struct frame){bytes, be64toh(c->timestamp), len, slot};
    }
    m->consumed += used;
    if (m->consumed == m->per_block) {
        m->consumed = 0;
        m->read++;
    }
    return packet;
}

static int poll_striding(struct ibv_context *ctx, struct queue *q, struct frame *out, int capacity) {
    struct striding *m = q->multi;
    struct mlx5_cqe64 *c = next_cqe(m);
    if (!c) return 0;
    struct mlx5dv_clock_info clock;
    if (read_clock(ctx, &clock)) return -EIO;
    int n = 0;
    do {
        int rc = consume(q, c, &out[n]);
        if (rc < 0) return rc;
        if (rc) {
            out[n].ns = mlx5dv_ts_to_ns(&clock, out[n].ns);
            n++;
        }
        m->ci++;
    } while (n < capacity && (c = next_cqe(m)));
    __atomic_store_n(m->completions.dbrec, htobe32(m->ci & 0xffffffu), __ATOMIC_RELEASE);
    if (!n) release_blocks(m);
    return n;
}

static int return_strides(struct striding *m, const struct frame *frames, int n) {
    for (int i = 0; i < n; i++) {
        unsigned slot = frames[i].slot;
        if (slot >= m->blocks || !m->refs[slot]) return EINVAL;
        m->refs[slot]--;
    }
    release_blocks(m);
    return 0;
}

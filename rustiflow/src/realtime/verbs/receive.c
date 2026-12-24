// Host-side raw Ethernet receive. libibverbs exposes polling and posting as
// inline functions, so keep its types and ownership on this side of the ABI.
#include <arpa/inet.h>
#include <errno.h>
#include <infiniband/verbs.h>
#include <infiniband/mlx5dv.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum { DEPTH = 32768, MAX_QUEUES = 32, RSS_SLOTS = 1024 };

struct queue {
    struct ibv_cq_ex *cq;
    struct ibv_wq *wq;
    struct ibv_mr *mr;
    uint8_t *bytes;
    struct striding *multi;
    struct ibv_sge sge[DEPTH];
    struct ibv_recv_wr wr[DEPTH];
};

// Hardware must hash both directions of a biflow into the same queue.
// Keep IPv6 address-only even across extension and fragment headers.
enum traffic { UDP4, TCP4, ICMP4, IPV6, CLASSES };
static const uint64_t fields[CLASSES] = {
    [UDP4] = IBV_RX_HASH_SRC_IPV4 | IBV_RX_HASH_DST_IPV4 | IBV_RX_HASH_SRC_PORT_UDP |
             IBV_RX_HASH_DST_PORT_UDP,
    [TCP4] = IBV_RX_HASH_SRC_IPV4 | IBV_RX_HASH_DST_IPV4 | IBV_RX_HASH_SRC_PORT_TCP |
             IBV_RX_HASH_DST_PORT_TCP,
    [ICMP4] = IBV_RX_HASH_SRC_IPV4 | IBV_RX_HASH_DST_IPV4,
    [IPV6] = IBV_RX_HASH_SRC_IPV6 | IBV_RX_HASH_DST_IPV6,
};

struct receiver {
    struct ibv_context *ctx;
    struct ibv_pd *pd;
    struct ibv_rwq_ind_table *table;
    struct ibv_qp *qp[CLASSES];
    struct ibv_flow *flow[CLASSES];
    unsigned count, slots;
    struct queue queues[];
};

struct frame {
    const uint8_t *bytes;
    uint64_t ns;
    uint32_t len;
    uint32_t slot;
};

int rf_detach(struct receiver *rx) {
    int result = 0;
    for (unsigned i = 0; i < CLASSES; i++) {
        if (!rx->flow[i]) continue;
        int rc = ibv_destroy_flow(rx->flow[i]);
        if (rc)
            result = rc;
        else
            rx->flow[i] = NULL;
    }
    return result;
}

void rf_close(struct receiver *rx) {
    rf_detach(rx);
    for (unsigned i = 0; i < CLASSES; i++) {
        if (rx->qp[i]) ibv_destroy_qp(rx->qp[i]);
    }
    if (rx->table) ibv_destroy_rwq_ind_table(rx->table);
    for (unsigned i = 0; i < rx->count; i++) {
        struct queue *q = &rx->queues[i];
        free(q->multi);
        if (q->wq && ibv_destroy_wq(q->wq)) continue;
        if (q->cq) ibv_destroy_cq(ibv_cq_ex_to_cq(q->cq));
        if (q->mr && ibv_dereg_mr(q->mr)) continue;
        free(q->bytes);
    }
    if (rx->pd) ibv_dealloc_pd(rx->pd);
    if (rx->ctx) ibv_close_device(rx->ctx);
    free(rx);
}

// Reading wall-clock completions can consume a CQE before reporting
// EBUSY. Read ticks and retry only the clock snapshot instead.
static int read_clock(struct ibv_context *ctx, struct mlx5dv_clock_info *clock) {
    for (unsigned attempt = 0; attempt < 1024; attempt++) {
        int rc = mlx5dv_get_clock_info(ctx, clock);
        if (rc != EBUSY) return rc;
    }
    return EBUSY;
}

#include "striding.h"

static int init_queue(struct receiver *rx, struct queue *q, unsigned stride,
                      unsigned width, unsigned depth) {
    struct ibv_cq_init_attr_ex ca = {
        .cqe = width ? depth : DEPTH,
        .wc_flags = IBV_WC_EX_WITH_BYTE_LEN | IBV_WC_EX_WITH_COMPLETION_TIMESTAMP,
        .comp_mask = IBV_CQ_INIT_ATTR_MASK_FLAGS,
        .flags = IBV_CREATE_CQ_ATTR_SINGLE_THREADED,
    };
    q->cq = ibv_create_cq_ex(rx->ctx, &ca);
    if (!q->cq) return errno ? errno : EIO;
    struct ibv_wq_init_attr wa = {
        .wq_type = IBV_WQT_RQ,
        .max_wr = DEPTH,
        .max_sge = 1,
        .pd = rx->pd,
        .cq = ibv_cq_ex_to_cq(q->cq),
    };
    if (width) {
        int err = open_striding(rx->ctx, q, &wa, width, depth);
        if (err) return err;
    } else {
        q->wq = ibv_create_wq(rx->ctx, &wa);
        if (!q->wq) return errno ? errno : EIO;
    }
    struct ibv_wq_attr ready = {.attr_mask = IBV_WQ_ATTR_STATE, .wq_state = IBV_WQS_RDY};
    int rc = ibv_modify_wq(q->wq, &ready);
    if (rc) return rc;
    size_t size = width ? (size_t)width * depth : (size_t)stride * DEPTH;
    q->bytes = aligned_alloc(4096, size);
    if (!q->bytes) return ENOMEM;
    q->mr = ibv_reg_mr(rx->pd, q->bytes, size, IBV_ACCESS_LOCAL_WRITE);
    if (!q->mr) return errno ? errno : EIO;
    if (q->multi) return start_striding(q);
    for (unsigned i = 0; i < DEPTH; i++) {
        q->sge[i] = (struct ibv_sge){
            .addr = (uintptr_t)(q->bytes + i * stride),
            .length = stride,
            .lkey = q->mr->lkey,
        };
        q->wr[i] = (struct ibv_recv_wr){
            .wr_id = i,
            .sg_list = &q->sge[i],
            .num_sge = 1,
            .next = i + 1 == DEPTH ? NULL : &q->wr[i + 1],
        };
    }
    struct ibv_recv_wr *bad;
    return ibv_post_wq_recv(q->wq, q->wr, &bad);
}

// The indirection table needs a power of two entries. Its queue count can
// be smaller. Repeat the queues evenly so their weights differ by at most
// one slot. Keep the original table for power-of-two worker counts.
static int init_table(struct receiver *rx) {
    unsigned slots = rx->count;
    if (slots & (slots - 1)) {
        struct ibv_device_attr_ex attr = {0};
        int rc = ibv_query_device_ex(rx->ctx, NULL, &attr);
        if (rc) return rc;
        slots = RSS_SLOTS;
        while (slots > attr.rss_caps.max_rwq_indirection_table_size)
            slots /= 2;
        if (slots < rx->count) return EOPNOTSUPP;
    }
    struct ibv_wq *wqs[RSS_SLOTS];
    for (unsigned i = 0; i < slots; i++)
        wqs[i] = rx->queues[i % rx->count].wq;
    struct ibv_rwq_ind_table_init_attr ta = {
        .log_ind_tbl_size = __builtin_ctz(slots),
        .ind_tbl = wqs,
    };
    rx->slots = slots;
    rx->table = ibv_create_rwq_ind_table(rx->ctx, &ta);
    return rx->table ? 0 : (errno ? errno : EIO);
}

struct receiver *rf_open(const char *device, unsigned count, unsigned stride,
                         unsigned width, unsigned depth) {
    if (!count || count > MAX_QUEUES || !stride || stride > 16384 ||
        (width ? !valid_striding(width, depth) : depth != 0)) {
        errno = EINVAL;
        return NULL;
    }
    struct receiver *rx = calloc(1, sizeof(*rx) + count * sizeof(struct queue));
    if (!rx) return NULL;
    rx->count = count;
    struct ibv_device **list = ibv_get_device_list(NULL);
    if (!list) goto fail;
    errno = ENODEV;
    for (int i = 0; list[i]; i++) {
        if (!strcmp(ibv_get_device_name(list[i]), device)) {
            rx->ctx = ibv_open_device(list[i]);
            break;
        }
    }
    ibv_free_device_list(list);
    if (!rx->ctx) goto fail;
    rx->pd = ibv_alloc_pd(rx->ctx);
    if (!rx->pd) goto fail;
    for (unsigned i = 0; i < count; i++) {
        int rc = init_queue(rx, &rx->queues[i], stride, width, depth);
        if (rc) {
            errno = rc;
            goto fail;
        }
    }
    int rc = init_table(rx);
    if (rc) {
        errno = rc;
        goto fail;
    }
    // A repeating 16-bit Toeplitz key makes the address and port
    // contributions invariant under exchanging the two endpoints.
    uint8_t key[40];
    for (unsigned i = 0; i < sizeof(key); i++)
        key[i] = i % 2 ? 0x5a : 0x6d;
    struct ibv_qp_init_attr_ex qa = {
        .qp_type = IBV_QPT_RAW_PACKET,
        .pd = rx->pd,
        .rwq_ind_tbl = rx->table,
        .comp_mask = IBV_QP_INIT_ATTR_PD | IBV_QP_INIT_ATTR_IND_TABLE | IBV_QP_INIT_ATTR_RX_HASH,
        .rx_hash_conf =
            {
                .rx_hash_function = IBV_RX_HASH_FUNC_TOEPLITZ,
                .rx_hash_key = key,
                .rx_hash_key_len = sizeof(key),
            },
    };
    for (unsigned i = 0; i < CLASSES; i++) {
        qa.rx_hash_conf.rx_hash_fields_mask = fields[i];
        rx->qp[i] = ibv_create_qp_ex(rx->ctx, &qa);
        if (!rx->qp[i]) goto fail;
    }
    return rx;
fail:
    {
        int error = errno ? errno : EIO;
        rf_close(rx);
        errno = error;
        return NULL;
    }
}

unsigned rf_rss_slots(const struct receiver *rx) {
    return rx->slots;
}

int rf_attach(struct receiver *rx, const uint8_t *mac) {
    struct {
        struct ibv_flow_attr attr;
        struct ibv_flow_spec_eth eth;
        struct ibv_flow_spec_ipv4_ext ip;
    } rule = {
        .attr = {.type = IBV_FLOW_ATTR_NORMAL, .size = sizeof(rule), .num_of_specs = 2, .port = 1},
        .eth = {.type = IBV_FLOW_SPEC_ETH, .size = sizeof(rule.eth)},
        .ip = {.type = IBV_FLOW_SPEC_IPV4_EXT, .size = sizeof(rule.ip), .mask.proto = 0xff},
    };
    memcpy(rule.eth.val.dst_mac, mac, 6);
    memset(rule.eth.mask.dst_mac, 0xff, 6);
    rule.eth.mask.ether_type = 0xffff;
    rule.eth.val.ether_type = htons(0x0800);
    static const uint8_t proto[] = {
        [UDP4] = IPPROTO_UDP, [TCP4] = IPPROTO_TCP, [ICMP4] = IPPROTO_ICMP};
    for (unsigned i = 0; i < CLASSES; i++) {
        if (i == IPV6) {
            rule.eth.val.ether_type = htons(0x86dd);
            rule.attr.num_of_specs = 1;
            rule.attr.size = sizeof(rule.attr) + sizeof(rule.eth);
        } else {
            rule.ip.val.proto = proto[i];
        }
        rx->flow[i] = ibv_create_flow(rx->qp[i], &rule.attr);
        if (!rx->flow[i]) {
            int error = errno ? errno : EIO;
            rf_detach(rx);
            return error;
        }
    }
    return 0;
}

int rf_poll(struct receiver *rx, unsigned index, struct frame *out, int capacity) {
    struct queue *q = &rx->queues[index];
    if (q->multi) return poll_striding(rx->ctx, q, out, capacity);
    struct ibv_cq_ex *cq = q->cq;
    struct ibv_poll_cq_attr attr = {0};
    int rc = ibv_start_poll(cq, &attr);
    if (rc) return rc == ENOENT ? 0 : -EIO;
    struct mlx5dv_clock_info clock;
    if (read_clock(rx->ctx, &clock)) {
        ibv_end_poll(cq);
        return -EIO;
    }
    int n = 0;
    do {
        uint64_t slot = cq->wr_id;
        if (cq->status != IBV_WC_SUCCESS || slot >= DEPTH) {
            rc = EIO;
            break;
        }
        uint32_t len = ibv_wc_read_byte_len(cq);
        if (len > q->sge[slot].length) {
            rc = EMSGSIZE;
            break;
        }
        const uint8_t *bytes = (const uint8_t *)(uintptr_t)q->sge[slot].addr;
        __builtin_prefetch(bytes);
        out[n++] = (struct frame){bytes, mlx5dv_ts_to_ns(&clock, ibv_wc_read_completion_ts(cq)),
                                  len, slot};
    } while (n < capacity && !(rc = ibv_next_poll(cq)));
    ibv_end_poll(cq);
    return rc && rc != ENOENT ? -EIO : n;
}

int rf_repost(struct receiver *rx, unsigned index, const struct frame *frames, int n) {
    struct queue *q = &rx->queues[index];
    if (q->multi) return return_strides(q->multi, frames, n);
    struct ibv_recv_wr *first = NULL, *bad;
    for (int i = n - 1; i >= 0; --i) {
        struct ibv_recv_wr *wr = &q->wr[frames[i].slot];
        wr->next = first;
        first = wr;
    }
    return ibv_post_wq_recv(q->wq, first, &bad);
}

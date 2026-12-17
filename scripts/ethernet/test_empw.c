// Verify the requests through mock provider callbacks without an RDMA device.
#define RUSTIFLOW_EMPW
#define main generator_main
#include "verbs_tx.c"
#undef main
#include <assert.h>

static struct ibv_qp_ex qp;
static struct mlx5dv_qp_ex provider;
static struct ibv_sge packets[BATCH];
static unsigned next;
static uint64_t sent;
static int started;

static void begin(struct ibv_qp_ex *q) {
    assert(q == &qp && !started);
    started = 1;
    next = 0;
}

static void post(struct mlx5dv_qp_ex *mlx, const void *raw) {
    assert(mlx == &provider && started && next < BATCH);
    const struct empw_request *req = raw;
    assert(be32toh(req->ctrl.opmod_idx_opcode) == 0x29);
    assert(be32toh(req->ctrl.qpn_ds) == (0x123456u << 8 | sizeof(*req) / 16));
    for (unsigned i = 0; i < FRAMES_PER_WQE; i++) {
        const struct ibv_sge *p = &packets[next++];
        assert(be64toh(req->packets[i].addr) == p->addr);
        assert(be32toh(req->packets[i].byte_count) == p->length);
        assert(be32toh(req->packets[i].lkey) == p->lkey);
    }
    assert(qp.wr_id == sent + next);
    assert(req->ctrl.fm_ce_se == (next == BATCH ? MLX5_WQE_CTRL_CQ_UPDATE : 0));
}

static int end(struct ibv_qp_ex *q) {
    assert(q == &qp && started && next == BATCH);
    started = 0;
    return 0;
}

int main(void) {
    qp.wr_start = begin;
    qp.wr_complete = end;
    provider.wr_raw_wqe = post;
    struct empw_queue queue = {.qp = &qp, .mlx = &provider};
    empw_prepare(&queue, 0x123456);
    sent = (UINT64_C(1) << 32) - BATCH;
    uint32_t rng = 1;
    for (unsigned round = 0; round < 256; round++) {
        for (unsigned j = 0; j < BATCH; j++) {
            packets[j].length = 60 + random_value(&rng) % 8955;
            packets[j].lkey = random_value(&rng);
            packets[j].addr = UINT64_C(0x7f0000000000) + 64ull * random_value(&rng);
        }
        assert(!empw_send(&queue, packets, sent));
        assert(!started);
        sent += BATCH;
    }
}

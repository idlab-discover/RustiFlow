// Verify the requests through mock provider callbacks without an RDMA device.
#define RUSTIFLOW_EMPW
#define main generator_main
#include "verbs_tx.c"
#undef main
#include <assert.h>
#include <unistd.h>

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

static void check_completions(void) {
    uint64_t base = (UINT64_C(1) << 32) - BATCH;
    struct worker w = {.sent = base + 2 * BATCH, .completed = base};
    struct ibv_wc wc = {.status = IBV_WC_SUCCESS, .wr_id = w.sent};
    assert(!retire(&w, &wc)); // skipped batch
    wc.wr_id = base + FRAMES_PER_WQE;
    assert(!retire(&w, &wc)); // unsignaled half batch
    wc.wr_id = base + BATCH;
    wc.status = IBV_WC_WR_FLUSH_ERR;
    assert(!retire(&w, &wc));
    assert(w.completed == base && w.completion_events == 0);
    wc.status = IBV_WC_SUCCESS;
    assert(retire(&w, &wc));
    assert(!retire(&w, &wc)); // duplicate
    assert(w.completed == base + BATCH && w.completion_events == 1);
    wc.wr_id = w.sent;
    assert(retire(&w, &wc));
    wc.wr_id += BATCH;
    assert(!retire(&w, &wc)); // beyond submitted work
    assert(w.completed == w.sent && w.completion_events == 2);
}

static void check_budget(void) {
    char dir[] = "/tmp/rustiflow-tx-XXXXXX";
    assert(mkdtemp(dir));
    char path[sizeof(dir) + sizeof("/memory.current")];
    sprintf(path, "%s/memory.max", dir);
    FILE *f = fopen(path, "w");
    assert(f && fprintf(f, "4096\n") > 0 && !fclose(f));
    assert(cgroup_room(dir, "/worker", 8192) == 0);
    sprintf(path, "%s/memory.current", dir);
    f = fopen(path, "w");
    assert(f && fprintf(f, "1024\n") > 0 && !fclose(f));
    assert(cgroup_room(dir, "/worker", 8192) == 3072);
    assert(cgroup_room(dir, "/worker", 512) == 512);
    assert(!unlink(path));
    sprintf(path, "%s/memory.max", dir);
    assert(!unlink(path) && !rmdir(dir));

    flows = MAX_FLOWS;
    nworkers = MAX_WORKERS;
    stride = 1536;
    templates = flows;
    uint64_t bytes = allocation_bytes(templates, 0);
    assert(bytes == 1792000000);
    assert(allocation_budget(3 * bytes) == bytes && allocation_budget(3 * bytes - 1) < bytes);
    tagged = 1;
    assert(allocation_bytes(nworkers * DEPTH, 0) == 354331648);
    templates = 2 * flows;
    profile = MIXED_STREAMS;
    assert(allocation_bytes(nworkers * DEPTH, 1) == 578331648);
    profile = MIXED_SESSIONS;
    assert(allocation_bytes(nworkers * DEPTH, 1) == 586331904);
    profile = TCP_PAIRS;
    tagged = 0;
    stride = 9024;
    assert(allocation_bytes(templates, 0) == UINT64_C(18560000000));
    assert(allocation_bytes(templates, 0) > allocation_budget(UINT64_MAX));
}

int main(void) {
    check_completions();
    check_budget();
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

// Optional enhanced multi-packet send on mlx5. Each data segment describes
// a separate Ethernet frame, with its own address and length.
#pragma once
#include <errno.h>
#include <infiniband/mlx5dv.h>
#include <stdint.h>

enum { FRAMES_PER_WQE = 16, EMPW_OPCODE = 0x29, REQUESTS = BATCH / FRAMES_PER_WQE };

struct empw_request {
    struct mlx5_wqe_ctrl_seg ctrl;
    uint8_t ethernet[16]; // No inline header, segmentation or checksum offload.
    struct mlx5_wqe_data_seg packets[FRAMES_PER_WQE];
};

_Static_assert(BATCH % FRAMES_PER_WQE == 0 && DEPTH % BATCH == 0, "partial send batch");
_Static_assert(sizeof(struct empw_request) == (FRAMES_PER_WQE + 2) * 16, "eMPW layout");

struct empw_queue {
    struct ibv_qp_ex *qp;
    struct mlx5dv_qp_ex *mlx;
    _Alignas(64) struct empw_request requests[REQUESTS];
    uint64_t completed;
};

static void empw_prepare(struct empw_queue *queue, uint32_t qp_num) {
    // The provider fills the producer index when it copies the descriptor.
    // One signaled request retires all frames in this doorbell batch.
    for (unsigned i = 0; i < REQUESTS; i++) {
        mlx5dv_set_ctrl_seg(&queue->requests[i].ctrl, 0, EMPW_OPCODE, 0, qp_num,
                            i + 1 == REQUESTS ? MLX5_WQE_CTRL_CQ_UPDATE : 0,
                            FRAMES_PER_WQE + 2, 0, 0);
    }
}

static struct ibv_qp *empw_open(struct empw_queue *queue, struct ibv_pd *pd, struct ibv_cq *cq) {
    struct mlx5dv_context caps = {0};
    int rc = mlx5dv_query_device(pd->context, &caps);
    if (rc || !(caps.flags & MLX5DV_CONTEXT_FLAGS_ENHANCED_MPW)) {
        errno = rc ? rc : EOPNOTSUPP;
        return NULL;
    }
    struct ibv_qp_init_attr_ex qa = {
        .comp_mask = IBV_QP_INIT_ATTR_PD | IBV_QP_INIT_ATTR_SEND_OPS_FLAGS,
        .send_ops_flags = IBV_QP_EX_WITH_SEND,
        .pd = pd, .send_cq = cq, .recv_cq = cq, .qp_type = IBV_QPT_RAW_PACKET,
        .cap = {.max_send_wr = DEPTH / FRAMES_PER_WQE, .max_send_sge = FRAMES_PER_WQE},
    };
    struct mlx5dv_qp_init_attr dv = {
        .comp_mask = MLX5DV_QP_INIT_ATTR_MASK_SEND_OPS_FLAGS,
        .send_ops_flags = MLX5DV_QP_EX_WITH_RAW_WQE,
    };
    struct ibv_qp *qp = mlx5dv_create_qp(pd->context, &qa, &dv);
    if (!qp) return NULL;
    queue->qp = ibv_qp_to_qp_ex(qp);
    if (queue->qp) queue->mlx = mlx5dv_qp_ex_from_ibv_qp_ex(queue->qp);
    if (!queue->qp || !queue->mlx) {
        ibv_destroy_qp(qp);
        errno = EOPNOTSUPP;
        return NULL;
    }
    empw_prepare(queue, qp->qp_num);
    return qp;
}

static int empw_send(struct empw_queue *queue, const struct ibv_sge *frames, uint64_t sent) {
    ibv_wr_start(queue->qp);
    for (unsigned i = 0; i < REQUESTS; i++) {
        struct empw_request *req = &queue->requests[i];
        for (unsigned j = 0; j < FRAMES_PER_WQE; j++) {
            const struct ibv_sge *frame = &frames[i * FRAMES_PER_WQE + j];
            mlx5dv_set_data_seg(&req->packets[j], frame->length, frame->lkey, frame->addr);
        }
        queue->qp->wr_id = sent + (i + 1) * FRAMES_PER_WQE;
        mlx5dv_wr_raw_wqe(queue->mlx, req);
    }
    return ibv_wr_complete(queue->qp);
}

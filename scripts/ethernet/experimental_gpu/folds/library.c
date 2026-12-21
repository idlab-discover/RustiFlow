#include <cuda.h>
#include <stdlib.h>
#include <string.h>
#include "jobs.h"

_Static_assert(sizeof(RfFold) == 76 && sizeof(RfJob) == 80 && sizeof(RfSummary) == 552,
               "host/device layout");
extern const unsigned char _binary_folds_cubin_start[];

int rf_gpu_abi_v1(uint32_t fold_bytes, uint32_t summary_bytes) {
    return fold_bytes == sizeof(RfFold) && summary_bytes == sizeof(RfSummary) ? 0 : RF_LAYOUT;
}

typedef struct {
    CUdeviceptr jobs;
    RfJob *host;
    CUevent uploaded, done;
    int pending;
} Stage;

typedef struct {
    CUdevice device;
    CUcontext context;
    CUmodule module;
    CUfunction fold, gather;
    CUstream copy, compute;
    uint32_t slots, batch, stage;
    uint32_t *tail, *host_ids;
    RfSummary *host_results;
    int *host_error;
    CUdeviceptr states, ids, results, error;
    Stage stages[2];
    int current;
} Engine;

#define REQUIRE(call) do { int rc = (call); if (rc) return rc; } while (0)
#define CLEAN(call) do { int rc = (call); if (!result) result = rc; } while (0)

const char *rf_gpu_error(int status) {
    switch (status) {
    case 0: return "success";
    case RF_ARGUMENT: return "invalid argument, index or capacity";
    case RF_MEMORY: return "host allocation failed";
    case RF_LAYOUT: return "header or length offset changed";
    case RF_RANGE: return "sample length, timestamp or packet count out of range";
    case RF_EMPTY: return "uninitialized GPU flow slot";
    default: {
        const char *description;
        if (cuGetErrorString((CUresult)status, &description) == CUDA_SUCCESS) return description;
        return "unknown GPU error";
    }
    }
}

static int initialize(Engine *e, uint32_t slots, uint32_t batch) {
    e->slots = slots;
    e->batch = batch;
    e->tail = calloc(slots, sizeof(uint32_t));
    if (!e->tail) return RF_MEMORY;
    REQUIRE(cuInit(0));
    REQUIRE(cuDeviceGet(&e->device, 0));
    REQUIRE(cuDevicePrimaryCtxRetain(&e->context, e->device));
    REQUIRE(cuCtxPushCurrent(e->context));
    e->current = 1;
    REQUIRE(cuModuleLoadData(&e->module, _binary_folds_cubin_start));
    REQUIRE(cuModuleGetFunction(&e->fold, e->module, "fold"));
    REQUIRE(cuModuleGetFunction(&e->gather, e->module, "gather"));
    REQUIRE(cuStreamCreate(&e->compute, CU_STREAM_NON_BLOCKING));
    REQUIRE(cuStreamCreate(&e->copy, CU_STREAM_NON_BLOCKING));
    REQUIRE(cuMemAlloc(&e->states, slots * sizeof(RfSummary)));
    REQUIRE(cuMemAlloc(&e->ids, batch * sizeof(uint32_t)));
    REQUIRE(cuMemAlloc(&e->results, batch * sizeof(RfSummary)));
    REQUIRE(cuMemAlloc(&e->error, sizeof(int)));
    REQUIRE(cuMemAllocHost((void **)&e->host_ids, batch * sizeof(uint32_t)));
    REQUIRE(cuMemAllocHost((void **)&e->host_results, batch * sizeof(RfSummary) + sizeof(int)));
    e->host_error = (int *)(e->host_results + batch);
    for (unsigned i = 0; i < 2; ++i) {
        Stage *s = &e->stages[i];
        REQUIRE(cuMemAlloc(&s->jobs, batch * sizeof(RfJob)));
        REQUIRE(cuMemAllocHost((void **)&s->host, batch * sizeof(RfJob)));
        REQUIRE(cuEventCreate(&s->uploaded, CU_EVENT_DISABLE_TIMING));
        REQUIRE(cuEventCreate(&s->done, CU_EVENT_DISABLE_TIMING));
    }
    REQUIRE(cuMemsetD8Async(e->states, 0, slots * sizeof(RfSummary), e->compute));
    REQUIRE(cuMemsetD8Async(e->error, 0, sizeof(int), e->compute));
    return cuStreamSynchronize(e->compute);
}

// Always drain both streams before freeing any pinned or device allocation,
// including a failed submission that never recorded its completion event.
static int release(Engine *e) {
    int result = 0;
    if (e->copy) CLEAN(cuStreamSynchronize(e->copy));
    if (e->compute) CLEAN(cuStreamSynchronize(e->compute));
    for (unsigned i = 0; i < 2; ++i) {
        Stage *s = &e->stages[i];
        if (s->done) CLEAN(cuEventDestroy(s->done));
        if (s->uploaded) CLEAN(cuEventDestroy(s->uploaded));
        if (s->host) CLEAN(cuMemFreeHost(s->host));
        if (s->jobs) CLEAN(cuMemFree(s->jobs));
    }
    if (e->host_ids) CLEAN(cuMemFreeHost(e->host_ids));
    if (e->host_results) CLEAN(cuMemFreeHost(e->host_results));
    if (e->ids) CLEAN(cuMemFree(e->ids));
    if (e->results) CLEAN(cuMemFree(e->results));
    if (e->states) CLEAN(cuMemFree(e->states));
    if (e->error) CLEAN(cuMemFree(e->error));
    if (e->copy) CLEAN(cuStreamDestroy(e->copy));
    if (e->compute) CLEAN(cuStreamDestroy(e->compute));
    if (e->module) CLEAN(cuModuleUnload(e->module));
    CUcontext previous;
    if (e->current) CLEAN(cuCtxPopCurrent(&previous));
    if (e->context) CLEAN(cuDevicePrimaryCtxRelease(e->device));
    free(e->tail);
    free(e);
    return result;
}

int rf_gpu_create(uint32_t max_slots, uint32_t max_batch, void **out) {
    if (!out) return RF_ARGUMENT;
    *out = NULL;
    if (!max_slots || !max_batch || max_batch >= RF_FOLLOWER) return RF_ARGUMENT;
    Engine *e = calloc(1, sizeof(*e));
    if (!e) return RF_MEMORY;
    int result = initialize(e, max_slots, max_batch);
    if (result) {
        release(e);
        return result;
    }
    *out = e;
    return 0;
}

int rf_gpu_submit(void *handle, const RfFold *folds, uint32_t n) {
    Engine *e = handle;
    if (!e || n > e->batch || (!folds && n)) return RF_ARGUMENT;
    if (!n) return 0;
    // Clear just this batch's touched slots before linking. Independent slots
    // run in parallel. Duplicate slots and resets retain input order.
    for (uint32_t i = 0; i < n; ++i) {
        const RfFold *f = &folds[i];
        if (f->slot >= e->slots || !f->count || f->count > 16 || f->reset > 1)
            return RF_ARGUMENT;
        e->tail[f->slot] = 0;
    }
    Stage *s = &e->stages[e->stage];
    if (s->pending) REQUIRE(cuEventSynchronize(s->done));
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t id = folds[i].slot, prev = e->tail[id];
        s->host[i].input = folds[i];
        s->host[i].next = prev ? RF_FOLLOWER : 0;
        if (prev) s->host[prev - 1].next |= i + 1;
        e->tail[id] = i + 1;
    }
    REQUIRE(cuMemcpyHtoDAsync(s->jobs, s->host, n * sizeof(RfJob), e->copy));
    REQUIRE(cuEventRecord(s->uploaded, e->copy));
    REQUIRE(cuStreamWaitEvent(e->compute, s->uploaded, 0));
    void *args[] = {&s->jobs, &n, &e->states, &e->error};
    unsigned blocks = (n + RF_FOLD_THREADS - 1) / RF_FOLD_THREADS;
    REQUIRE(cuLaunchKernel(e->fold, blocks, 1, 1, RF_FOLD_THREADS, 1, 1, 0, e->compute, args, NULL));
    REQUIRE(cuEventRecord(s->done, e->compute));
    s->pending = 1;
    e->stage ^= 1;
    return 0;
}

int rf_gpu_sync(void *handle) {
    Engine *e = handle;
    if (!e) return RF_ARGUMENT;
    REQUIRE(cuMemcpyDtoHAsync(e->host_error, e->error, sizeof(int), e->compute));
    REQUIRE(cuStreamSynchronize(e->compute));
    return *e->host_error;
}

int rf_gpu_gather(void *handle, const uint32_t *ids, uint32_t n, RfSummary *out) {
    Engine *e = handle;
    if (!e || n > e->batch || ((!ids || !out) && n)) return RF_ARGUMENT;
    if (!n) return rf_gpu_sync(e);
    for (uint32_t i = 0; i < n; ++i) {
        if (ids[i] >= e->slots) return RF_ARGUMENT;
        e->host_ids[i] = ids[i];
    }
    REQUIRE(cuMemcpyHtoDAsync(e->ids, e->host_ids, n * sizeof(uint32_t), e->compute));
    void *args[] = {&e->ids, &n, &e->states, &e->results, &e->error};
    REQUIRE(cuLaunchKernel(e->gather, (n + 127) / 128, 1, 1, 128, 1, 1, 0, e->compute, args, NULL));
    REQUIRE(cuMemcpyDtoHAsync(e->host_results, e->results, n * sizeof(RfSummary), e->compute));
    REQUIRE(rf_gpu_sync(e));
    memcpy(out, e->host_results, n * sizeof(RfSummary));
    return 0;
}

int rf_gpu_destroy(void *handle) {
    if (!handle) return RF_ARGUMENT;
    int result = rf_gpu_sync(handle);
    CLEAN(release(handle));
    return result;
}

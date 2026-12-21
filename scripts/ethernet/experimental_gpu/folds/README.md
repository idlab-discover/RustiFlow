# GPU updates for deferred bidirectional measurements

This optional Linux library updates the deferred RustiFlow measurements
in [biflow.rs](../../../../rustiflow/src/flows/features/biflow.rs) and
[deferred.rs](../../../../rustiflow/src/flows/features/biflow/deferred.rs).
Rust owns the slot allocator, packet ordering, packet decoder, key checks,
TCP state, expiration, snapshots and exports. The device keeps just the
length, timing and bulk summaries for each assigned slot. It receives no
addresses, ports or payload bytes.

## Build and check

Use a Linux x86-64 development machine with CUDA 13 headers and NVRTC,
the NVIDIA driver library, a C compiler and GNU binutils. The default
`CUDA_ARCH=sm_120` builds native code for RTX 5080 and RTX 5090. The build
embeds the device module in `librf_gpu.so`. Deploy that library with the
experimental Rust adapter on a machine with a matching GPU and compatible
driver. The ordinary Rust build has no CUDA dependency.

Use the library built from the same checkout as the adapter. The
`rf_gpu_abi_v1` check compares the host request and response sizes before
device initialization. A change to a field or its meaning requires a new
versioned entry point. Load only a trusted build. Native code can run as
soon as the library is opened.

```sh
# From the RustiFlow root
CUDA_HOME=/usr/local/cuda scripts/ethernet/experimental_gpu/folds/build.sh
cd target/folds
sha256sum librf_gpu.so test benchmark
./test
taskset -c 10 ./benchmark 300000 2048 1024 128
```

The test checks whole 552-byte snapshots against a serial C reference.
It includes partial batches, repeated slots, reset midway through a
submission, slot reuse, both directions, a constant prefix becoming
variable, zero payloads, timing and bulk boundaries, out-of-range values
and rejected reads. The reference computes length statistics even for a
constant prefix. It converts them to the compact representation only when
checking results. Both compilers disable floating-point contraction.
Run the Rust adapter's differential tests as well to check the conversion
to Rust state and full output. With NVIDIA Compute Sanitizer available,
check device memory use, initialization and shared-memory ownership.

```sh
compute-sanitizer --tool memcheck --leak-check full --error-exitcode 81 ./test
compute-sanitizer --tool initcheck --initcheck-address-space all --error-exitcode 82 ./test
compute-sanitizer --tool racecheck --error-exitcode 83 ./test
```

## Interface and invariants

[folds.h](folds.h) declares the complete C ABI. A single worker owns an
engine on one thread. Use CUDA device zero as selected by the process.
The engine pushes a device primary context and restores the previous
context when destroyed. Maintain this context on the owning thread.

1. `rf_gpu_create` reserves all buffers for `max_slots` stable indices
   and at most `max_batch` updates or read IDs per call. Index zero is valid.
2. `rf_gpu_submit` copies the input before returning. Each 76-byte
   `RfFold` supplies 1–16 ordered samples from one slot. Set `reset=1`
   for the first update of each generation, including reallocated indices.
   A sample uses 20 low bits for the gap in microseconds, the next 11 for
   nonzero IP length and the high bit for forward direction. The caller
   must route unrepresentable samples to the ordinary CPU path before
   packing. The header length and difference between IP and payload length
   must remain constant during a generation.
3. `rf_gpu_gather` waits for all prior updates and copies only requested
   slots, in ID order, to caller-owned storage. It supports repeated reads
   and leaves the summaries live. Gather an old generation before resetting
   a slot if its state is still needed. Apply any unsubmitted tail in Rust
   to a private copy for an early snapshot. First, last, open bulk timestamps
   and interval extrema are offsets or differences in microseconds. The
   interval moments, sums and all bulk durations use milliseconds. An open
   bulk is separate from finalized series. For zero-count series restore
   the empty Rust extrema. With `varying=0`, use the first length and
   direction counts to recover the constant size distributions.
4. `rf_gpu_sync` waits for queued work and checks the device status.
   `rf_gpu_destroy` synchronizes, releases resources and returns the first
   error. Use it once per successful creation, including on failure. All
   calls return zero on success. Use `rf_gpu_error` to describe a status.
   A successful submit alone does not establish completion. Device errors
   are sticky and invalidate the engine. On any failure stop submitting,
   destroy the engine and report the failed capture.

Two pinned input buffers alternate. Each upload waits for its slot's
previous consumer. A separate copy stream can overlap the next upload
with computation. A single ordered compute stream ensures visibility
across submissions. The host links repeated slot updates within one
submission in capture order. One GPU lane owns each chain. It reads a
summary into private space in block shared memory, applies the samples
in order and writes the result back once. A batch that consists entirely
of one slot still serializes.

For `S` slots and batch capacity `B`, explicit allocations are
`552*S + 716*B + 4` bytes on the device, `716*B + 4` bytes of pinned host
storage and `4*S` bytes for host linking. Add the driver context, library
objects, allocation rounding, Rust queues and application data. At
300,000 slots and 4,096 updates this is about 168.5 MB device memory.
At 65.25 Mpps with 16 samples per fold, 4.078 million folds/s require
326.25 MB/s of upload including the link word. One snapshot per 128
folds adds about 17.6 MB/s for returned summaries, plus IDs and status
checks. Read frequency and synchronization latency can dominate these
small transfers. A 2,048-fold batch takes about 502 µs to fill at that
aggregate rate before GPU processing.

## Service benchmark

Arguments give slot count, folds per submission, number of submissions
and folds per snapshot. Zero disables intermediate reads. The example uses
2,097,152 full folds, or 33,554,432 samples. It gathers 16 snapshots per
submission and resets the corresponding slots on next use. All slots
receive an initial fold before timing. A deterministic seed of 42 selects
slots uniformly, uses both directions and the IP lengths from the
`mix-364` frame distribution, with occasional zero-payload TCP samples.
Gaps are uniform over 0–9,199 µs. This is a measurement workload without
wire traffic, connection semantics or CSV.

The timer includes the host copy into pinned buffers, upload, update,
periodic synchronous gathers and the final synchronization. It excludes
input generation, initialization, validation and the separately reported
shutdown read of every slot. Service percentiles time host calls. With
no gather, a submit can return while the device is still busy. The audit
checks directional packet and byte totals of every periodic and final
read. The output uses `mpps` for arithmetic sample throughput. Use the
Tier 2 controller for end-to-end coverage and latency.

```sh
# Smaller updates and more frequent reads can change sustainable capacity.
for batch in 128 256 512 1024 2048 4096; do
    for interval in 128 0; do
        taskset -c 10 ./benchmark 300000 "$batch" "$((2097152 / batch))" "$interval"
    done
done
```

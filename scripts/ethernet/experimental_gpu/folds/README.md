# GPU measurement library

The optional [Rust adapter](../../../../rustiflow/src/flows/features/biflow/deferred.rs)
keeps ordering, keys, lifecycle and export on the CPU. The device owns
length, timing and bulk summaries.

## Build and check

Linux x86-64 requires a C compiler, binutils, CUDA 13 headers, NVRTC and the
driver library. Select `CUDA_ARCH` (default `sm_120`). Load **only trusted
libraries** built from the same checkout for the target GPU. Library code
can run before the `rf_gpu_abi_v1` size check. Version the entry point
when changing fields or semantics.

```sh
CUDA_HOME=/usr/local/cuda scripts/ethernet/experimental_gpu/folds/build.sh
cd target/folds
sha256sum librf_gpu.so test benchmark
./test
compute-sanitizer --tool memcheck --leak-check full --error-exitcode 81 ./test
compute-sanitizer --tool initcheck --initcheck-address-space all --error-exitcode 82 ./test
compute-sanitizer --tool racecheck --error-exitcode 83 ./test
taskset -c 10 ./benchmark 300000 2048 1024 128
```

Compare complete 552-byte snapshots with the serial C reference and run
the Rust differential tests. Benchmark arguments give slots, folds per
submission, submissions and folds per snapshot (0 skips intermediate reads).
Seed 42 uses 16 samples per fold. Timing includes staging, upload, updates,
periodic reads and final sync. Initialization, validation and shutdown
gather are excluded. Mpps counts samples. Submit may return before completion.

## Interface and invariants

* [C ABI](folds.h). One engine per owning thread. Keep device zero’s
  primary context current from create through destroy. For S slots and B
  maximum updates or read IDs per call, budget `552*S + 716*B + 4` device
  bytes, `716*B + 4` pinned bytes, `4*S` host linking bytes plus overhead.
* Submit copies ordered folds of 1–16 samples before returning. Reset on
  each slot generation, including reuse. Slot zero is valid. Each sample
  packs 20 low bits of gap in µs, 11 bits of nonzero IP length and one
  forward bit. Header length and IP minus payload length must stay constant
  per generation. Route unsupported inputs to CPU before packing.
* Gather waits and returns caller-owned snapshots in ID order, preserving
  live state. Gather before reuse. Apply pending tails to a private copy.
  Timestamps and interval extrema use µs offsets, interval moments, sums
  and bulk durations use ms. Keep open bulks separate. Restore empty extrema
  and reconstruct constant lengths from first length and directional counts.
* Check every status (zero means success). Sync checks deferred failures.
  On failure stop submitting and fail capture. Destroy exactly once for
  every successful create, check its result and use `rf_gpu_error` for details.
  Destroy restores the previous context.

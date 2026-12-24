# Opt-in experiments

Use matched inputs, core placement and output formats. Compare every field
against a scalar build before comparing [timings](README.md).

## Compact flow state

Each `*-biflow` feature includes the preceding layout. They affect
`-f rustiflow`. See [build choices](../configuration.md#build-and-state).

### Two-way streams

Default `compact-biflow` handles both directions. Unsupported shapes,
discontinuities or counter limits expand state, restoring prior measurements
before applying the triggering packet once. `BasicFlow` owns TCP teardown.

### Deferred measurements

`deferred-biflow` keeps up to 15 pending observations per flow. Lifecycle
checks run on every packet. Snapshots project pending measurements on a
copy. Closing or expanding accounts for the tail. [Age bounds](verbs.md#feature-age-bounds)
exclude future arithmetic.

### Dense bidirectional state

`dense-biflow` keeps up to eight pending observations. Include out-of-line
allocations in memory comparisons.

### Sparse TCP history

`sparse-biflow` tracks sequence gaps and wrap with up to 1024 merged
ranges per direction.

### Variable TCP windows and headers

`variable-biflow` accommodates changing windows and header lengths.
Changes can trigger extra allocations and shorter batches.

### GPU fold worker

On Linux x86-64, `gpu-fold` adds deferred measurements. Pass the absolute
path to the [matching trusted library](../../scripts/ethernet/experimental_gpu/folds/README.md)
in `RUSTIFLOW_GPU_LIBRARY`. It runs with capture privileges.
`RUSTIFLOW_GPU_SLOTS` accepts 1–1048576 slots. Zero or unset keeps CPU
execution. Check positive `GpuFold samples`, synchronization, final export
and successful exit. Reject partial output.

## Grouping workers by event ring

`RUSTIFLOW_EXPERIMENT_SHARD_BY_RING=1` restricts worker choice. Test hot
rings separately. For Linux x86-64 prefetch, combine `staged-flow-lookup`
with `RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP=1`. Test
`experiment-deadline-index` under both steady traffic and churn.

## Building the experimental eBPF objects

```bash
(cd ebpf-ipv6 && cargo build --locked --release --features xdp-experiment \
  --bin rustiflow-ebpf-ingress-experiment)
```

Pass `RUSTIFLOW_EBPF_DIR="$PWD/target/bpfel-unknown-none/release"` and
`RUSTIFLOW_EXPERIMENT_INGRESS` set to `single-tc`, `xdp-driver` or
`xdp-skb` to the receiver. Use `--ingress-only` on an isolated interface
with no competing hooks.

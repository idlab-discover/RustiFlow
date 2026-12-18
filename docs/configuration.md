# Configuration decisions, 18 December 2026

See the [before and after measurements](engineering-notes.md#2026-12-18-configuration-validation) and per-run data.

## Standard use

| Task | Previous requirement | Recommended command |
| --- | --- | --- |
| Native Linux release with TC | Two release eBPF builds plus a userspace build | `cargo build --release` with the [prerequisites](../README.md#prerequisites) |
| Offline Parquet | Same invocation | `rustiflow -f rustiflow pcap capture.pcap` |
| Realtime TC | External classifier files | `rustiflow -f rustiflow realtime eth0` with capture privileges |
| CSV with a header | Required an explicit path | `rustiflow -f rustiflow -o csv --header pcap capture.pcap` |
| TOML | Required timeout and sweep values | `rustiflow -c config.toml pcap capture.pcap` with only a feature set |

Implicit paths protect existing files. Explicit paths still replace files.
Use `-o print`
for stdout. Select a different path for each simultaneous capture.

### User settings

| Surface | Decision and reason |
| --- | --- |
| No arguments, `-c/--config-file`, `-f/--features` | Keep TUI, TOML and direct invocation. The seven [schemas](../README.md#feature-sets) serve different consumers. Only one global settings source is accepted. Previously the file silently won. |
| `pcap PATH`, `realtime INTERFACE`, `--ingress-only`, `--promiscuous` | Keep explicit input and scope. Passive split TC observes both directions by default. Promiscuity changes what the host accepts and requires privileges. |
| `--active-timeout`, `--idle-timeout`, `--early-export`, `--expiration-check-interval` | Keep explicit. They affect flow boundaries, cumulative records and sweep timing. Defaults are 3600 s, 120 s, no snapshots and 60 s. Never change them in response to load. |
| `-o/--output`, `--export-path`, `--header`, `--drop-contaminant-features`, `--packet-graph` | Keep explicit schema, destination and display choices. Default to Snappy Parquet. CSV headers and identifier removal are opt-in. The graph requires realtime file output without debug logging. Retain the old `--performance-mode` alias for saved invocations. |
| `--threads` | Advanced override. Use five pcap workers or twelve live/replay workers capped at available logical CPUs. More workers compete with the reader, capture and writer. The thread count is not a NIC queue count except for verbs. |
| TOML | `[config]` holds features, timeouts, sweep, early export and threads. `[output]` holds all five output settings above. Use underscore names, including the legacy `performance_mode` alias. Input and capture scope stay on the command line. |
| `replay-bench` | Development only. Keep `--packets`, `--flows`, `--sources`, `--drain-burst`, `--payload-bytes`, `--virtual-pps` and `--ipv6` for reproducible workload generation. |

### Build and state

Only the RustiFlow exporter uses the compact representations. See the
[layout comparison](engineering-notes.md#2026-12-18-default-rustiflow-state-layout)
and [matched experiments](profiling/experiments.md#results).

| Cargo feature | Decision and evidence |
| --- | --- |
| `compact-biflow` | Default. At 100k mixed sessions the two historical passes finalized 913,626,528 of 913,626,528 packets. Scalar finalized 73% and forward 52%. |
| `compact-flow` | Advanced specialization for sustained one-way UDP. Select with `--no-default-features --features compact-flow`. At 300k tuples the historical default-timeout trial favored forward 100% to 98.08%. Biflow implies this feature, so enabling both selects biflow. |
| Neither compact feature | Scalar comparison build only. General measurements remain necessary for expansion, snapshots and export. Keep the independent comparison until both fast paths have equivalent workload coverage. |
| `verbs-ingress` | Optional Linux hardware dependency. Requires libibverbs and mlx5. Compiling it never changes the default capture hook. |
| `staged-flow-lookup` | Advanced. Compiles a different hash table. Linux x86-64 prefetch needs the runtime opt-in. Improved larger tables and one-worker pcap but lost at 4096 flows on nuccore (52.73 vs 60.27 Mpps). |
| `experiment-deadline-index` | Benchmark only. Faster mostly-live sweeps at one second (3.02 vs 2.10 Mpps), 4.6% slower at 60 seconds. Keep normal sweeps. |
| `io-uring-prefetch` | Advanced Linux x86-64/AArch64 storage option. Cold reads improved, AMD CPU cost rose from 199 to 260 ns/packet. For regular files of at least 256 MiB use 16 hints of 512 KiB. Failures log a warning and continue ordered reads. |
| `profiling` | Development only. Linux pprof sampler and flamegraphs justify an optional dependency. The profiling Cargo profile retains symbols. |
| eBPF `xdp-experiment` | Development only. One object provides single TC and passive XDP. The duplicate `dual-stack` target was removed. XDP lost on unpaced veth and physical RSS behavior is device-specific. |

| Workload | Cargo options for `cargo build --release -p rustiflow` |
| --- | --- |
| Mixed traffic, including bidirectional TCP and UDP | Default |
| Predominantly one-way UDP at high flow counts | `--no-default-features --features compact-flow` |
| Scalar reference for comparisons | `--no-default-features` |

Cargo features are additive. Passing `--features compact-flow` alone keeps
the default two-way layout enabled. See the [BlueField comparison](engineering-notes.md#2026-12-18-default-rustiflow-state-layout)
for the measured tradeoffs.

On this x86-64 toolchain, debug type information reports 200 bytes per
forward value, 432 per two-way value and 1320 per general value. At 300k
live entries these values alone occupy about 57, 124 and 378 MiB, before
keys, table slack and allocations. A combined inline enum would retain
space for its largest variant on every hit. Boxing the two-way variant
would add an allocation and indirection for ordinary replies. Neither has
demonstrated parity. Inferring intent from the first UDP datagram is unsafe
because a reply can arrive at any time.

Keep the existing per-flow transitions. A forward stream restores general
state on a reply. Two-way streams retain both directions inline and expand
when timing, lengths or TCP history no longer fit. Restore the prefix before
processing the triggering packet once. Both use `BasicFlow` for lifecycle.
The shared compact implementation covers construction, schema, snapshots,
expiry and comparisons. The specialized updates remain separate.
No workload profile or hardware-specific threshold is needed for normal use.

### Runtime inventory

All names below have the prefix `RUSTIFLOW_` unless shown in full.

| Variable | Decision and reason |
| --- | --- |
| `EBPF_DIR` | Advanced deployment override. Search only this directory if set. Otherwise prefer embedded standard objects, then installed and development files for external builds. Non-Linux builds use offline processing and realtime stubs. |
| `EXPERIMENT_INGRESS` | Unset means split TC. Benchmark `single-tc`, `xdp-driver` or `xdp-skb` on ingress only. **Only select `verbs` on a dedicated, isolated mlx5 port. It diverts traffic away from the kernel.** Requires the feature and `--ingress-only`, without graph or promiscuity. Invalid or unavailable selections fail. |
| `EXPERIMENT_SINGLE_TC` | Removed. Replace with `EXPERIMENT_INGRESS=single-tc` and the shared experimental object. |
| `EXPERIMENT_RING_DRAIN_BUDGET`, `EXPERIMENT_SOURCE_REACTORS` | Removed. The 256-record/250 µs slices raised paced CPU cost without a clear latency win. Dedicated runtimes reduced delivery in every measured layout. Drain to empty on the shared runtime, detach and drain again on shutdown. Old variables have no effect. |
| `EXPERIMENT_RECYCLE_SHARD_BATCHES`, `EXPERIMENT_SIMD_FLOW_KEYS` | Select automatically. Keep 0/1 controls for A/B tests. Recycle for live and Basic/RustiFlow replay (3.4–3.6% fewer cycles per paced live frame). AVX2 keys benefit Basic replay on capable CPUs. Staging takes precedence. |
| `EXPERIMENT_STAGED_FLOW_LOOKUP` | Advanced, set to 1 with the matching build. Ignored without Linux x86-64 and the feature. Retain direct lookup for short batches and unsupported builds. |
| `EXPERIMENT_SHARD_BY_RING` | Benchmark only. Weighted routing helps some symmetric distributions but restricts workers for a hot ring. Default to all workers. |
| `EXPERIMENT_RING_BYTES` | Advanced memory budget per IPv4 and IPv6 ring plus explicit total cap. Keep validated object sizes by default. Smaller rings reduce burst tolerance and a host memory total cannot predict stalls. |
| `REALTIME_SHARD_BATCH_SIZE`, `REALTIME_SHARD_QUEUE_CAPACITY`, `REALTIME_SOURCE_DISPATCH_QUEUE_CAPACITY` | Advanced. 512 packets, 512 batches and 1024 batches respectively. Queues absorb bursts but can increase memory and age. Invalid nonpositive or unparsable values fall back with warnings. |
| `VERBS_RESERVE_PER_QUEUE` | Advanced. Reserve 4096 entries per queue by default. An expected tuple count is useful only when known, and over-reservation multiplies across pollers. |
| `VERBS_STRIDING`, `VERBS_REORDER_NS` | Advanced. Ordinary buffers follow interface MTU, rounded up with header space. Striding depends on NIC support and locked memory. Completion order avoids buffering by default. Explicit reordering adds delay. Workers pin to distinct allowed CPUs and restore affinity. |
| `TEXT_QUEUE_CAPACITY`, `PARQUET_QUEUE_CAPACITY` | Advanced. 256 rows per text encoder, direct Parquet projection unless a queue is requested. Larger queues defer backpressure and multiply memory per worker. Preserve validation before truncation. |
| `REALTIME_STATS`, `PROFILE_EXPORT_BREAKDOWN`, `PROFILE_RESOURCE_SUMMARY`, `PROFILE_FLAMEGRAPH`, `PROFILE_FREQUENCY_HZ` | Development only. Use `REALTIME_STATS=1` for full event instrumentation, `latency` for sampling or `bounded` for verbs age bounds. Encoder timing, resource summaries and sampling perturb results. Keep instrumentation opt-in. |
| External controls | `RUST_LOG` controls diagnostics. `TOKIO_WORKER_THREADS` and OS affinity are advanced runtime controls. `CARGO_TARGET_DIR` affects development lookup. `RUSTIFLOW_REALTIME_ARGS` belongs to systemd. `RUSTIFLOW_TARGET_CPU`, `RUSTIFLOW_COMMIT`, `RUSTIFLOW_BUNDLE` and `SOURCE_DATE_EPOCH` belong to packaging. |

Keep harness controls in the [profiling scripts](profiling/README.md).
`PROFILE_BIN`, `PROFILE_FORMAT` and `PROFILE_CAPTURE_CPUS` select the test
binary, exporter and affinity. `PGO_FEATURES` controls training builds.
`PROBE_COUNTS` requires the accounting patch. The XDP harness owns
`XDP_EBPF_DIR`, `XDP_PPS`, `XDP_PPS_MULTI`, `XDP_PROFILE_INDEX`,
`XDP_RAW_CHECKER` and `XDP_RUN_DIR`. The Tier 2 controller sets `TX_SYNC`
for the sender, whose eMPW build uses the `RUSTIFLOW_EMPW` C macro.
None of these are application settings.

The build tools provide `cargo xtask run`, `ebpf-ipv4`, `ebpf-ipv6`, `dist` and
`install`. Reserve separate object builds, target CPU selection and PGO for
developers and package maintainers. Use the standard release for deployment
unless a measured target warrants a specific CPU baseline.

Keep the ordered 1 MiB offline reader, 512-packet batches, bounded queues
and shared sweep barriers. Text encoding batches 64 flows into roughly
64 KiB chunks. Parquet starts at 512 rows and grows to 4096. These are
implementation choices. Exposing them as flags would couple users to the
writer and reader internals.

The deletion of the scheduling experiments and duplicate classifier, shared
layout code and release integration together reduce Rust source by 216 lines
under `rustiflow/src`, `rustiflow/build.rs` and `ebpf-ipv6/src` compared with
`81e3bb46`. Including the integration tests gives a net reduction of 179 Rust
lines. CI builds the two standard objects via the release command, builds
one experimental object and checks default and combined optional lint paths.

The seven userspace feature names still yield three layouts times 32 other
feature subsets, or 96 distinct feature sets before platform restrictions.
The separate eBPF workspace drops from four feature subsets to two.
Runtime names used by RustiFlow drop from 23 to 20, including a reduction
from nine to six experiment names. Queue sizes and numeric environment
settings make a single total combination count misleading.

## Sizing event rings

On Linux, the standard objects allocate eight 64 MiB rings per family per
capture direction. That is 1 GiB for ingress or 2 GiB for both hooks. Explicit
sizes must be powers of two of at least one host page. RustiFlow checks the
total against the supplied cap before loading a classifier. The cap covers
event-ring data only. Map metadata, flow tables and export need additional
memory. Smaller rings can drop packets during reader stalls.

For example, the following command calculates a setting on the capture host
for a 120 ms stall. Supply peak packets/s in the busiest **software ring of
each family**. For two-hook capture, use the higher peak across the two hooks
for each family and omit `--ingress-only`.

```bash
python3 docs/profiling/size_event_rings.py --ingress-only --cap-mib 65 \
    --stall-ms 120 --ipv4-hot-pps 1350000 --ipv6-hot-pps 10000
# 8388608,131072,68157440
```

Set `RUSTIFLOW_EXPERIMENT_RING_BYTES` to the printed value for the capture.
The calculator reports an error if the requested burst exceeds the budget.

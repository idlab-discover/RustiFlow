# Performance experiments

Ten experiments ran on nuccore on 2026-11-24 against `2fbecc3d`. Each was
measured against that base with matched builds, CPU affinity, and inputs. Full
reports, including raw tables and exact reproduction commands, are in Git
history: `git show 2cd5df81:docs/profiling/overnight-<name>.md`.

| # | Experiment | Status | Switch |
| --- | --- | --- | --- |
| 1 | Batched AVX2 biflow keys | Default for Basic replay on AVX2 | `RUSTIFLOW_EXPERIMENT_SIMD_FLOW_KEYS=0/1` |
| 2 | Inline highest TCP sequence range | Default | none |
| 3 | AVX2 Parquet Float64 statistics | Not integrated | none |
| 4 | Shard batch buffer recycling | Default for live capture, Basic and RustiFlow replay | `RUSTIFLOW_EXPERIMENT_RECYCLE_SHARD_BATCHES=0/1` |
| 5 | Staged, prefetched flow-table lookup | Opt-in, x86-64 | feature `staged-flow-lookup` + `RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP=1` |
| 6 | Bucketed expiry deadline index | Opt-in | feature `experiment-deadline-index` |
| 7 | Single dual-stack tc classifier | Opt-in, `--ingress-only` | `RUSTIFLOW_EXPERIMENT_INGRESS=single-tc` |
| 8 | Bounded ring drain budget | Removed | none |
| 9 | Dedicated ring source reactors | Removed | none |
| 10 | Passive XDP ingress | Opt-in, `--ingress-only` | `RUSTIFLOW_EXPERIMENT_INGRESS=xdp-driver` or `xdp-skb` |

The later [mlx5 raw Ethernet experiment](verbs.md) uses the opt-in
`verbs-ingress` feature and `RUSTIFLOW_EXPERIMENT_INGRESS=verbs`.
It diverts traffic on a dedicated test interface.

## Compact flow state

The [two-way layout](#two-way-streams) is the default for `-f rustiflow`
across pcap, replay and realtime capture. Use `--no-default-features` for
the scalar reference or `--no-default-features --features compact-flow` for
the forward layout described below. Keep the same receive backend and
other feature flags across comparisons. All output fields and their order
stay the same.

An uninterrupted forward UDP stream has identical forward and aggregate
interarrival and payload statistics, a single open bulk, one subflow and
one active period. Update one set of these statistics in arrival order.
Unchanged packet, header and payload sizes share one count. The first
size change restores all three distributions from the constant prefix
before recording the new sample. A reply, timestamp regression, period
boundary, zero packet length or exact integer accumulation limit restores
ordinary state before applying the next packet. `BasicFlow` continues to
control expiry. Closed streams and early snapshots carry their close time
through the export queue. The encoder reconstructs and finalizes their
statistics on the stack, keeping full records off the receive worker's
heap during a wave of expirations.

Bidirectional flows and other protocols use ordinary timing, TCP and
lifecycle state. While all three sizes stay constant across both
directions, a pair of counters suffices to reconstruct each distribution.
The first distinct size restores the accumulated statistics before the
packet is processed. Snapshots and TCP termination preserve the same
counts, totals and variances. Once sizes vary, updates use the regular
statistics for the rest of that flow.

The smaller inline entry trades extra allocation on expanded flows
for better locality on streams. Test the actual protocol and direction mix.

### Two-way streams

The default `compact-biflow` feature enables `compact-flow` and selects
the two-way layout in its place. Only the RustiFlow exporter uses that
layout. Compare each build with the same input and thread placement.

The flow keeps relative timestamps in microseconds, directional counts
and both packet and payload distributions inline. It updates the same
floating-point moments in the same order as the regular implementation.
For in-order TCP with a constant nonzero window, the next sequence
numbers, payload byte totals, SYN counts and FIN counts describe the two
continuous ranges. The flow stores additional flag and duplicate ACK
history when needed. `BasicFlow` still decides when a connection ends.

A timestamp regression, a gap beyond the subflow limit, a change in
header layout or frame-to-payload length difference, a zero or changed
TCP window, or a discontinuous TCP sequence switches to the general
record. So does exceeding 4,294,967,295 packets or 4,294,967,295 µs of
elapsed time. The switch restores prior measurements before applying
the triggering packet once. Snapshots and closed flows use the ordinary
full or contamination-free schema.

The two-way entry takes more space than the one-way UDP entry. Measure
both layouts for predominantly one-way traffic. Frequent changes in TCP
windows or header lengths can erase the benefit early in a connection.

### Deferred measurements

The `deferred-biflow` Cargo feature implies `compact-biflow`. For the direct
receiver build with
`cargo build --locked --release -p rustiflow --features verbs-ingress,staged-flow-lookup,deferred-biflow`.
Use the [Tier 2 procedure](../ethernet-gauntlet.md) on an isolated port.
The same measurement code runs offline and on the default TC receiver.

This build places the original endpoints and optional label of every
`BasicFlow` in a separate allocation. That includes other exporters compiled
with the same feature. The table still checks the full canonical key on
every lookup. Count both the identity and the later summary allocation
when estimating total memory.

Each eligible two-way flow records a microsecond gap (20 bits), IP packet
length (11 bits) and direction (1 bit). The fixed layout supplies the header
and payload offsets. TCP sequence checks, flags, handshake, reset, FIN and
timeout decisions still run on each packet. A full batch of 16 observations
updates interarrival, length and bulk summaries in arrival order, including
the original floating-point operations. A larger value flushes the prefix
then takes the ordinary summary update. A snapshot projects an independent
copy. Closing or expanding a flow accounts for every pending observation
before export or general processing.

On the tested x86-64 build the default RustiFlow value occupies 432 bytes
inline. Deferring the arithmetic reduced this to 232, then moving the
56-byte identity out of line reduced it to 184. A separate 288-byte
summary is allocated on first fold. This can **increase**
total memory for long-lived flows. At most 15 samples per eligible tuple
remain pending between updates, or 4.5 million across 300,000 tuples.
The regular live age bound measures acceptance into exact per-flow state
and any computation triggered by that packet. It does not bound the wait for
a future fold. A quiet flow may retain its tail until a snapshot, expiration
or shutdown. Use the default layout when every moment must be updated
immediately.

### Dense bidirectional state

Build the experimental direct receiver with
`cargo build --locked --release -p rustiflow --features verbs-ingress,staged-flow-lookup,dense-biflow`.
Use `--staged-lookup` in the Tier 2 controller or set
`RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP=1` for direct use. The normal
TC receiver and offline reader also support this layout.

On x86-64 a staged entry without the optional deadline index fits in two
64-byte cache lines. It includes both full addresses and address-family
bits, ports, protocol, orientation and an 80-byte RustiFlow value. The
hash and canonical ordering still use the ordinary key. All staged table
types in this build use the packed key and 64-byte entry alignment.

RustiFlow puts `BasicFlow`, including its original endpoints, the TCP
prefix and the running summaries in one 448-byte allocation. TCP controls
and completed bulks may require more storage. Include spare hash buckets,
allocator overhead and output queues when sizing memory. Starting many
flows at once can make this layout slower while allocations compete.

The flow caches the latest timestamps, sequence ends and ACK highs.
Only contiguous data ACKs with a stable window and no pending lifecycle
or quality transition can use those cached fields directly. Before a
control update, snapshot or expansion the flow restores the cached
observations. The same `BasicFlow` logic determines handshake and closure.
Eight measurements fit inline. The ninth applies the older observations
in order and then itself. A larger packet also triggers an immediate
fold. The distinction between recording an observation and calculating
the final statistics is the same as for the 16-sample layout above.

### Sparse TCP history

Use `--features sparse-biflow` in place of `dense-biflow` in the build
above to keep the dense layout when TCP segments leave gaps, repeat or
cross the sequence number boundary. This option also works with `gpu-fold`.

For contiguous traffic RustiFlow tracks the first and highest sequence
positions per direction. The first discontinuity or wrap seeds the ordinary
retransmission tracker with both exact intervals. Subsequent contiguous
bytes advance the cached high end. Before processing another discontinuity
or projecting a row, RustiFlow accounts for any pending suffix. This avoids
reading back pending measurements solely to reconstruct sequence coverage.

The tracker retains the same limit of 1,024 merged ranges per direction
and the same eviction and epoch rules as the scalar exporter. It needs extra
memory only on affected flows. Changes in advertised window or header shape
can still expand state. Batching latency and the original packet ordering
requirements are unchanged.

### Variable TCP windows and headers

Build the experimental CPU path with
`cargo build --locked --release -p rustiflow --features variable-biflow,staged-flow-lookup,verbs-ingress`.
It includes the sparse history and uses the same lookup setting as
the dense build. No new runtime or output settings are needed.

The first different or zero advertised window initializes the directional
statistics from the prior value and both packet counts, including pending
samples. Five complete u16 windows and five timing and length observations
fit in the original eight words. The sixth packet applies all six in order.
The first window in each direction and every zero window retain their
ordinary semantics. TCP quality, sequence tracking and lifecycle stay live.
Unchanged positive windows and UDP keep the nine-packet schedule.

If a TCP header or the offset to payload changes, RustiFlow finishes
the old layout's pending samples first. It reconstructs the packet,
header and payload length statistics once and continues updating them
in order. This can add a separate allocation per affected flow. A
snapshot applies any pending observations to the exported record only.
Timeout, teardown and fallback use the same record as ordinary export.

When compiled with `gpu-fold`, variable windows are updated immediately
on the CPU even if the device is disabled. A change of header layout
materializes any prior device measurements and continues that tuple on
the CPU. The device interface and the output columns are unchanged.

### GPU fold worker

Use this opt-in experiment with the RustiFlow exporter for pcap, replay,
TC or verbs capture on Linux x86-64. Build and verify the
[separate CUDA library](../../scripts/ethernet/experimental_gpu/folds/README.md)
for the receiver GPU. Only the matching NVIDIA driver and the resulting
`librf_gpu.so` are needed on the receiver in addition to the usual RustiFlow
dependencies. The worker uses CUDA device zero as visible to this process.
The library executes native code with the receiver's privileges. Use
a trusted absolute path to the build matching this source revision.
The loader checks the versioned `rf_gpu_abi_v1` symbol and both structure
sizes before creating the GPU context. Rebuild older libraries first.

From the project root, after building the library, run a local pcap check.

```sh
cargo build --locked --release -p rustiflow --features gpu-fold
RUST_LOG=info RUSTIFLOW_GPU_SLOTS=1048576 \
  RUSTIFLOW_GPU_LIBRARY="$PWD/target/folds/librf_gpu.so" \
  target/release/rustiflow -f rustiflow --threads 4 -o csv --header \
    --export-path flows.csv pcap input.pcap
```

Add `dense-biflow` for batches of nine observations instead of sixteen.
For the direct receiver add `verbs-ingress,staged-flow-lookup` and use the
[isolated Tier 2 procedure](../ethernet-gauntlet.md). Pass both GPU
settings to the actual receiver process. Absent or zero slots keep folds
on CPU. An unsupported library, missing device or invalid capacity
fails before the writer opens. Cargo tests need no CUDA installation.
Run the optional device differential in an isolated test process.

```sh
export RUSTIFLOW_GPU_LIBRARY="$PWD/target/folds/librf_gpu.so"
for features in gpu-fold gpu-fold,dense-biflow gpu-fold,sparse-biflow; do
  cargo test --locked -p rustiflow --features "$features" --bin rustiflow \
    cuda_ordered_folds -- --ignored --test-threads=1
done
```

One owner services 32 bounded FIFO lanes with 4,096 requests each.
Slot assignment starts on the first eligible complete batch. A released
slot returns to the back of its original lane's free list. Before writing
to a slot with an outstanding snapshot, the owner gathers its previous
state. It checks for a flush every sweep, targeting 250 µs between flushes
and at most 4,096 updates or reads per driver call. The single compute
stream preserves update order. Per-flow tails, large lengths, transitions
to general state and flows unable to obtain a slot use exact CPU arithmetic.
Keys, TCP decisions, expiration and schema projection stay on the CPU.

The slot limit is 1,048,576, or 552 MiB of device state plus buffers.
For the tested x86-64 build the non-dense inline value grows from 184
to 200 bytes when `gpu-fold` is compiled in, even with zero slots.
The dense build keeps the 80-byte value and 448-byte cold allocation.
At 65.25 Mpps, processing every packet in full batches would require
4.08 million 16-sample folds/s or 7.25 million nine-sample folds/s.
The corresponding linked job uploads are 326 and 580 MB/s before reads
and transfer overhead. The 250 µs target is a scheduling interval.
Capture age includes handoff backpressure but excludes outstanding
device work and delayed tails. Measure final export and shutdown too.

Check for `GpuFold ready`, periodic `GpuFoldProgress`, a final
`GpuFold samples=...` after successful synchronization and destruction,
and a successful process exit. For a workload expected to offload, require
positive samples. `cpu_fallbacks` counts first-fold slot exhaustion.
`blocked` counts full-channel sends and `clashes` counts reads that
had to finish before a subsequent update. Use the actual batch width
to convert samples to folds. Compare finalized packets and exported
fields independently. A device fault wakes pending readers, stops
capture, prevents further publication and fails the command. Discard
output from a failed run, which may contain a previously written prefix.

## Results

The November trials explain the switches above. For detailed comparisons
and reproduction settings, run `git show ade540ec:docs/profiling/experiments.md`.

- **Keys and TCP.** AVX2 helped Basic replay with long bursts but increased
  live cost. Staging takes precedence. Keeping the highest TCP range inline
  improved full-feature replay by 15.2–15.6% with the same 1,024-range bound.
- **Export and recycling.** AVX2 Float64 statistics moved replay throughput
  about 1%, within spread. Recycling saved 3.4–3.6% of paced live cycles.
  In December, 512-packet batches with recycling raised 30k-flow RustiFlow
  replay from 42.47 to 46.56 Mpps on Ryzen and 39.79 to 42.74 on nuccore.
- **Lookup and expiry.** Prefetching three packets ahead helped larger tables
  and single-shard pcap. Direct lookup won at 4,096 flows on nuccore
  (60.27 vs 52.73 Mpps). The deadline index raised mostly-live replay
  from 2.10 to 3.02 Mpps at one-second checks but lost 4.6% at 60 seconds.
- **Capture.** Single TC reduced classifier time by 2.3% with overlapping
  veth throughput ranges. Both passive XDP modes delivered fewer packets
  in unpaced veth bursts. Dedicated reactors reduced delivery and budgeted
  drains raised paced CPU cost. Keep draining to empty on the shared runtime.

## Grouping workers by event ring

With `RUSTIFLOW_EXPERIMENT_SHARD_BY_RING=1`, both hooks use the same
worker assignment and hash seed for a given ring index. Think of one row
of slots for each ring, one slot per worker. Lay the rows end to end and
divide them into equal consecutive ranges, one per worker. The flow hash
selects a slot in its ring's row. With eight rings and twelve workers,
ring 0 sends two thirds of its keys to worker 0 and one third to worker 1.
Ring 1 sends one third to worker 1 and two thirds to worker 2. Each worker
gets eight slots. A ring assigned to a single worker skips shard hashing.
The default keeps all workers available to every ring, which can help if
traffic concentrates on one ring.

The first version split rings and workers into as many equal groups as
possible. With eleven workers, every ring still had eleven destinations.
The weighted split cuts this to two or three. In two alternating pairs on
the Ryzen, median capture CPU per frame fell from 852 to 739 ns with 11
workers, 852 to 721 with 13, and 854 to 729 with 15. With 16 workers both
methods used two destinations and cost 741 and 751 ns respectively.
The [XDP sender](README.md#sending-standard-frames-with-xdp) used CPUs
0–7 and 16–23. Capture used the remaining CPUs, split TC classifiers,
staged userspace lookup and latency statistics. Set `--workers` as above
and add `--mixed --flows 100000 --senders 16 --passes 800` and
`--frame-bytes 1514 --pace-gbps 150`. Every run processed all 160 million
frames before shutdown. Rates through writer close were 147.48–148.11 Gbit/s.

On the Ryzen 9 5950X, four alternating pairs comparing the first version
with the default using the [veth runner](README.md#isolated-veth-throughput)
used `--mixed --workers 12 --senders 8 --frame-bytes 1514 --passes 1400`.
The 28 million frames per trial took a median 921 ns (913–924) of capture
process CPU each with the switch unset and 778 ns (777–780) with it enabled.
End-to-end rates were similar at 51.00 and 51.31 Gbit/s. With 20 senders
on CPUs 0–9 and 16–25, capture on 10–15 and 26–31, and 2,400 passes, CPU
fell from 624 to 531 ns/frame at 98.76 and 98.68 Gbit/s. All runs had
zero ring drops. CPU time excludes work charged to sender threads.
At 300,000 flows with `--fanout 30`, two pairs of 120 million frames each
used 960 and 966 ns/frame respectively. Grouping stays opt-in.

## Event ring memory on constrained hosts

The November 25 pass tested `RUSTIFLOW_EXPERIMENT_RING_BYTES`, an opt-in
load-time setting for IPv4 and IPv6 event maps. With 8 MiB per ring
(128 MiB total on ingress), all four high-cardinality runs completed under
a 1.5 GiB cgroup limit. With the default 64 MiB per ring, all four ran out of
memory. Under unrestricted memory the smaller plan lost IPv4 events in two of
four high-load veth runs at about 6 Mpps delivered. The default rings retained
every packet in that comparison. Size for the peak rate and reader stall on
the busiest ring in each family. The [configuration example](../configuration.md#sizing-event-rings)
shows how to check the total budget for one or both capture directions.

## Building the experimental eBPF objects

Experiments 7 and 10 share one object. Point `RUSTIFLOW_EBPF_DIR` at the
directory that holds it:

```bash
cd ebpf-ipv6
cargo build --locked --release --features xdp-experiment --bin rustiflow-ebpf-ingress-experiment
# Objects land in target/bpfel-unknown-none/release/
```

## Scripts

| Script | Used for |
| --- | --- |
| `deadline_pcap.py` | Experiment 6 workloads: mostly-live and mixed-churn pcaps |
| `generate_skewed_pcap.py` | Skewed source fanout fixture |
| `ring_drain.sh`, `check_ring_parquet.rs` | Live drain and shutdown runs and Parquet continuity checks |
| `single_tc_fixture.py`, `validate_single_tc.sh`, `compare_live_parquet.rs` | Experiment 7 correctness fixture and split/dual comparison |
| `xdp_capture.sh`, `summarize_xdp.py` | Experiment 10 live runs and summaries |

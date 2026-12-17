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
| 7 | Single dual-stack tc classifier | Opt-in, `--ingress-only` | `RUSTIFLOW_EXPERIMENT_SINGLE_TC=1` |
| 8 | Bounded ring drain budget | Opt-in | `RUSTIFLOW_EXPERIMENT_RING_DRAIN_BUDGET=1` |
| 9 | Dedicated ring source reactors | Opt-in, `--ingress-only` | `RUSTIFLOW_EXPERIMENT_SOURCE_REACTORS=N` |
| 10 | Passive XDP ingress | Opt-in, `--ingress-only` | `RUSTIFLOW_EXPERIMENT_INGRESS=xdp-driver` or `xdp-skb` |

The later [mlx5 raw Ethernet experiment](verbs.md) uses the opt-in
`verbs-ingress` feature and `RUSTIFLOW_EXPERIMENT_INGRESS=verbs`.
It diverts traffic on a dedicated test interface.

## Compact flow state

Build with `--features compact-flow` to change the in-memory representation
of `-f rustiflow` across pcap, replay and realtime capture. This option is
independent of the receive backend. Compare against the same build without
that feature. All output fields and their order stay the same.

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

Build with `--features compact-biflow` to try an alternative for busy
bidirectional TCP and UDP flows. This enables `compact-flow` and selects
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

## Results

1. **AVX2 flow keys.** Basic replay gains depended on long bursts. Full-feature
   replay gains stayed within run-to-run spread, and live capture cost rose.
   Integrated main enables it only for Basic replay. Staged lookup takes
   precedence when both are on.
2. **TCP sequence fast path.** The highest merged range stays inline, so
   in-order segments skip tree operations, including across rollover. Median
   full-feature replay improved 15.2–15.6% for both address families. The
   1,024-range bound and lowest-first eviction are unchanged.
3. **Parquet Float64 statistics.** An AVX2 reduction patched into Parquet 60.2.0
   saved 47% of cycles per value in isolation and 4.5% of instructions per
   event in export-heavy replay. Replay throughput moved about 1%, within
   spread. Only the Snappy round-trip regression test was kept. The patch is
   in Git history at `78ff4b46`.
4. **Batch buffer recycling.** Each shard keeps up to 32 empty batch vectors
   (at most 320 KiB with the 128-packet batches used in the experiment).
   Paced live capture used 3.4–3.6% fewer cycles per frame. Full-feature replay
   stayed within 1.4% at that batch size. At 512 packets per batch, recycling
   raised median RustiFlow replay throughput at 30,000 flows from 42.47 to
   46.56 Mpps on the Ryzen and 39.79 to 42.74 Mpps on nuccore. The December
   runs used four alternating pairs of 20 million events, 12 shards and
   Parquet files. Full-feature replay now uses the same pool as live capture.
5. **Staged lookup.** This build switches to hashbrown's `HashTable`. With
   the environment switch enabled on Linux x86-64, workers probe the control
   bytes three packets ahead and prefetch up to 11 cache lines of the first
   candidate entry. Workers check the complete key in packet order, repeating
   lookup after a false match, eviction or resize. On six Ryzen cores at
   100,000 flows the rolling window reached 13.07 Mpps versus 11.45 for
   the previous groups of eight.
   Limiting prefetch to the frequently updated fields helped on larger tables.
   With 12 shards and 100,000 flows the capped and whole-entry versions
   reached 24.94 and 21.33 Mpps on the Ryzen, 19.91 and 18.04 on nuccore
   (four alternating 20-million-event trials per version, Parquet to
   `/dev/null`). The default table still won at 4,096 flows on nuccore,
   60.27 versus 52.73 Mpps. This remains opt-in.
   The same switch enables prefetch in pcap batches. Offline workers
   still wait for the reader's shared expiration sweeps. With one shard
   and the two-million-frame mixed fixture, staged pcap updates raised
   throughput from 8.08 to 9.26 Mpps on the Ryzen and 8.63 to 10.82 on
   nuccore. At the default five shards the reader limited throughput.
6. **Deadline index.** With one-second expiration checks, ordered mostly-live
   replay rose from 2.10 to 3.02 Mpps and churn from 1.40 to 1.82 Mpps. At the
   default 60-second interval it cost 6.8% more cycles per packet and ran 4.6%
   slower.
7. **Single tc classifier.** One EtherType dispatch cut instrumented classifier
   time 2.3%, from 763.6 to 746.4 ns per frame. Unpaced veth medians, 0.760
   and 0.804 Mpps, had overlapping ranges.
8. **Ring drain budget.** Slices of at most 256 records with a 250 µs flush
   deadline. Paced capture cost rose, mixed traffic rarely built large batches,
   and marker delays overlapped. Drain-to-empty stays the default.
9. **Source reactors.** Rings and their dispatchers on up to `N` single-thread
   runtimes, with the CPU budget held fixed. Every layout lowered unpaced
   delivery and added kernel work per packet.
10. **XDP ingress.** The program always returns `XDP_PASS`. Both modes matched tc
    at fixed rates and spent less time inside BPF. In unpaced veth bursts, both
    delivered fewer packets per second and used more kernel cycles per frame.
    These results cover one software receive queue. NIC RSS, offloads, and
    physical-rate validation remain open.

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
the busiest ring in each family. The [configuration example](../../README.md#tuning-and-experiments)
shows how to check the total budget for one or both capture directions.

## Building the experimental eBPF objects

Experiments 7 and 10 load separate objects. Point `RUSTIFLOW_EBPF_DIR` at the
directory that holds them:

```bash
cd ebpf-ipv6
cargo build --locked --release --features dual-stack --bin rustiflow-ebpf-dual-stack
cargo build --locked --release --features xdp-experiment --bin rustiflow-ebpf-ingress-experiment
# Objects land in target/bpfel-unknown-none/release/
```

## Scripts

| Script | Used for |
| --- | --- |
| `deadline_pcap.py` | Experiment 6 workloads: mostly-live and mixed-churn pcaps |
| `generate_skewed_pcap.py` | Experiment 9 skewed source fanout |
| `ring_drain.sh`, `check_ring_parquet.rs` | Experiments 8 and 9 live runs and Parquet continuity checks |
| `single_tc_fixture.py`, `validate_single_tc.sh`, `compare_live_parquet.rs` | Experiment 7 correctness fixture and split/dual comparison |
| `xdp_capture.sh`, `summarize_xdp.py` | Experiment 10 live runs and summaries |

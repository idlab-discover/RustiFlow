# Engineering notes

See [configuration](configuration.md) for current defaults and migration.
For the full earlier logs, run `git show ade540ec:docs/engineering-notes.md`.

## 2026-12-21. Five-minute mixed sessions on direct verbs

The [dense layout](profiling/verbs-200g.md) at `4c4afd0b` finalized
19,581,455,264 of 19,581,455,264 tagged packets with 300k tuples and
19,581,122,624 of 19,581,122,624 at 600k. Both live windows sustained
about 65.27 Mpps at 200 Gb/s with full RustiFlow CSV and zero receive
misses, discards or PAUSE. Peak RSS was 5.79 and 11.56 GiB respectively.
Both used 28 pollers on 14 physical cores, staged lookup, fixed TCP
windows and 1,024 packets per TCP session. The larger test doubled RX
depth and reservation. Both used one reverse priming packet during
capture. See the [paired trials](profiling/verbs-200g.csv) for
calibration, raw counts, validation, timing and executable hashes.

This is an opt-in CPU result for that workload. A dense flow records up
to eight observations before applying an ordered batch. The live age
bound measures acceptance. Final arithmetic on a quiet tuple can wait
for projection or closure. Retain the standard receiver and layout by
default.

## 2026-12-18. Configuration validation

The [configuration inventory](configuration.md) explains the retained flags,
removed experiments and migration. The baseline was the starting checkout
at `81e3bb46` **with its pending compact module and default changes**. The
commits recording those edits are `62330fcb` and `5f63ce2b`. Both sides of
this comparison use two-way state. See the separate scalar and forward
measurements below for the choice of default.

### Tier 2

The [individual trials](profiling/configuration-wire.csv) include both wire
windows, misses, ring drops, finalized test packets, maximum sampled age,
peak RSS, CPU seconds, estimated average busy cores, shutdown time and
binary hashes. Busy cores divide process CPU through flush by RustiFlow's
logged capture duration, including start and stop. A blank field means the
metric does not apply or the workload did not check it.

Both SLICES BlueField-3 ports negotiated **200 Gb/s full duplex**. The
[runner](ethernet-gauntlet.md) qualified the physical RX counters with
capture off before each live trial. With verbs off, the ordinary kernel RX
path missed millions of frames at high load. Physical delivery and the
live dedicated queue counters are separate measurements.

| Capture and export | Mean off → live Gb/s after | Live Mpps after | Finalized / sent before | Finalized / sent after | RX misses after |
| --- | ---: | ---: | ---: | ---: | ---: |
| TC CSV, MTU | 0.999 → 1.000 | 0.081 | 804,100 / 804,100 | 801,060 / 801,060 | 0 |
| TC Parquet, 364 B | 5.000 → 5.000 | 1.628 | 16,079,337 / 16,079,337 | 16,261,865 / 16,261,865 | 0 |
| Verbs mixed, 30k | 199.981 → 199.980 | 65.269 | 913,786,240 / 913,786,240 | 913,792,032 / 913,792,032 | 0 |
| Verbs mixed, 100k | 199.953 → 199.945 | 65.256 | 913,612,512 / 913,612,512 | 913,617,696 / 913,617,696 | 0 |
| Verbs UDP, 300k | 199.990 → 199.971 | 65.095 | 892,272,938 / 911,351,616 | 893,836,516 / 911,358,624 | 17,522,108 |

Each row sums two trials per arm. TC used five seconds of pktgen with
32 sender CPUs and burst one. Ring drops were zero. CSV used the same
external TC objects in both builds. The Parquet comparison alternated
standard builds with external objects (`standard`) and embedded objects
(`embedded`). The controller checked all 203 columns and packet totals.
These are paced TC checks, not a capacity measurement.

The other rows used seven seconds of **batched** eMPW transmission on 16
CPUs, 28 pollers, separate auxiliary CPUs, two runtime workers, 1048576×64
strides, staged lookup, 12288 reserved entries and 12288 queued CSV flows
per worker. These values reproduce a test setup only. Both binaries were
built locally with `--features verbs-ingress,staged-flow-lookup`. The trials
ran before then after the cleanup, without randomized order. The runner
used distinct script names in the existing remote workspace. For embedded
tests it omitted its usual forced `RUSTIFLOW_EBPF_DIR`.

Tagged `mixed-sessions` with `mix-364` verified per-tuple totals, payloads
and TCP session checks in both families. At 100k the maximum sampled age
across the two trials went from 13.96 to 8.93 ms and peak RSS from 5726 to
5730 MiB. UDP used fixed 364-byte frames and a three-second active timeout.
Misses fell from 19,078,678 to 17,522,108 but still explain the incomplete
exports. Peak sampled age reached 137.5 ms. Do not treat this as lossless
or attribute that difference to the changes based on two short runs.

The `after` binaries include the scheduling cleanup and CSV changes.
Additional `final` trials after the TOML and diagnostics changes repeated
all three verbs loads. `verify_ingress.py` matched all six flows, 20
packets and 147 clock-independent fields across pcap, embedded TC and
verbs, including TCP handshake, duplicate data and reset. The last graph
fix affects implicit CSV with the graph requested. The `end` runs use that
release for TC Parquet. Both runs together finalized all 16,078,638
test packets with zero misses and zero ring drops. Failed launches and an incomplete controller
readback were excluded and rerun from capture-off calibration.

### Tier 1

The [local medians and ranges](profiling/configuration-local.csv) cover
alternating release builds on Ryzen 9 5950X CPUs 0–15. Pcap rates include
startup and flush for two million cached packets, five workers and output
to `/dev/null`. The first file used `generate_pcap.py --flows 30000`. The
second varied UDP payloads between 24 and 448 bytes over 10k tuples.
Replay measured 20 million events, 12 workers, eight sources, 4096-event
bursts and Parquet through writer close, excluding generation. Recorded process CPU
seconds and RSS cover the whole process including generation.

Each of the first two series used eight alternating pairs per case.
`recheck` compares the initial cleanup and `final` includes the CLI and
diagnostic changes. In the latter, IPv4/IPv6 replay medians in Mpps were
48.27/45.26 → 48.87/48.08 at 30k and 14.80/14.74 → 14.59/14.00 at 300k.
At 100k, medians fell from 30.44/29.12 to 27.64/26.00. The 100k loss
was absent in the first series.

With the graph fix included, twelve more alternating pairs (`end`) gave
18.85 → 19.02 Mpps for CSV and 18.27 → 18.44 for Parquet on the first
pcap, 18.65 → 19.09 and 18.23 → 18.22 on the variable-length file.
At 100k replay, IPv4 recovered to 30.39 → 30.32. IPv6 still measured
28.50 → 25.44 with the CPU restriction, despite lower median process CPU
time (6.98 → 6.82 s). With all 32 logical CPUs available and the same
12 shards (`unbound`, eight pairs), 100k IPv4 measured 36.07 → 35.33
and IPv6 30.34 → 30.98. At 300k, unrestricted IPv6 measured 14.64 → 14.74.
The sensitivity to placement and overlapping
ranges leave the restricted IPv6 slowdown unresolved. No automatic
affinity policy or performance equivalence claim follows from these runs.

## 2026-12-18. Default RustiFlow state layout

Use [compact-biflow](profiling/experiments.md#two-way-streams) by default for
`-f rustiflow`. Keep the forward layout for one-way UDP at high flow
counts. TC, thread counts, staged lookup and the output format retain
their previous defaults.

On the SLICES BlueField-3 pair, both ports negotiated 200 Gb/s. The
[Tier 2 runner](ethernet-gauntlet.md) sent tagged `mixed-sessions` traffic
with `mix-364` data frames from n046-04 to n046-03. Both seven-second
passes used 16 eMPW sender workers, 28 verbs pollers, `1048576x64` strides,
staged lookup and full CSV. At 100,000 tuples the second pass reversed
the build order. Capture-off rates were 199.80–199.91 Gb/s and live rates
were 199.90–199.95 Gb/s (65.24–65.26 Mpps). Ethernet PAUSE was enabled.

| Layout | Finalized / sent over both passes | RX buffer misses |
| --- | ---: | ---: |
| Scalar | 668,251,924 / 913,446,208 | 245,194,284 |
| Forward | 479,604,888 / 913,647,584 | 434,042,696 |
| Two-way | 913,626,528 / 913,626,528 | 0 |

Two-way tuple counts, payload totals and TCP session checks matched in
both passes. Direct verbs bypasses the eBPF ring. At 30,000 tuples all
three layouts finalized every packet. With 300,000 one-way UDP tuples,
364-byte frames and a three-second active timeout, the matched seven-second
trials finalized 60.30% (scalar), 96.52% (forward) and 93.64% (two-way).
At the default timeout those figures were 62.09%, 100% and 98.08%.
These short runs measure the tested workloads and include shutdown export.

A fresh build with the new default and the same verbs and lookup flags
confirmed the 100,000-tuple result over 20 seconds. Capture off measured
199.881 Gb/s and 65.194 Mpps. Live capture measured 199.982 Gb/s and
65.267 Mpps, with 184 PAUSE frames, zero RX misses and all 1,305,347,456
test packets finalized. The physical RX counter included one extra frame.

## 2026-12-17. Tier 2 physical reference

On the isolated 200 Gb/s SLICES link, two Threadripper PRO 9955WX hosts
separated generation from capture. With 32 sender workers, single-packet
pacing and capture off, CAIDA B reached a median 199.94 Gb/s (35.81 Mpps)
over three five-second trials. At 512 B, four-packet bursts reached
46.99 Mpps. Bursts change tuple locality. These are generator measurements.

Earlier five-second full-feature CSV runs at 100 Gb/s with 16 sender workers
exported every test packet for 1518 B and CAIDA A. CAIDA B lost events at
the ring. Use [the Tier 2 procedure](ethernet-gauntlet.md) to remeasure
each build with the same sender settings. The 800 Gb/s ceiling is a future
test target.

## Earlier findings

- **December 17, Tier 1.** The [Linux throughput report](profiling/throughput.md)
  separates veth, replay and file rates. Its single-flow check crossed the
  32-bit packet boundary and verified bulk byte and packet totals.
- **November 25, shutdown.** At `cbabf204` a paused reader lost all 250,000
  queued events on Ctrl-C despite zero ring drops. Detach producers, drain
  rings and dispatch queues, reconcile submissions with decodes and processed
  packets, then verify the closed file. The [regression fixture](profiling/README.md#realtime-shutdown-with-queued-events)
  recovers both 125,000-packet flows. [Capture accounting](profiling/overnight-capture-accounting.md)
  explains why aggregation can still hide wire frames.
- **November 24, performance.** See the [experiment decisions](profiling/experiments.md),
  [CPU measurements](profiling/nuccore-default-path.csv) and
  [parallel Parquet trials](profiling/nuccore-parallel-parquet.csv).
  Shards project native columns and encode groups concurrently. One writer
  appends groups in submission order and closes the file.
- **November 24, UNSW-NB15.** The [47-column exporter](unsw-nb15.md)
  uses the next 99 completed flows offline and the previous 99 live.
  Only pcap supplies selected application payloads.
- **November 6, offline timing.** Unsupported frames advance the expiration
  clock. Shards scan at the last readable timestamp before shutdown.
  Compare sorted exports across worker counts. Idle samples exclude trailing
  silence in both modes. See [flow semantics](../README.md#flow-semantics)
  and the [pcap-parser workarounds](pcap-parser-issues.md).

## Dataset compatibility

| Change date | Effect on older exports |
| --- | --- |
| 2026-11-24 | Offline ICMP and ICMPv6 payloads included four extra header bytes per packet. Both paths now require an eight-byte header. |
| 2026-10-22 | TCP and timing fixes changed handling of late packets, first SYN-ACK direction and retransmission history. See the adversarial findings at `2cd5df81:docs/handoff-realtime-adversarial.md`. |
| 2026-10-20 | Realtime ports, windows, TCP sequence and ACK numbers and IPv6 addresses are unreliable in exports from `c645b70` until the byte-order fix. Event addresses use wire order and other fields use host order. |
| 2026-10-15 | Bulk timing switched to integer microseconds. A gap must exceed 1,000,000 µs to start a new bulk. AuthStorm was regenerated under `feature-revisions/bulk-us-20261015-default/release/`. |

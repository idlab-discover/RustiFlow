# Full mixed-session CSV at 200 Gb/s

On 21 December 2026 a single 16-core Threadripper PRO 9955WX receiver
sustained 65.27 Mpps for five minutes at 300,000 tuples. Doubling the
population to 600,000 and increasing receive depth also worked on the
same CPU binary. The tests exercise the packet rate of 800 Gb/s at
1,518 bytes per frame, about 65.02 Mpps including preamble and gap.
They exercise 200 Gb/s of physical traffic.

## Results

These are [Tier 2 trials](../ethernet-gauntlet.md). Each row includes a
separate capture-off calibration. Rates are physical RX Gb/s and Mpps.
In the first table, the three longer runs sent one reverse link-local echo
request about 150 s into live traffic. Calibration lasted 20 s for those runs and
10 s for the 60 s runs. The [machine-readable records](verbs-200g.csv)
include the settings, port and process counters, session checks and
the receiver and generator SHA-256 digests.

| Trial | Tuples | Live s | Off Gb/s / Mpps | Live Gb/s / Mpps | Physical TX = RX | Processed | Finalized test = sent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| id300 | 300k | 300 | 199.972 / 65.270 | 199.998 / 65.271 | 19,581,449,271 | 19,581,449,255 | 19,581,449,248 |
| clean60 | 300k | 60 | 199.926 / 65.272 | 199.990 / 65.265 | 3,915,919,683 | 3,915,919,680 | 3,915,919,680 |
| clean300 | 300k | 300 | 199.972 / 65.270 | 199.998 / 65.271 | 19,581,455,286 | 19,581,455,271 | 19,581,455,264 |
| cleanwide60 | 600k | 60 | 199.913 / 65.298 | 199.986 / 65.269 | 3,916,157,347 | 3,916,157,344 | 3,916,157,344 |
| cleanwide300 | 600k | 300 | 199.953 / 65.278 | 199.997 / 65.270 | 19,581,122,650 | 19,581,122,633 | 19,581,122,624 |

The four `clean` trials use the same release executable, built at
`4c4afd0b` with `dense-biflow`. The `id300` row uses the earlier
`deferred-biflow` at `d4de3829`. All five have zero live port buffer
misses, physical and priority discards, PAUSE and packet updates during
shutdown. Direct verbs bypasses the eBPF ring. Physical and processed
totals can include incidental link traffic. All processed packets are
accounted for in full CSV. Coverage uses only the test population.

Both directions of each tuple, payload byte totals, completed TCP
sessions and handshakes matched the sender. The five-minute dense trials
had 9,766,291 and 9,957,633 test rows, 9,466,421 and 9,358,173 complete
TCP terminations, and 9,616,033 and 9,656,539 handshakes at 300k and
600k respectively. Neither produced a malformed test row.

| Dense trial | CPU seconds per process second | Peak GiB RSS | Group p99 bound | Maximum bound | Shutdown | Final CSV GB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| clean300 | 28.30 | 5.79 | 511 µs | 52.984 ms | 1.002 s | 15.899 |
| cleanwide300 | 28.13 | 11.56 | 32,767 µs | 102.707 ms | 1.903 s | 16.265 |

The bounds include queueing from the NIC clock to acceptance into the
flow. They include computations triggered by that packet. An incomplete
batch can still wait for more traffic, a snapshot, expiration or shutdown.
With 300k and 600k tuples, 15.414 and 15.300 GB respectively were already
written before stop. Dividing finalized packets by sender time plus stop
time gives 65.054 and 64.859 Mpps. A final active-flow dump is part of
the cost of ending a capture. File visibility does not imply durable media
commit.

Capture off uses the kernel receive path. Its netdev misses and PAUSE
are reported separately. In `clean300` both ports counted 1,305,423,699
calibration frames, 653 below sender submissions. In `cleanwide300`
the receiver sent 252 PAUSE frames during calibration. Both calibrations
met the harness limits on physical rates, histogram and per-hop counts.
Neither discrepancy is present in the corresponding live window.
Two earlier unrefreshed trials, `d300` and `d300b`, fell about 138 and
142 million frames short on both physical ports near 298 s. Their wire
qualification failed. The timing is consistent with forwarding state
aging. These measurements do not identify the device or cause.

## Repeating the five-minute result

A second native release at `ea72acf4` includes the revised fractional
CSV formatter. One CPU executable completed these six trials in the
order shown. Each trial started a new process and calibrated for 10 s.
The 300 s captures used the controller's recorded midpoint refresh.
The trial name gives the tuple count in thousands and the duration in
seconds, followed by the repetition letter.

| Trial | Off Gb/s / Mpps | Live Gb/s / Mpps | Physical TX = RX | Processed | Finalized test = sent | Max bound ms | Shutdown s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ryfull300_60a | 199.944 / 65.282 | 199.990 / 65.265 | 3,915,934,051 | 3,915,934,048 | 3,915,934,048 | 43.277 | 0.752 |
| ryfull600_60a | 199.846 / 65.276 | 199.985 / 65.269 | 3,916,146,787 | 3,916,146,784 | 3,916,146,784 | 98.906 | 1.456 |
| ryfull300_300a | 199.942 / 65.281 | 199.998 / 65.271 | 19,581,441,047 | 19,581,441,031 | 19,581,441,024 | 52.417 | 0.752 |
| ryfull600_300a | 199.911 / 65.298 | 199.997 / 65.270 | 19,581,109,013 | 19,581,108,999 | 19,581,108,992 | 96.739 | 1.453 |
| ryfull300_300b | 199.944 / 65.282 | 199.998 / 65.271 | 19,581,445,078 | 19,581,445,063 | 19,581,445,056 | 41.621 | 0.701 |
| ryfull600_300b | 199.913 / 65.299 | 199.997 / 65.270 | 19,581,093,238 | 19,581,093,223 | 19,581,093,216 | 104.066 | 1.452 |

The four five-minute trials finalized **78,325,088,288 tagged packets**.
All six passed directional tuple, payload and session checks. Each
had zero live RX misses, physical or priority discards, PAUSE and
packet updates during shutdown. The minimum full interior interval
exceeded 199.4 Gb/s in all six. At the pre-stop measurement the
300k repetitions had already written 15.414 GB of 15.899 GB. The
600k repetitions had written 15.300 GB of 16.265 GB. The remainder is
consistent with the final active population, about 300k or 600k rows.
The shorter shutdown times compared with the earlier build include
run-to-run variation and are observed process timings.

In the 300k five-minute calibrations TX and RX agreed but counted 80
and 1,060 fewer frames than submitted. In the 600k calibrations for
those durations the receiver sent 266 and 254 PAUSE frames. All six
capture-off windows passed the rate, frame distribution and port
checks of the controller. Read the capture-off and live counters
separately in the [paired records](verbs-200g.csv).

An independent replay regenerated the sender's draws and checked all
**39,447,813 test rows** in those four five-minute files. Its checks
include direction, packet and byte totals, size moments, TCP flags,
window totals, retransmissions and handshakes. Of **37,649,141** completed
TCP rows, only nine ended beyond the file length measured before stop.
Almost all remaining bytes came from finalizing active flows.

## What changes with the workload

The same CPU release passed the following short controls with zero live
PAUSE, port misses and discards. The 100k mixed trial ran for 15 s at
65.266 Mpps. At 300k, 364-byte steady UDP ran for 15 s at 65.102 Mpps,
mixed MTU frames for 20 s at 16.322 Mpps, and the two CAIDA-derived mixes
for 13 s each at 26.161 and 35.915 Mpps. UDP and the CAIDA controls were
untagged. The CAIDA inputs reproduce size distributions only. The 300k
tagged reference also passed at 145 and 180 Gb/s for 10 s each.

Five more 8 s, untagged 364-byte UDP trials at 30k, 100k, 150k, 200k
and 250k tuples ran at 65.077, 65.062, 65.090, 65.102 and 65.101 Mpps.
All 2,603,532,864 generated packets were finalized with zero missed
buffers, discards or PAUSE. Physical RX exceeded TX by one frame at
150k. The sender and independent reader agreed on all test counts.

Shortening the TCP session increases both close frequency and packet
rate at 200 Gb/s. These are individual screens on 300k tuples. CSV used
12,288 slots per queue. The native Parquet trial used inline projection.

| Trial | TCP packets | Format | Live s | Live Mpps | Finalized | RX misses | Coverage |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| tv256c0 | 256 | CSV | 9 | 65.748 | 591,746,336 | 0 | 100% |
| tv128c0 | 128 | CSV | 8 | 66.458 | 531,683,360 | 0 | 100% |
| tv64c0 | 64 | CSV | 7 | 67.905 | 350,677,634 | 124,674,558 | 73.77% |
| tp64p0 | 64 | Parquet | 7 | 67.904 | 389,777,636 | 85,568,508 | 82.00% |

At 64 packets, the CSV sender completed 3,639,839 TCP sessions in
seven seconds. This demands about 520k terminal records per second
before the final active dump. On the newer build with 4,096 slots per
queue, two runtime workers reached 76.69% and 70.76% in the controls
bracketing the comparison. Four workers reached 80.47%. Receive-buffer
misses accounted for the packet deficit in each case. A different
file format alone did not recover line rate.

## Changing TCP windows and header lengths

The [independent challenge records](verbs-variable.csv) use the same
sender executable, paired 3 s calibrations for short runs, 28 pollers,
1,024 visits per TCP generation, tags and full CSV. The two receiver
revisions were `498ebe48` with `sparse-biflow` and `e5fe4ca7` with
[`variable-biflow`](experiments.md#variable-tcp-windows-and-headers).
They are separate builds with intervening changes. In the first three
trials only the traffic profile varied. Either sliding windows or TCP
timestamp options caused a full expansion of many flow records.
The new layout keeps the main ordered state compact and switches the
affected measurements individually. It applies up to five pending
window values with the current one in order. The timestamp profile
uses 40-byte TCP headers on SYNs and 32-byte headers afterwards.

| Trial | Layout | Tuples | Window | Options | s | Live Gb/s / Mpps | Physical TX / RX | Finalized | Misses | PAUSE | Coverage |
| --- | --- | ---: | --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| ocnonefixed300r200s0 | sparse | 300k | fixed | none | 10 | 199.944 / 65.282 | 652,836,129 / 652,836,129 | 652,836,128 | 0 | 0 | 100% |
| ocnonesliding300r200s0 | sparse | 300k | sliding | none | 10 | 199.944 / 65.282 | 652,835,010 / 652,835,010 | 360,049,536 | 292,785,472 | 0 | 55.15% |
| octimestampfixed300r200s0 | sparse | 300k | fixed | timestamp | 10 | 199.942 / 65.273 | 652,749,185 / 652,749,185 | 373,455,093 | 279,294,091 | 0 | 57.21% |
| varfixed | variable | 300k | fixed | none | 10 | 199.942 / 65.281 | 652,829,824 / 652,829,825 | 652,829,824 | 0 | 0 | 100% |
| varslide | variable | 300k | sliding | none | 10 | 199.943 / 65.282 | 652,831,777 / 652,831,777 | 652,831,776 | 0 | 0 | 100% |
| varts | variable | 300k | fixed | timestamp | 10 | 199.944 / 65.274 | 652,756,481 / 652,756,481 | 652,756,480 | 0 | 0 | 100% |
| varboth | variable | 300k | sliding | timestamp | 12 | 199.954 / 65.244 | 782,944,578 / 782,944,578 | 762,999,817 | 19,944,759 | 0 | 97.45% |
| varwide | variable | 600k | fixed | none | 12 | 199.928 / 65.268 | 783,226,561 / 783,226,561 | 783,226,560 | 0 | 0 | 100% |
| varboth180 | variable | 300k | sliding | timestamp | 12 | 180.000 / 58.750 | 705,004,963 / 705,004,964 | 705,004,960 | 0 | 0 | 100% |
| varbothrep | variable | 300k | sliding | timestamp | 12 | 199.953 / 65.244 | 782,940,513 / 782,940,513 | 758,533,169 | 24,407,343 | 0 | 96.88% |
| varslide60 | variable | 300k | sliding | none | 60 | 199.991 / 65.265 | 3,915,940,393 / 3,915,940,393 | 3,915,940,384 | 0 | 0 | 100% |

The two single-change 300k screens passed. With both changes enabled,
a 200, 180, 200 Gb/s sequence delivered 97.45%, 100% and 96.88%
coverage. All three used the same executable and 12 s duration.
At 200 Gb/s misses continued across the interior of both trials.
Every missing test packet was accounted for by a receive-buffer miss.
At 180 Gb/s the receiver finalized all 705,004,960 test packets.
The 12 s pass at the lower rate leaves the maximum sustainable rate
undetermined. Physical RX exceeded TX by one frame
in the fixed 300k and 180 Gb/s trials.

The separate sliding-window minute used a 10 s calibration, 12,288
reserved entries and 12,288 CSV slots per poller, and the original
1,048,576 × 64 receive depth. Capture-off measured 199.942 Gb/s and
65.281 Mpps. All 3,915,940,384 test packets reached CSV in 2,101,482
rows, with 1,801,519 completed TCP sessions and 1,951,416 handshakes.
The maximum acceptance bound was 72.300 ms, peak RSS 5.81 GiB and
shutdown 0.752 s. Of 3.606 GB of CSV, 3.108 GB was present before stop.
All 1,801,519 closed rows were visible before stop. The shutdown
dump included 299,963 still-active test flows and one incidental row.
This result covers sliding windows without timestamp options. Only
the earlier dense build has repeated five-minute evidence.

For a separate functional check, 24 generated IPv4 and IPv6 profiles
varied session length, window behavior and options. A total of 786,432
packets went through scalar, variable CPU and all-feature builds with
CUDA disabled and enabled. After row alignment each optimized build
matched all 2,277,192 scalar values across the 203-field full and
194-field clean CSV projections. The optional GPU paths were checked
locally. All variable throughput figures here used CPU only.

## Time to a visible CSV record

Four 15 s trials used `--csv-visibility-ms 5`. For each closed TCP
session, the final ACK and the file-size probes use the same hardware
clock. The interval brackets the first observation of the row's newline.
It excludes active rows exported at shutdown and says nothing about
durability. All four passed the packet checks with zero live PAUSE and
misses. The older build measured 300k then 600k and the newer build
reversed the order.

| Trial | Revision | Closed rows | After stop | p99 ms | Maximum ms |
| --- | --- | ---: | ---: | ---: | ---: |
| vp300d15n1024i0 | ea72acf4 | 449,957 | 1 | 46.973–52.306 | 3266.625–3271.785 |
| vp600d15n1024i0 | ea72acf4 | 300,000 | 3 | 77.420–82.685 | 5497.726–5502.797 |
| vif600d15n1024i0 | 9626b874 | 300,000 | 0 | 102.205–107.424 | 139.842–145.073 |
| vif300d15n1024i0 | 9626b874 | 449,957 | 0 | 5.451–10.633 | 15.925–21.107 |

Revision `9626b874` flushes residual buffered text when the writer runs
out of queued chunks. A unit test reproduces the formerly stranded
short write while the channel stays open. The multi-second tail
disappeared in these two probes. The 600k p99 increased. The small
number of runs and intervening commits limit attribution. The long
series above predates this writer change.

## Comparing every field with the recorded frames

A separate one-second diagnostic at 300k preserved every received frame
in all 28 queues. Capture-off measured 199.819 Gb/s and 65.160 Mpps,
live 199.464 Gb/s and 65.266 Mpps. Both live ports counted 65,282,017
frames. The receiver processed and finalized all 65,282,016 test packets
with zero live missed buffers, discards or PAUSE. These included 150,000
TCP handshakes and no completed teardowns. The recording used a patched
dense receiver based on `a2287c05`. Holding the DMA buffers and saving
24,416,978,680 bytes of PCAPs took 41.01 GiB peak RSS and 53.641 s to stop.
Use the normal receive path for sustained measurements.

Scalar offline replay of the [recorded queues](verbs-retained.csv)
matched the live output byte for byte after sorting the 300,000 data
rows. Their common SHA-256 was
`1a62a6031d8772ddfda009871d140af1a0319186f91494b4d3fed12a404059b4`.
An independent frame decoder and calculator verified all 60,900,000
fields, including 19,200,000 bit-exact checks of ordered floating-point
arithmetic. The rounding column in the queue table measures distance
from the mathematical result rounded once. Repeating the specified
updates in order reproduces the actual output.

The hardware clock regressed 247,825 times between adjacent packets on
the same queue, by up to 14 µs. Every inversion was across tuples.
Within each tuple all 64,982,016 successive gaps were positive, with
a minimum of 5 µs. The queue table reports time in microseconds and
a conservative lower bound on outstanding arrivals for each queue.
The observations come from different times and cannot be summed.
Two separate nine-second recordings of queue zero at 300k and 600k
extended the field check to 5,538 and 762 complete TCP sessions.
Those instrumented trials produced PAUSE. The five-minute runs rely
on sender regeneration and independent record checks, with no raw
packet retention.

## Why this worked

Stock uses `compact-biflow`. The matched series first used 4,096 CSV
slots and then 12,288. With 300k tuples, 10 s of tagged mixed sessions,
12,288 reserved entries and identical poller placement, the sender
sustained about 199.94 Gb/s and 65.28 Mpps in every live trial.

| CSV slots per poller | Stock first | Dense first | Dense second | Stock last |
| ---: | ---: | ---: | ---: | ---: |
| 4,096 | 49.86% | 100% | 100% | 51.22% |
| 12,288 | 51.15% | 100% | 100% | 50.97% |

All four dense trials had zero PAUSE and RX misses. All four stock
trials missed over 318 million frames at the port. The CSV queue
capacity does not explain that difference. Two factors matter.

* **Shared cores.** In `topo1` through `topo4`, changing only the mapping
  of 28 pollers to the same CPUs moved the four fast queues from 6, 7,
  14 and 15 to 20, 21, 26 and 27 and back. Pollers without another poller
  on the same core averaged 2.295–2.358 Mpps, close to the traffic offered
  to those queues. The other 24 averaged 1.062–1.067 Mpps. The effect
  followed placement. The experiment alone cannot isolate a particular
  shared core resource.
* **Working set.** At 300k, 14 workers per 32 MiB L3 domain hold about
  150k tuples per domain. The occupied staged entries alone take 69.8 MiB
  at 488 B each on stock and 18.3 MiB at 128 B each on dense. At 600k the
  latter grows to 36.6 MiB. Space for empty buckets, control bytes, the
  448 B cold allocations, optional TCP state, buffers and output queues
  is additional. Reducing the portion touched on most packets matters
  even when the entire table cannot fit.

[Dense state](experiments.md#dense-bidirectional-state) keeps the canonical
key and orientation, records exact observations, checks TCP transitions
and expiration immediately, then applies the ordered arithmetic in groups
of up to nine. The normal scalar logic handles incompatible packets after
restoring their prefix. A burst of misses can therefore force many TCP
flows onto a more expensive path. The earlier 16-sample implementation
passed 60 s at 300k but lost packets on `f300` and `d300c`. Always check
the first creation burst and later close waves separately.

Hardware counters were sampled inside the 28 polling threads in separate
diagnostic builds of the stock and dense code. In the interior of a
10 s run at 200 Gb/s, stock retired 1,186 instructions in 4,794 logical
thread cycles per processed packet, compared with 1,383 in 2,228 for
dense. IPC rose from 0.247 to 0.621, while missed branches fell from
4.47 to 4.35 per packet. These counts include polling. The stock run
also processed streams with holes after losing 339,098,551 packets.
At the measured 5.191 GHz, 14 physical polling cores have about 1,113
cycles per offered packet. The two threads per core share that budget.

A separate local RAM experiment on a Ryzen 9 5950X removed packet
decoding, the NIC and TCP turnover. With 10,700 keys per worker on one
cache domain, adding seven SMT siblings to seven physical workers
changed stock throughput from 60.00 to 48.29 Mpps and dense from 57.63
to 79.88 Mpps. At 3,500 keys per worker both layouts gained from SMT.
The combined evidence points to shared resources and the hot working
set. It does not isolate a single load, cache level or bandwidth ceiling.

## Reproduce and choose a layout

Both hosts had 16 physical cores, SMT, two L3 domains, 62 GiB usable
memory and BlueField-3 ports negotiated at 200,000 Mb/s. The sender
used cores 0–15, 16 frames per eMPW request and 32 per post. Both IP
directions traveled to the single receiver MAC. The generator used
IPv4 and IPv6, TCP and UDP, `mix-364`, tags, 1,024 packets per TCP
session including seven controls and fixed TCP windows. The labels
`clean` refer to the unpatched source tree. Output contains all 203
RustiFlow CSV fields, including identifiers.

The receiver used Linux x86-64, Rust 1.99.0, native CPU code generation
and the standard allocator. The receiver build used
`CFLAGS=-DRF21_CLEAN_STRIDES=1` to distinguish a fresh C rebuild. The
committed source does not branch on this definition.

```bash
RUSTFLAGS='-C target-cpu=native' cargo build --locked --release -p rustiflow \
  --features verbs-ingress,staged-flow-lookup,dense-biflow
python3 scripts/ethernet/ladder.py sustain --out results/sustain \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --binary "$BINARY" --prime "$PRIME"
```

Use the [dedicated link procedure](../ethernet-gauntlet.md#reproducing-the-200-gbs-ladder)
with the matching sender and controller. The commands printed by the
ladder use a 10 s calibration for all long runs. To match the first table use
`--calibration-seconds 20` on the five-minute lines. The historical runs
used a separate timed ping helper. The current controller records that
request with `--refresh-prime-at 150`. Inspect PAUSE on both hosts even
when `--require-complete` passes.

The measured CPU list selects both siblings on seven cores per L3,
leaving 7, 15, 23 and 31 for auxiliary work. Use two runtime workers and
one poller per hardware queue. The following settings are specific to
these hosts and this workload.

| Tuples | Strides × bytes per queue | Reserve per queue | CSV slots per queue |
| ---: | ---: | ---: | ---: |
| 300k | 1,048,576 × 64 | 12,288 | 12,288 |
| 600k | 2,097,152 × 64 | 24,576 | 16,384 |

Keep the ordinary defaults for general deployments. The direct receiver
diverts traffic from the kernel. Changing TCP windows and header lengths,
frequent disorder, short sessions and different cache topologies require
their own validation. A GPU is optional. The paired `dv1` trials at both
populations passed with the GPU enabled and disabled. CPU-only operation
already met the tested rate.

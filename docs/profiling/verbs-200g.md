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
The three longer runs sent one reverse link-local echo request about
150 s into live traffic. The calibration lasted 20 s for those runs and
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
ladder use a 10 s calibration for all long runs. To match the table use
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

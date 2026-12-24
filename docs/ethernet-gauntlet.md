# Realtime benchmark procedure

Use Tier 2 whenever two dedicated Linux machines are available. Keep development measurements and reference results separate.

| Tier | Setup | What it measures |
| --- | --- | --- |
| 1 · Local virtual | [Replay and veth](profiling/README.md) | Development, profiling and regression checks within the local CPU budget |
| 1 · Local physical | [Home NICs and iperf3](benchmark-history.md) | End-to-end smoke tests up to 1 Gb/s |
| 2 · Reference | Independent pktgen sender and RustiFlow receiver connected NIC to NIC | Delivered wire load, capture losses and finalized packet counts |

## Tier 2 setup

Use an idle, isolated test cable and keep SSH on management interfaces. Identify the two test ports, confirm the negotiated speed and duplex on each with `ethtool`, and record driver, firmware, MTU, queue counts, RSS, offloads and CPU topology. The runner supports targets through 800 Gb/s and checks both link speeds. The SLICES pair used for the December 2026 trials negotiated 200 Gb/s.

Both hosts need Python 3, ethtool and noninteractive sudo. The runner expects mlx5-style physical counters, RX frame-size buckets and byte counts including FCS. Reserve pktgen exclusively on TX because its start and stop controls affect the network namespace. The receiver needs a release executable and matching eBPF objects. Use an existing benchmark directory at the same path on both hosts. Workstation commands below assume Bash and the repository root.

Set `SENDER` and `RECEIVER` to SSH destinations, `TX` and `RX` to test interfaces, and `WORKDIR` to the remote directory (absolute or relative to the login directory). Set `SENDER_LINK_LOCAL` to TX's link-local IPv6 address without a zone suffix. Omit `--prime` if IPv6 is unavailable.

```bash
cargo xtask ebpf-ipv4 --release
cargo xtask ebpf-ipv6 --release
cargo build --release --locked -p rustiflow
for host in "$SENDER" "$RECEIVER"; do
  scp scripts/ethernet/{benchmark,calibrate,gauntlet,metrics}.py "$host:$WORKDIR/"
done
scp target/release/rustiflow target/bpfel-unknown-none/release/rustiflow-ebpf-ipv{4,6} \
  "$RECEIVER:$WORKDIR/"
ssh "$SENDER" sudo -n modprobe pktgen

bench=(python3 -B scripts/ethernet/benchmark.py
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX"
  --workdir "$WORKDIR" --prime "$SENDER_LINK_LOCAL")
root="target/tier2-$(date -u +%Y%m%dT%H%M%SZ)"
"${bench[@]}" --rate 1 --repeat 1 --require-complete --out "$root/smoke"
"${bench[@]}" --rate 100 --out "$root/reference"
```

The smoke run and reference run use the same path. Choose a rate within both ports' limits. Use `--binary NAME` for another build already in the receiver directory. For isolated generator checks, add `--calibrate-only`. After the campaign, unload pktgen with `ssh "$SENDER" sudo -n modprobe -r pktgen` if you loaded it.

## Concurrent independent links

Use a single sender host and a single receiver host. Verify peer MACs and
management isolation first. Deploy matching scripts and rebuild the verbs
sender. Give each link its own TX, RX, sender link-local address (or `-`),
sender CPUs, receiver polling CPUs and receiver helper CPUs. Choose disjoint
sets within each host. Each receiver uses its own flow table and output,
so identical tuples remain independent.

```bash
python3 -B scripts/ethernet/parallel.py --sender "$SENDER" --receiver "$RECEIVER" \
  --workdir "$WORKDIR" --size 1518 --rate 100 --seconds 30 --calibration-seconds 5 \
  --verbs-flows 10000 --verbs-empw --verbs-striding 1048576x64 --require-complete \
  --lane "$TX0" "$RX0" "$PRIME0" 0,1 0,1 2 \
  --lane "$TX1" "$RX1" "$PRIME1" 3,4 3,4 5 --out report/benchmarks/pair
```

Rate is per link. The aggregate divides physical RX bytes including FCS
plus 20 byte-times per frame by the span from earliest sender start to
last completion. Inspect skew, overlap, `requested`, `generated`, `sent`,
`completed` and per-lane counters. Ordered completions retire whole batches.
They cannot establish Ethernet delivery. `complete` enforces the per-lane
export checks. `exact_stage_counts` additionally requires equal raw counts
at virtual and physical ports, capture and processing, so even background
frames can make it false. Neither proves packet identity. The receiver
times file and directory fsync separately after shutdown and hashes each
export. Preserve failed trials and investigate differences before qualifying.

For one-way IPv4 UDP, compare cold starts with `--warmup-udp`. This sends
four 64-byte frames (including FCS) at 25 ms spacing on each selected link
before priming, capture and counter snapshots. They use ports 10 and 9001
outside the test tuples. `warmup.json` records submissions only. Preserve
the cold results and report both conditions separately. An IPv6 reverse
ping alone may leave the IPv4 data path cold.

## Defaults and workload

Each of three repetitions starts with a five-second capture-off calibration. A passing calibration triggers another five-second trial with the same sender settings and full-feature ingress capture to CSV. `--prime` sends one reverse ping before each window. Both windows have independent load checks. Use `--seconds` for longer runs and `--repeat` for additional pairs.

On an isolated path that loses reverse forwarding state during a long
one-way trial, try `--seconds 300 --calibration-seconds 10 --refresh-prime-at 150`
with `--prime`. This repeats one link-local ping from RX to TX about 150 seconds
after launching the live sender command. Calibration keeps its initial ping
only. The controller records timing, status and ping output in
`N-capture/refresh.json`. A diverted reply can cause a ping timeout, so the
controller checks that one request was transmitted and that the command
finished before the sender returned. A failed or late refresh disqualifies
the trial. With `parallel.py`, give each lane a prime address. Each lane
records its own `refresh.json` relative to the sender barrier. Report this
option and any extra physical frames. All packet and wire checks still apply.
Use `--wire-samples` to see when reverse traffic crossed the physical
port and host vport. An unrelated transmission can refresh state too.

The sender selects up to 32 CPUs from its affinity set, one per available TX queue. Override with `--cpus 0,1,2,3`. Keep `--burst 1` for independently randomized packets. Larger bursts share a packet within a group, changing tuple locality and arrival spacing. Label them separately. At 512 B and 200 Gb/s, try `--size 512 --burst 4` if single-packet pacing cannot deliver the target.

To reduce Linux pktgen overhead while keeping single-packet pacing, try
`--pktgen-unshared --pktgen-no-timestamp`. Both controls are optional.
The first selects [unshared buffers](https://docs.kernel.org/networking/pktgen.html#disable-shared-skb)
with `flag !SHARED` and requires `--burst 1`. The second selects
`flag NO_TIMESTAMP` to skip the [pktgen payload timestamp](https://github.com/torvalds/linux/blob/v6.8/net/core/pktgen.c).
RustiFlow uses the receiver clock for feature timing. These options work
with either receiver and require the Linux pktgen sender. The controller
checks the flags in every worker report for both measurement windows.
A missing worker or flag mismatch disqualifies that load. Compare with
the default sender at the same target rate and report the settings used.

| `--size` | Ethernet frame bytes including FCS × packet share |
| --- | --- |
| caida-b (default) | 81 × 43%, 248 × 13%, 753 × 4%, 1247 × 8%, 1503 × 32% |
| caida-a | 85 × 28%, 255 × 8%, 741 × 4%, 1286 × 14%, 1490 × 46% |
| jumbo | 9018 × 100% (set MTU ≥9000 on both ports first) |
| mtu | 1518 × 100% |
| 512 | 512 × 100% |
| 364 | 364 × 100% |
| mix-364 | 100 × 50%, 250 × 20%, 500 × 10%, 622 × 10%, 1518 × 10% |
| 256 | 256 × 100% |
| min | 64 × 100% |

Tier 2 also accepts an integer from 64 to 9018 for `--size`. For example,
`--size 230 --rate 200` targets 100 Mpps including preamble and gap.
For lengths above 1518, both ports need MTU at least the requested frame
length minus 18 bytes. Stream profiles require at least 79 bytes to fit
Ethernet, IPv6, TCP, one data byte and FCS. Their TCP control frames can be
shorter. Deploy the same versions of `gauntlet.py`, `calibrate.py` and
`benchmark.py` on both hosts before using custom sizes.

At 200 Gb/s, `--size 364` targets 65.104 Mpps. This slightly exceeds the 65.020 Mpps needed at 800 Gb/s with 1518-byte frames. It exercises the packet rate only. The physical, PCIe and memory byte rates still reflect a 200 Gb/s link. Record burst size alongside packet rate.

Repeat with `--size mix-364` to exercise five distinct physical RX size
buckets at the same mean data-frame length. This synthetic mix makes
length statistics vary within a flow. With `mixed-sessions`, short TCP
control frames replace some data frames and raise the actual packet rate.
The benchmark adjusts its expected mean and histogram using their counts.

[CAIDA-derived mixes](profiling/README.md#variable-frame-sizes) approximate frame sizes only. Tier 2 generates IPv4 UDP from 198.18.0.1 port 9 to 198.19.0.1 with randomized destination ports in the 10000–65535 range. Each frame occupies 20 additional byte-times for preamble and gap. Keep the same traffic settings, direction, offloads and capture configuration across builds.

## Reproducing the 200 Gb/s ladder

From the repository root, print the reference commands for your workspaces.
Set `PRIME` to the sender's link-local IPv6 address on the test interface.

```bash
python3 scripts/ethernet/ladder.py reference --out results/reference \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --binary "$BINARY" --prime "$PRIME"
```

The script prints shell commands without opening a connection. It assumes
two Linux hosts with 16 physical cores, SMT siblings numbered 16–31 and
the receiver's two cache domains split at cores 8 and 24. Check CPU
placement before running the commands. Use matching scripts, a rebuilt
eMPW sender and a direct receiver with staged lookup. See the [direct
receiver](#optional-direct-receiver) and [sender](#multi-packet-transmit)
instructions below.

Run one pair at a time. Check both windows, discard counters, PAUSE and
session validation before moving on. `--require-complete` detects loss
in qualified trials. It does not enforce a zero-PAUSE criterion.

| Stage | What changes |
| --- | --- |
| `reference` | 300k mixed sessions with CSV queues of 4096, 12288, 12288 and 4096 |
| `rates`, `widerates` | 120–200 Gb/s at 300k or 600k |
| `tuples`, `extension` | 30k–300k UDP and mixed sessions, then 400k–600k mixed sessions |
| `frames` | Fixed 364, CAIDA A and B, MTU and continuous streams. The CAIDA mixes include data frames too small for tags. |
| `turnover`, `sessions` | One- and three-second active timeout controls or 1024 down to 64 packets per TCP session |
| `windows`, `options`, `visibility` | Advertised windows, TCP header variations or 5 ms file size probes |
| `retention` | Longer 100k mixed and 300k UDP controls |
| `sustain` | 60 seconds and two 300-second runs at each of 300k and 600k |
| `packet-rate` | Higher packet rates with fixed frames down to 172 bytes. Keep these separate from `mix-364`. |

For `sustain`, stop increasing the duration for a size that failed the
previous check. At more than 300k tuples the plan reserves 24,576 entries
per queue, doubles receive depth to 2,097,152 strides and uses 16,384 CSV
slots per encoder. The packet-rate screen also uses this deeper receive
queue. All long one-way runs include a timed reverse prime.

## Interpreting a trial

The workstation saves a manifest, TX reports, RX deltas and summary JSON in each baseline and capture directory. The receiver keeps the export and logs under the recorded `remote_dir`. Copy these off temporary hosts before expiration.

- `qualified` measures offered load. Require zero generator errors, packet rate, wire rate and mean size within 1% of target, and packet count differences within 0.1% per hop from the generator to physical TX to physical RX. The frame histogram must sum to the physical RX packet count. Each bucket must be within 0.5 percentage points of its expected share, including buckets with an expected share of zero. Several sizes can share a bucket.
- `host_gap` and `buffer_misses` describe receiver delivery. Compare with classifier matches, ring drops and submissions. Physical counters can include background traffic.
- `coverage` divides test packets in the final file by successful sends. For TC, `reconciled` checks matches against submissions plus drops and all exported packets against submissions. A reconciled trial can still lose packets. Totals alone cannot detect offsetting duplicates and omissions.
- `complete` additionally requires qualified load, reconciliation, zero reported RX buffer misses, ring drops, physical RX discards and priority buffer or congestion discards, and exactly as many finalized test packets as successful sends. Review physical counter differences separately for background traffic.
- `priority_discards` sums available mlx5 `rx_prioN_buf_discard` and
  `rx_prioN_cong_discard` counters. A port can drop packets before any
  receive queue runs out of buffers. Keep these counters separate from
  queue misses. Inspect `tx_pause_ctrl_phy` on RX as well. Pause can
  throttle the offered load even with healthy TX workers.
- Add `--wire-samples` for `wire-samples.json` and `wire-intervals.json`
  in each baseline and capture directory. Update the scripts on both
  machines together with the controller. During calibration a receiver
  helper reads only port statistics. It never starts RustiFlow. Both
  windows sample physical counters approximately once per second and
  divide differences by measured elapsed time between probe midpoints.
  When available, `priority_discards` reports buffer and congestion losses
  for that interval. Each counter is checked for resets before summing.
  `netdev_buffer_misses` measures kernel receive queue misses when available.
  With verbs ingress, each live interval also reports `port_buffer_misses` from
  the port-wide out-of-buffer counter. Compare those changes with CSV growth
  to locate stalls. The complete capture counter covers a wider interval.
  Each series starts at receiver readiness. The first and last intervals may
  include quiet time. Short-term counter refresh and probe overhead limit
  precision. The whole-window qualification still uses independent endpoint
  counters and the sender's measured duration. A counter decrease
  invalidates the run. For single-direction trials, `rx-counters.json`
  preserves both endpoint readings even on a decrease. The
  [Linux 6.8 mlx5 counter](https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/mellanox/mlx5/core/en_stats.h#L258)
  for `rx_out_of_buffer` is 32 bits. It can wrap during capture-off
  calibration. Checking intermediate samples can catch a decrease even
  when the final reading exceeds the initial one. An interval with at least
  2³² frames and a buffer counter is too wide to rule out a full wrap and
  fails validation. Compare physical and netdev packet deltas, keep the
  failed attempt and repeat in a fresh directory. The runner never assumes
  a decrease is a wrap or adds an inferred number of missing packets.
- By default each capture-off window lasts as long as its capture. At very
  high packet rates the kernel can miss billions of packets while RustiFlow
  is detached. Use `--calibration-seconds 20 --seconds 300 --wire-samples`
  to qualify the sender for 20 seconds before each five-minute capture.
  The runner records the actual requested duration in each window's
  `case.json` and rechecks the load over the entire live interval. Report
  both durations. A short calibration alone establishes performance only
  for that window. Calibration and pktgen accept 1–300 seconds. Live
  verbs TX accepts up to 3600 seconds. Above 300 seconds it enables
  wire samples and defaults to at most 10 seconds of calibration,
  reduced at high rates to stay below 2³² minimum frames.
- Add `--latency` to sample feature-update age every 1,021 packets per shard. The log2 histogram uses microseconds (bin 0 includes zero). `before_detach` includes the quiet interval between generator stop and capture shutdown. Check the histogram and maximum as well as `during_shutdown` to detect backlog.
- With `--verbs-queues N`, add `--age-bound` to cover every parsed packet.
  It enables `--latency` and reports `age_bounds` in `summary.json`.
  `upper_us` is the maximum of the [group bounds](profiling/verbs.md#feature-age-bounds).
  `packets_by_bound` is a log2 histogram weighted by packets. The runner
  checks coverage across all queues and rejects a bound below an observed
  sample. This measures completion of flow updates, excluding any later
  wait for flow expiry and CSV output.
- For direct verbs CSV, `--csv-visibility-ms 5` starts a receiver-side
  thread to sample file size through shutdown. Choose 1–1000 ms. Compare
  against a run without this extra work. Each `csv-visibility.json` sample
  contains the hardware clock in microseconds before and after the size
  query, then the size in bytes. Use the actual clock readings for bounds.
  Scheduling can make the interval longer than requested.
  Add `offset_us` to either reading for the time base of CSV timestamps.
  If a row's newline first fits in sample `j`, the preceding sample's
  first clock reading and sample `j`'s second reading bracket visibility.
  Subtract the final packet time for a TCP termination delay. Keep
  shutdown rows separate because they can remain active until detachment.
  File size measures visibility through the page cache. It gives no disk
  durability guarantee.
- To exercise live CSV writing, try `--seconds 30 --active-timeout 4`.
  RustiFlow expires an active flow once its age in whole seconds is greater
  than the threshold. Each packet belongs to one finalized record. The
  runner sums multiple records per tuple and reports `test_rows`,
  `active_rows` and `active_packets` for the generated traffic. The last
  two count only records with an active timeout. `csv_size_samples` pairs
  seconds since capture readiness with file size, including headers and
  incidental flows. `bytes_before_stop` is sampled just before Ctrl-C.
  The sender starts later than the receiver and ends before this final
  sample. Buffered writes can delay visible growth.
- Set `--csv-queue-capacity N` to change `RUSTIFLOW_TEXT_QUEUE_CAPACITY`
  on the receiver. The default is 256 pending records per encoder. For
  synchronized expiration, try room for one active set per queue and
  compare peak RSS, live file growth, update latency and misses. A deeper
  queue cannot correct a sustained deficit in writing throughput.
- Exit 2 flags an unqualified load. Exit 3 flags failed reconciliation. A failed baseline skips that repetition's capture. Keep all trials and report measured Gb/s, Mpps, loss and duration. Short trials establish neither sustained performance nor per-second pacing stability.
- Add `--require-complete` for a lossless acceptance test. If the load and
  reconciliation checks pass, exit 4 flags any capture with `complete=false`,
  including either direction of a duplex trial. The runner still finishes
  all repetitions. Exit 3 takes precedence over 2, and both take precedence
  over 4. The default allows reconciled losses for capacity sweeps.
  `--calibrate-only` skips capture and cannot use this check.

### Parquet readback

The Tier 2 controller defaults to `--export csv`. To test the CLI's default
Parquet writer, use `--export parquet`. This requires Python 3.11 or later
on the workstation and receiver, and DuckDB on the workstation only. For
example, run the following in the same shell as the setup commands.

```bash
uv run --no-project --with duckdb python -B scripts/ethernet/benchmark.py \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --prime "$SENDER_LINK_LOCAL" --rate 1 --repeat 1 \
  --export parquet --parquet-queue-capacity 4096 --out "$root/parquet"
```

Omit `--parquet-queue-capacity` to project each flow directly on the
table worker. A positive value enables one bounded projection task per
shard and the controller checks the requested capacity in the capture log.
Start with room for one expiration burst per shard. Budget space for
the records in those queues as well as the Parquet compression jobs.

After both traffic and capture have stopped, the controller downloads
`flows.parquet` into the capture directory for that direction. It verifies
the file size and SHA-256, records the 203-column schema fingerprint and
extracts only the columns needed by the CSV packet and session checks.
The full Parquet file remains on both the controller and receiver. Allow
additional local space for a temporary CSV of the selected columns.
The JSON keys `csv_packets` and `csv_size_samples` retain their existing
names for both formats. They refer to the packet total in the final export
and to live file size samples for the selected format.

## Optional direct receiver

Use [host verbs ingress](profiling/verbs.md) only on an isolated mlx5 test
port. It diverts traffic away from Linux. Deploy the feature-enabled binary,
then run the same controller with `--binary rf-multi --verbs-queues 16 --latency`
if the receiver executable is named `rf-multi`. The sender still uses pktgen.
Use `--reserve-per-queue N` to change initial table capacity without changing
the number of hardware queues.

For multi-packet reception add `--verbs-striding 1048576x64`. This sets the
receiver's `RUSTIFLOW_VERBS_STRIDING` and checks the requested queue count,
strides per queue and bytes per stride against the receiver log. A missing
or inconsistent layout invalidates the run. Review the
[memory requirements](profiling/verbs.md#multi-packet-receive-queues)
before increasing depth. Each frame still has its own completion. This
option works independently of the sender and `--verbs-empw`.
To compare burst tolerance, alternate the same receiver binary with
`--verbs-striding 1048576x64` and `--verbs-striding 2097152x64`. Keep
`--age-bound --wire-samples` enabled. Check the first interval with
misses, the maximum age, packets processed during shutdown and the
live file size across multiple waves of closing sessions.

To compare completion order with bounded hardware timestamp ordering, repeat
the trial with `--reorder-ns 1024`. This sets `RUSTIFLOW_VERBS_REORDER_NS` on
the direct receiver. The default is zero. With ordering enabled the controller
checks that every queue drained and records combined `late` and `forced`
counts in `summary.json`. Check [the window limits](profiling/verbs.md#closely-spaced-packets)
and compare feature age, TCP session counts and packet accounting.

Pollers normally take the first N allowed logical CPUs. Use `--rx-cpus`
with one distinct CPU per queue to compare cache domains, for example
`--verbs-queues 8 --rx-cpus 0,1,2,3,8,9,10,11`. The controller checks the
child's existing masks after startup and changes only its threads before
traffic begins. `--separate-aux` confines the other receiver threads to
the remaining CPUs. Record the SMT topology too. Logical CPUs on the same
core still share execution resources. On two groups of eight cores with
SMT siblings 16 IDs apart, the following choice leaves both threads of
cores 7 and 15 for other receiver work.

```bash
--verbs-queues 28 --separate-aux \
  --rx-cpus 0,1,2,3,4,5,6,8,9,10,11,12,13,14,16,17,18,19,20,21,22,24,25,26,27,28,29,30
```

On a fully occupied receiver, compare the default scheduler settings with
`--poll-nice -5`. The privileged controller applies and verifies the Linux
nice value on the polling threads before traffic starts. The setting lasts
only for those threads. The default leaves priorities unchanged. Increasing
poller priority can reduce preemption while a queue fills, but can also delay
the encoders and control process. Check live CSV growth, final counts and
the tail of the feature age distribution across repeats.

Use `--runtime-workers 2` to set the receiver's `TOKIO_WORKER_THREADS`.
This controls runtime scheduling independently of the polling queue count.
`--staged-lookup` sets `RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP=1` and
requires a Linux x86-64 build with `--features staged-flow-lookup` to take
effect. For an export stress test with 300000 tuples, try
`--verbs-queues 16 --reserve-per-queue 24576 --active-timeout 2
--csv-queue-capacity 24576 --separate-aux --runtime-workers 2 --staged-lookup`.
Keep enough space for roughly 1 GB of CSV per ten seconds at this turnover.

For this backend `host_gap` compares physical RX with completed raw receives.
`buffer_misses` comes from the verbs port, while `netdev_gap` and
`netdev_buffer_misses` describe the bypassed kernel path. No eBPF ring is
involved. Reconciliation requires the final CSV packet total to equal parsed
updates, which cannot exceed completed receives. Background traffic and
unsupported protocols can make the physical, completed and parsed counts
differ. A complete run also requires zero port misses and exact test totals.

### Cross-check packet semantics

After deploying the optional receiver with both eBPF objects, use the
workstation's standard release build as a pcap reference. This check needs
the same isolated ports and a fresh output directory.

```bash
python3 -B scripts/ethernet/verify_ingress.py \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --binary rf-multi --out "$root/semantics"
```

The check generates a 20-frame trace with IPv4 and IPv6 TCP, UDP and ICMP.
Each TCP exchange includes a handshake, repeated data and a reset. Both
directions of each IP conversation arrive on the same physical receiver.
It compares the schema, all six flow keys and stable values in TC and verbs
CSV exports against offline decoding. Absolute times, intervals and rates
depend on actual transmission timing and are excluded from this comparison.

## Optional randomized fixed-frame sender

If single-packet pktgen cannot sustain the target, run the supplied
libibverbs helper on an isolated mlx5 port. It needs the same development
headers as the direct receiver. Build on the sender in the benchmark
directory after copying `scripts/ethernet/verbs_tx.c` and
`scripts/ethernet/stream_packet.h` there.

```bash
cc -O3 -march=native -Wall -Wextra -Werror -pthread verbs_tx.c -libverbs -o verbs_tx
```

On the workstation add `--verbs-flows 55535 --size 364 --cpus "$(seq -s, 0 15)"`
to the usual benchmark invocation. TX and RX backends are independent.
Use 1–1000000 flows and a fixed frame profile. Leave `--burst 1`. The
sender posts 32 distinct packet selections per work request chain and
paces chains, so label these runs separately from pktgen and its
same-tuple bursts. Each worker uses a reproducible xorshift32 sequence
to choose a tuple with replacement. Payloads are zero-filled. UDP uses
IPv4's optional zero checksum.

Destination ports run from 10000 through 65534. The source IPv4 address
increments from 198.18.0.1 every 55535 tuples. Each run compares SHA-256
digests of ordered per-tuple packet counts from the sender and CSV, summing
multiple final records for a tuple. `complete` now requires `per_flow_match`
for these runs. This detects compensating losses across tuples, but cannot
detect an omission and a duplicate within the same tuple. Sender duration
starts at a common monotonic deadline and includes draining all outstanding
send completions. A completion error aborts the trial.

### Multi-packet transmit

On mlx5 devices with enhanced multi-packet send, try `--verbs-empw` with
`--verbs-flows N` when sender CPUs are scarce. Copy `scripts/ethernet/empw.h`
alongside the two sender files. Build a second binary in the same directory
on each transmitting host.

```bash
cc -O3 -march=native -Wall -Wextra -Werror -pthread -DRUSTIFLOW_EMPW \
  verbs_tx.c -libverbs -lmlx5 -o verbs_tx_empw
```

Both binaries select and pace 32 frames at a time. The default posts one
work request per frame. The enhanced sender posts two requests carrying
16 independent addresses and lengths each. It checks the device capability
before use and requires the provider's [raw work request interface](https://man7.org/linux/man-pages/man3/mlx5dv_wr_raw_wqe.3.html).
No TCP segmentation or payload merging is involved. Check `frames_per_wqe`
in `tx.json`. A sender mode mismatch fails load qualification. Compare both
modes using the same frame mix, flow count, CPU IDs and duration before
increasing the target rate.

### Two-way IP traffic on one ingress

The default `--verbs-profile udp` sends one-way datagrams. Use
`--verbs-profile tcp-pairs` for TCP or `--verbs-profile mixed-pairs` for
even-numbered UDP and odd-numbered TCP tuples, starting at zero. With
either paired profile, the generator chooses a tuple and an IP direction
for every packet. Ethernet frames always target the receiver MAC. This
tests whether opposite directions share one worker and one biflow.

Each TCP direction repeats one checksummed data segment with the ACK flag
set, sequence and ACK numbers of 1, and an 8192-byte advertised window.
This is a synthetic overlap workload. It does not simulate connection
setup, congestion control or application traffic. The manifest records
the selected profile. The digest covers both directional counts per
tuple after correcting for whichever packet arrived first. Each TCP row
must have one ACK per packet and one retransmission for every segment
after the first in each observed direction. UDP rows must have zero of
both. Review `tcp_packets`, `retransmissions` and `invalid_rows`. Any
invalid row disqualifies a complete capture.

### Variable lengths and advancing TCP sequences

Use the following options with the same sender and controller to exercise
both IP versions, two transport protocols and changing sizes in one run.

```bash
--verbs-flows 55535 --verbs-profile mixed-streams --size caida-b \
  --cpus "$(seq -s, 0 15)" --verbs-queues 16 --rate 200 --seconds 60 \
  --latency --wire-samples
```

In `mixed-streams`, groups of four consecutive tuples use IPv4 UDP, IPv4
TCP, IPv6 UDP and IPv6 TCP. IPv6 uses a distinct address pair per tuple,
with sources starting at `2001:db8:18::1` plus the zero-based tuple index,
and peer `2001:db8:19::1`. Both versions use the same test port convention.
Each worker owns a disjoint, nearly equal share of the tuples. Within
that share it chooses a tuple and direction at random, then draws a
frame size from the selected profile. Fixed sizes also work. The minimum
frame is 79 B to fit IPv6, TCP and one payload byte. Use at least one
tuple per TX worker.

The sender updates transport checksums and generates contiguous TCP
sequence numbers and acknowledgments from cumulative payload bytes in
each direction. By default these synthetic data streams have zero-filled
payloads. They omit connection setup, congestion control and application
logic. Both IP directions travel to a single receiver MAC. The CAIDA
profiles supply only a length distribution.

The controller compares ordered digests of packet counts and payload
bytes per tuple and direction. It checks lengths, ACK counts and the
absence of TCP retransmissions. Inspect `ipv6_packets`, `tcp_packets`,
`payload_bytes`, `payload_match`, `per_flow_match` and `invalid_rows`.
The tests in `scripts/ethernet/test_streams.py` decode generated headers
and check their checksums without a verbs device.

### TCP connection turnover

Use `--verbs-profile mixed-sessions` with the same options to exercise
connection creation, termination and CSV export during capture. UDP
continues uninterrupted. Each TCP tuple repeatedly sends 1024 packets
per connection, with a three-packet handshake, 1017 data packets in
random directions and a four-packet FIN exchange. The tuple is reused
immediately. Both directions are synthesized by a single TX worker.
There is no peer TCP stack, congestion control or TIME_WAIT delay.
The worker excludes its last 64 tuple selections, capped at half its
tuple count rounded down. This reduces the risk of sending a new
handshake in the same post as the previous connection's final ACK.
Use at least 128 tuples per worker for the full separation.

To stress turnover, add `--verbs-session-packets 128` or another power
of two from 32 to 4096. Rebuild the sender and copy the matching Python
scripts to both machines. The count includes the same seven control
packets per TCP connection. At fixed Gb/s, shorter sessions increase
both the packet rate and export demand. Report these as distinct workloads
and compare the controller's recorded length against `session_packets`
in `tx.json`. Omitting the option preserves the 1024-packet workload.

To isolate the cost of changing the advertised TCP window, use
`--verbs-windows` with `mixed-sessions`. Frame sizes, packet selection,
sequence numbers and the seven control packets stay the same. The sender
recalculates the TCP checksum. Compare the selected profile to
`windows` in `tx.json`.

| Profile | Window per TCP packet |
| --- | --- |
| `fixed` (default) | 8192 in both directions |
| `endpoint` | 8192 from the initiator and 20480 in reverse |
| `sliding` | Each endpoint's value plus `256 * ((index // 3) % 16)` bytes |
| `zero` | 8192 in both directions, with zero at packet indices 9, 22, 35 and every 13 packets thereafter |

Packet indices start at zero on each opening SYN and include both
directions. These profiles exercise feature updates independently of any
congestion control or peer response to an advertised zero window.

Use `--verbs-tcp-options` to vary the TCP header layout independently.
Rebuild the sender and use the matching controller on both machines.
For example, add `--verbs-tcp-options timestamp --verbs-windows fixed`
to a tagged `mixed-sessions` pair with `--size mix-364`. Check the
selected profile against `tcp_options` in `tx.json`.

| TCP option profile | TCP bytes on SYN or SYN-ACK / later | IPv4 control bytes on SYN / later | IPv6 control bytes on SYN / later |
| --- | ---: | ---: | ---: |
| `none` (default) | 20 / 20 | 64 / 64 | 78 / 78 |
| `mss` | 24 / 20 | 64 / 64 | 82 / 78 |
| `timestamp` | 40 / 32 | 78 / 70 | 98 / 90 |

Control sizes include Ethernet padding and FCS. The timestamp profile
includes MSS, SACK permitted and window scaling on SYNs. Each endpoint
advances a logical clock per transmission and echoes the previous peer
tick. These values exercise the parser independently of the timestamps
used to measure arrival. Data frames keep the sampled length, so TCP
timestamps displace 12 payload bytes. This requires frames of at least
91 bytes, or 98 when tagged. Both CAIDA profiles contain smaller frames.
The controller checks directional header totals, extrema and payload
accounting on the full CSV and projected Parquet rows.

The frame profile applies to data packets. The generator paces
actual wire bytes in batches of 32. The controller derives the expected
control proportion from each tuple's TX count, including incomplete
connections. It checks the resulting rate, mean size and histogram.
Use the default active timeout so that only TCP teardown and shutdown
split the test connections.

Review `tcp_handshakes`, `tcp_sessions`, `session_match`, `invalid_rows`
and `bytes_before_stop` alongside the directional packet and byte digests.
Every complete connection must have two SYNs, two FINs, a handshake,
normal termination and `four_way_fin`. The last connection on a tuple may
still be open at shutdown. Its flag counts must match its position in
the exchange. The active and idle durations must add up to the total
interarrival time for both closed and partial TCP connections. This
check catches an omitted final active period even if packet counts match.
Missing control packets may affect multiple later fields.

### Changing data in every packet

Rebuild the sender and update both hosts’ benchmark scripts. For fixed IPv4 UDP, add
`--verbs-tagged` with `--verbs-flows` and an exact size (64 bytes or larger).
The first eight bytes identify a TX worker and ordinal. The remainder
is zero. Compare per-flow payloads and packet counts after readback.
[Run the independent receiver](../scripts/ethernet/identity_expect.py)
to check checksums, tuple selection, gaps and duplicates on the wire.

For varying payloads use `--verbs-tagged` with `mixed-streams` or `mixed-sessions`.
Data frames must be at least 86 bytes including FCS. Short TCP controls
are unchanged. Both sender binaries support this option. For example,
use these options on a qualified 200 Gb/s link.

```bash
--verbs-flows 30000 --verbs-profile mixed-sessions --size mix-364 \
  --verbs-tagged --cpus "$(seq -s, 0 15)" --verbs-queues 28 \
  --rate 200 --seconds 60 --age-bound --wire-samples --require-complete
```

The first eight payload bytes contain a big-endian identifier. Bit 63
is set. Bits 62–44 hold the low 19 bits of the zero-based tuple ID,
bit 43 holds the direction and bit 42 holds the high tuple bit.
Bits 41–0 hold a zero-based packet number. The number
counts all packets of that tuple across both directions, including
control packets and previous connections. It restarts with each trial.
Each remaining eight-byte word is a deterministic function of the
identifier and its position. A short tail uses the leading bytes of
that word. The sender includes all bytes in the TCP or UDP checksum.

Rebuild both sender binaries with the matching `stream_packet.h`.
The sender rejects ordinal overflow and checks its buffer estimate
against 12 GiB and one third of available host and visible cgroup memory.
Include the memory of other processes when running several senders.
Provider resources and thread stacks are additional.

Check `tagged` in `tx.json`. The controller rejects an unexpected sender
mode. It checks counts and payload byte totals, leaving individual
identifier and checksum verification to an independent packet capture.
The bytes do not encode an application protocol.

### Simultaneous traffic in both directions

Install the same receiver, sender and scripts in the workdir on **both**
machines. Keep both data ports isolated. On hosts with 16 physical cores
numbered 0–15, try these additional options for 200 Gb/s per direction.

```bash
--duplex --rate 200 --seconds 60 --size mtu --verbs-flows 55535 \
  --verbs-queues 8 --cpus "$(seq -s, 8 15)" --latency
```

The first eight allowed CPUs poll RX. The explicit CPU list runs TX on
each host. Both generators finish initialization before a shared start
signal. The controller measures the time from the first release through
both completion acknowledgments, including SSH overhead. The aggregate
uses the sum of physical RX wire bytes over this interval. Subtracting
the interval from the sum of sender durations gives a conservative bound
on overlap, without comparing host clocks. After collecting the port
counters the controller signals both receivers to stop before waiting for
either export to finish. It allows each receiver at least 150 seconds
or twice the requested duration, whichever is longer, for finalization
and reading the flow file back.

Inspect `forward/` and `reverse/` under both baseline and capture. Both
directions must qualify independently and overlap by at least 95% of the
requested duration. Both must pass the delivery and per-tuple checks for
the aggregate to be complete. A simultaneous 200 Gb/s in each direction
exercises **two receivers**, each at 200 Gb/s.

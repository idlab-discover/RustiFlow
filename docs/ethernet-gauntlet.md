# Realtime benchmark procedure

Use [Tier 1](profiling/README.md) for local profiling and [home NIC checks](benchmark-history.md).
Reserve Tier 2 for dedicated physical hosts.

## Tier 2 setup

Keep management on separate interfaces. Verify peer MACs, negotiated speed
and duplex at **both** ends with `ip` and `ethtool`. Record firmware, driver,
MTU, PCIe width, pause settings, queues, RSS, offloads and CPU topology.
Use isolated links. Direct steering diverts traffic from Linux and pktgen
start/stop affects the whole network namespace. Reserve it exclusively.

Protect **both** hosts even with capture off. Linux can forward test frames
through its default gateway during calibration, steering misses and shutdown.
Before each window the controller rejects bridge/bond members, possible
default interfaces and unguarded forwarding. Inspect without sending traffic
with `python3 -B calibrate.py --check-isolation "$dev"` in each workdir.
The local gauntlet applies the same checks to both ports.
This read-only check cannot establish physical isolation or audit local
delivery, NAT, BPF or out-of-band forwarding.

Use a dedicated non-routing pair. On forwarding hosts reserve a free rule
priority after the standard local lookup and before any other lookup on
each test interface. For example, after checking `ip -4 rule` and `ip -6 rule`
and setting `dev` and `priority` on each host, run

```bash
sudo ip -4 rule add priority "$priority" iif "$dev" to 198.18.0.0/15 blackhole
sudo ip -6 rule add priority "$priority" iif "$dev" to 2001:db8::/32 blackhole
```

Also drop both synthetic prefixes at test-port ingress before local delivery.
Keep the health-check addresses distinct. Verify drop counters with low-rate
test frames and unchanged `IpForwDatagrams` and `Ip6OutForwDatagrams` via
`nstat -az`. Stop on drift. After all traffic ends, remove only the rules
you added using the same selectors with `del` in place of `add`.

From the repository root in Bash, set SSH aliases `SENDER`, `RECEIVER`,
test ports `TX`, `RX`, and an existing remote `WORKDIR` on each host.
Use Python 3.10+, noninteractive sudo, ethtool and mlx5-style physical counters
including FCS and size buckets. Set `SENDER_LINK_LOCAL` to TX’s link-local
IPv6 address without the zone, or omit `--prime` when unavailable.
Skip modprobe if pktgen is already loaded or using verbs TX.
Synchronize the benchmark worker and its three helper scripts on **both**
hosts after each update. An older receiver may omit full export validation.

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
root="report/benchmarks/tier2-$(date -u +%Y%m%dT%H%M%SZ)"
"${bench[@]}" --rate 1 --repeat 1 --require-complete --out "$root/smoke"
"${bench[@]}" --rate 100 --out "$root/reference"
```

Use a fresh result path. Remove pktgen with `sudo -n modprobe -r pktgen`
on TX only if you loaded it and no other user has attached. Keep failed
runs. Save the command, hashes of binaries and scripts, raw counters,
affinities, frame sizes, IP versions, tuple count, export and durations.
With explicit receiver placement, `summary.json` records `capture_pid`,
`polling_tids` in `polling_cpus` order and `auxiliary_tids` at readiness.
Sample during capture to identify threads created later. Placement and
wire observer timestamps use the receiver's monotonic clock. The observer
window includes setup and drain around the sender interval.

## Defaults and workload

`benchmark.py` runs three five-second pairs by default. A passing
capture-off calibration starts a full-feature CSV ingress capture.
Use `--calibrate-only` for generation, `--repeat` for pairs and `--seconds`
for length. Alternate builds, repeat 30–60 s comparisons, qualify promising
rates for at least five minutes and run longer endurance checks.

* Rates use Gb/s and Mpps. A `--size` of 64–9018 includes FCS. Add 20
  byte-times for preamble and gap. Check MTU for jumbo traffic. The
  [variable profiles](profiling/README.md#variable-frame-sizes) model size only.
* Default Linux pktgen sends IPv4 UDP to randomized destination ports.
  Select workers with `--cpus 0,1`. Label shared-tuple `--burst` runs
  separately from single-packet pacing. `--pktgen-unshared` requires burst
  1. `--pktgen-no-timestamp` skips the sender’s payload timestamp.
  Qualification checks each worker’s interface, queue, flags and burst.
  Worker windows must overlap. Rates span the earliest start to the last stop.
* `--prime` sends a reverse ping before each window. For one-way IPv4 UDP
  compare cold starts with `--warmup-udp`, four 64-byte frames on ports
  10 and 9001 at 25 ms spacing before capture and counters. Keep both
  conditions. The recorded warm-up count measures submissions.
* For paths with aging forwarding state, test `--seconds 300
  --calibration-seconds 10 --refresh-prime-at 150` with `--prime`.
  For endurance runs use `--refresh-prime-every 150` instead of a single pulse.
  Inspect `refresh.json` per link. The request must transmit during live
  load. A diverted reply can leave ping waiting. Record reverse traffic
  and any extra frames. Incidental transmissions can refresh state too.
* Calibration and pktgen accept 1–300 s. Live verbs TX accepts 1–3600 s.
  Calibration defaults to the live duration up to 300 s. Longer trials
  enable wire intervals and default to at most 10 s of calibration,
  reduced at high rates to stay below 2³² minimum frames. Always report
  both durations. The controller checks the offered load in each.

## Optional direct receiver

Use [verbs ingress](profiling/verbs.md) only on isolated mlx5 ports.
Deploy a matching `--features verbs-ingress` build and pass `--binary NAME
--verbs-queues N`. Sender and receiver backends are independent.

* Give `--rx-cpus` one allowed CPU per queue. `--separate-aux` uses the
  remaining CPUs for helpers. Check SMT siblings, cache domains, and
  `--runtime-workers`. `--poll-nice` changes only polling thread priorities.
* Check registered memory before `--verbs-striding 1048576x64`.
  `--reserve-per-queue` sizes initial flow tables. `--staged-lookup`
  needs the corresponding build feature. Use `--reorder-ns` to test
  timestamp ordering. Report late, forced and remaining events.

### Cross-check packet semantics

With both eBPF objects deployed, compare six flows in a 20-frame trace
across pcap, TC and verbs. The check covers IPv4/IPv6 TCP, UDP and ICMP,
a handshake, repeated data and a reset. All 203 fields must match the
fixture. Offline times are exact. Live timing must be consistent with
the observed endpoints, packet order and inter-arrival statistics.
This cannot verify absolute clock accuracy or uniquely recover every gap.

```bash
python3 -B scripts/ethernet/verify_ingress.py \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --binary "$BINARY" --out "$root/semantics"
```

## Optional randomized fixed-frame sender

Copy `scripts/ethernet/{verbs_tx.c,stream_packet.h,empw.h}` to each TX
workdir. Install libibverbs development headers. Build there.

```bash
cc -O3 -march=native -Wall -Wextra -Werror -pthread verbs_tx.c -libverbs -o verbs_tx
cc -O3 -march=native -Wall -Wextra -Werror -pthread -DRUSTIFLOW_EMPW \
  verbs_tx.c -libverbs -lmlx5 -o verbs_tx_empw
```

Add `--verbs-flows 10000 --size 1518`. Leave burst 1. Up to 32 workers
select 1–1,000,000 tuples with seeded xorshift32. IPv4 starts at 198.18.0.1
port 9 to 198.19.0.1. Ports 10000–65534 cycle before incrementing the
source address. Default UDP uses a zero checksum. Budget sender buffers
per process below 12 GiB and one third of available host and visible
cgroup memory. Allow extra space for threads and provider resources.

For untagged UDP, `--verbs-seed 1234` changes the per-worker sequences.
`--verbs-hot-percent 80` directs about 80% to the first tuple and spreads
the rest uniformly over the others. Rebuild both senders and copy the
matching `calibrate.py`. Check the reported settings and tuple counts.

### Multi-packet transmit

Both modes pace chains of 32 independently selected frames. Ordinary verbs
posts one WQE per frame. `--verbs-empw` posts two enhanced mlx5 requests
with 16 frames each. Check `frames_per_wqe` and compare matched CPU sets.

### Two-way IP traffic on one ingress

`--verbs-profile tcp-pairs` or `mixed-pairs` reverses IP endpoints while
keeping the peer MAC. Mixed pairs use TCP for odd tuples. TCP sends
repeated ACK data, exercising synthetic retransmissions in each direction.

### Variable lengths and advancing TCP sequences

`mixed-streams` cycles IPv4 UDP, IPv4 TCP, IPv6 UDP and IPv6 TCP by tuple.
Each TX worker owns a disjoint range. Use at least one tuple per CPU.
Try `--size caida-b` or `mix-364`. Check directional counts, advancing
sequences, checksums and payload totals.

### TCP connection turnover

`mixed-sessions` adds three handshake and four FIN-exchange packets per
completed TCP session. `--verbs-session-packets` defaults to 1024 and takes
powers of two from 32 to 4096. Compare terminated sessions, handshakes
and incomplete tails. Use the default active timeout. Vary
`--verbs-windows fixed|endpoint|sliding|zero` and
`--verbs-tcp-options none|mss|timestamp`. Stream data requires 79 bytes
or 86 tagged. TCP timestamps raise these minima to 91 and 98. Include
shorter control frames when checking mean length and pacing.

### Changing data in every packet

Rebuild both senders and update the worker scripts before `--verbs-tagged`.
Fixed UDP (64 bytes or larger) tags each packet with its TX worker and
ordinal, followed by zeros. Streams use tuple, direction and ordinal
with deterministic payloads. Control packets have no tag. All tagged data
is checksummed. Compare per-flow payloads and counts after readback.
[Run the independent receiver](../scripts/ethernet/identity_expect.py)
to detect missing or extra identities, duplicates and reordering.

## Concurrent independent links

Repeat `--lane` with TX, RX, sender link-local IPv6 (or `-`), TX CPUs,
pollers and helpers. Use disjoint sets per host. Rate is per link.

```bash
python3 -B scripts/ethernet/parallel.py --sender "$SENDER" --receiver "$RECEIVER" \
  --workdir "$WORKDIR" --size 1518 --rate 100 --seconds 30 --calibration-seconds 5 \
  --verbs-flows 10000 --verbs-empw --verbs-striding 1048576x64 --require-complete \
  --lane "$TX0" "$RX0" "$PRIME0" 0,1 0,1 2 \
  --lane "$TX1" "$RX1" "$PRIME1" 3,4 3,4 5 --out report/benchmarks/pair
```

Two processes keep overlapping tuples separate. Physical RX wire bytes
use the span from earliest sender start through last completion on a
common monotonic clock. Require at least 95% overlap. Check skew, both
lanes and `exact_stage_counts` individually. The controller syncs exports
and directories after shutdown and records file hashes.

### Simultaneous traffic in both directions

Install matching senders and receivers on both hosts. Add `--duplex
--cpus 8,9,10,11 --verbs-flows 10000 --size 1518 --verbs-queues 8` with
disjoint workers on each host. Check `forward/` and `reverse/`. Controller
elapsed time includes SSH overhead. Require 95% overlap and qualify each
direction. This measures two receivers.

## Interpreting a trial

| Field | Check |
| --- | --- |
| `qualified` | Zero generator errors and no delivery shortfalls. Rate, Mpps and mean size within 1%. Counts within 0.1% per physical hop. RX size buckets sum to total and each is within 0.5 percentage points. |
| `delivery_shortfalls` | Deficits below successful sends in available physical and unicast vport counters. Fixed-size tests also require enough octets and target RX size-bin packets. |
| `reconciled` | TC matches equal submissions plus ring drops. Exported packets equal submissions. Direct verbs bypasses the ring. Exports must equal parsed updates and cannot exceed completed receives. |
| `tx_complete` | Verbs only. Demand matches the requested pacing unit. Ordered batch completions, per-worker CPU and packet counts, elapsed time and drain accounting agree. Required for qualification. |
| `coverage` | Finalized test packets divided by successful sends. Review requested, generated, submitted and completed work separately. Ordered completions retire batches. |
| `complete` | Qualified, reconciled, exact test total, no reported buffer misses, ring drops, physical or priority discards. TC requires single-segment events. Verbs TX also checks per-tuple digests and applicable session and length checks. |

TC reports `grouped_skbs` and `extra_segments` across matched events,
including ring drops. A three-segment event adds one group and two extra
segments. Grouping prevents per-packet verification even with matching
payload totals. Missing counters also fail `single_segment_events`.
Use matching receiver scripts, RustiFlow and TC objects.

Read physical, vport, capture, parser and export counts in order. Separate
background traffic. Direct verbs uses the port miss counter. Kernel netdev
counters describe the bypassed path. Report PAUSE and PCIe stalls even
when counts agree. Aggregate counts cannot establish identity.

`test_rows` excludes unrelated flows. Multiple timed expirations are valid.
A second shutdown for the same tuple across any rotation in one domain
increments `duplicate_shutdown_rows` and disqualifies the trial. A forward-only
UDP row with backward packets or a row with no packets fails the direction
check. Keep receiver and controller scripts at the same revision.

* `--wire-samples` records roughly one-second snapshots, including reverse
  traffic. Inspect actual intervals. Reject decreases or ambiguous 32-bit
  miss deltas. Keep evidence of resets and retry in a fresh directory.
* `--latency` samples feature age every 1021 packets per shard in log₂
  microsecond buckets. Check maximum, shutdown work and `--age-bound`
  for direct verbs.
* Test active output with `--active-timeout 4 --seconds 30`. A strict
  whole-second comparison first expires at 5 s. Inspect active rows,
  pre-stop bytes, peak memory and drain time. `--csv-queue-capacity`
  bounds pending rows per encoder. For direct CSV use `--csv-visibility-ms 5`
  to bracket newline visibility between successive hardware-clock size
  samples. Account for `offset_us`. Page-cache visibility precedes durability.
* Exit 2 flags unqualified load and 3 failed reconciliation.
  `--require-complete` also fails incomplete trials (4). Inspect every
  result when several fail. A failed calibration skips live capture.

### Rotation and readback

For either format `--rotate-mib 256` enables [numbered files](configuration.md#file-rotation).
Allow space on both hosts. After capture, the controller archives each lane's
complete series in its trial directory and runs packet checks across members.
Use matching scripts and binaries. Omit `--csv-visibility-ms` and
`--calibrate-only` for rotation.

For rotated files `export_members` lists each name, byte count and SHA-256
in numeric order. `export_sha256` hashes this list as compact JSON with
sorted keys. For a single unrotated file the hash covers its bytes.
Live size samples include the open member. Reject missing or unfinished
files, changed schemas, failed transfers and nonzero exits.

Every member must match the pinned 203-column header in order.
`export_schema_sha256` hashes the comma-joined names without a newline.
`export_rows` counts all rows, including repeated expirations.
CSV readback checks complete lines, width, UTC timestamps, signed integers,
finite doubles and nonempty fields. Single-file CSV runs this check on RX
during finalization. Rotated CSV runs it on the controller after transfer.

Install DuckDB on the controller and add `--export parquet`. Allow space
for both copies and a temporary CSV projection. After verifying the file
hashes the controller checks each member's types and decodes every column
with a 512 MB DuckDB buffer budget. It then projects the packet/session
fields and checks that the row count agrees. Require zero `direction_errors`
for forward and backward counts to reconcile with each row total.
Decoding alone cannot prove feature values or packet identity.
`csv_packets` and `csv_size_samples` apply to either format.
`--parquet-queue-capacity` enables bounded per-shard projection tasks.
Without it workers project inline. Measure compression and close time.

## Reproducing the 200 Gb/s ladder

Print commands locally. Verify the assumed 16 physical cores, SMT IDs
16–31 and cache split before running them. Use matching eMPW, striding
and staged lookup builds. Run one pair at a time.

```bash
python3 scripts/ethernet/ladder.py reference --out report/benchmarks/reference \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --binary "$BINARY" --prime "$SENDER_LINK_LOCAL"
```

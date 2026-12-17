# RustiFlow profiling

Scripts and workloads for measuring RustiFlow's CPU, allocation, and live
capture costs. [Experiments](experiments.md) summarizes the ten 2026-11
optimization experiments and their opt-in switches. Dated results are in the
[engineering notes](../engineering-notes.md). The [full-feature throughput
report](throughput.md) includes measured rates, overload cases and replay
and storage data for the December 2026 runs.

## Hardware inventory and capture accounting

Run `python3 docs/profiling/nic_inventory.py INTERFACE` in the capture
namespace to record the NIC, negotiated link, RX queues and RSS fields.
The [capture accounting report](overnight-capture-accounting.md#reproduction-and-diagnostic-use)
includes the commands to compare NIC, TC, userspace and Parquet counters
over one interval. Use an independent sequence-checked frame source when
testing packet completeness. GRO can combine multiple wire packets into a
single event before TC sees them.

For a 200 GbE physical trial, generate the per-direction worksheet with
`python3 docs/profiling/physical_matrix.py > target/physical-200gbe.csv`
after creating `target/`. Record actual offered and delivered rates, sequence
gaps, drops and packet totals in the closed file. Each full-duplex pair of
rows represents a single simultaneous trial. Repetition zero is the warmup.

For a higher-rate lab comparison, choose the offered rates and build
labels explicitly. This only writes a worksheet. Run trials up to the
negotiated speed of the isolated link.

```bash
python3 docs/profiling/physical_matrix.py --rates 100 200 400 800 \
  --arms base candidate > target/physical-800gbe.csv
```

The sheet includes FCS, preamble and interframe gap in the offered wire
rate. At 800 Gbit/s, 1,518-byte frames including FCS require 65.02 million
packets per second per direction. For 9,018-byte frames the target is
11.06 million. Keep physical wire rates separate from the veth byte counts
and userspace event rates below.

## Isolated veth throughput

On Linux with Docker, a C compiler, Python and DuckDB, run from the repo root.
The example uses a 16-core Ryzen with SMT siblings numbered 16–31. Adjust
the CPU sets for your machine. Sender threads start at CPU 0.

```bash
cargo xtask ebpf-ipv4
cargo xtask ebpf-ipv6
cargo build --release -p rustiflow
uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
  --senders 12 --capture-cpus 12-15,28-31 --frame-bytes 9014 --mixed --passes 15000 \
  target/jumbo.parquet
```

The runner creates a private veth pair inside a disposable `archlinux:base`
container with no external network. It grants the container NET_ADMIN, BPF
and PERFMON and loads the TC classifiers on the capture peer. Use trusted
binaries and objects. Override the defaults with `--binary` and `--objects`
for paired trials. Choose a new output path per run.

By default the sender pins one thread on each CPU starting at zero.
`--sender-cpus` accepts a `taskset -c` list. The sender takes the first
`--senders` available CPUs in numerical order, up to 64. Use `lscpu -e`
to keep the two hardware threads of each core on the same side of the
test. For instance, on a host with 16 cores and SMT siblings 16 CPUs
apart, the following sends 300 million frames without cloning.

```bash
uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
  --senders 26 --sender-cpus 0-12,16-28 --capture-cpus 13-15,29-31 \
  --frame-bytes 1514 --mixed --passes 15000 target/standard.parquet
```

Each pass sends one packet in each direction of 10,000 synthetic flows, half
IPv4 and half IPv6. Both directions enter through TC ingress by default.
Add `--both-hooks` to send reverse packets through the capture interface's
egress hook. Use `--flows 100000` for a larger table or `--flows 300000`
for the maximum. The sender stores the first 74 bytes of each frame
(or the whole frame if shorter) and gathers the rest
from a shared zero-filled buffer. Every frame crosses the veth at its requested
length. Try 1514 for a standard MTU. Traffic defaults to UDP. Add
`--mixed` to use equal amounts of TCP and UDP within each family (minimum
75 bytes). TCP begins midstream with PSH and ACK set, initial sequence 1
and no handshake or teardown. The sender advances sequence and acknowledgment
numbers and updates the checksum each pass. This work counts toward elapsed time.

For asymmetric traffic, replace `--mixed` with `--ack-replies`. Forward
frames use `--frame-bytes`. All replies are 74 bytes, with UDP data or a
pure TCP ACK. IPv4 ACKs carry 20 bytes of Ethernet padding, which count
towards veth throughput but are excluded from IP and payload totals.
At 1,514 bytes forward the mean frame size is 794 bytes. The two hooks
can be drained in either order, so the trial checks for one TCP direction
without payload regardless of which direction RustiFlow saw first.

The runner requests eight flow workers by default. Change this with
`--workers`, subject to the logical CPU count available to the capture
process. It checks veth frames and bytes separately
for RX and TX, TC counters by hook and family, schema width, distinct flows,
direction counts, IP and payload bytes, protocol totals, ACK and PSH counts, advertised
windows and zero retransmissions.
These checks cannot detect a lost packet replaced by a duplicate in the same
direction. Timing starts at sender release and ends at sender completion or
after capture shutdown and writer close. Both rates count veth RX bytes (RX
plus TX with `--both-hooks`), excluding FCS, preamble and interframe gap.
Traffic generation shares the host with capture. These trials cannot
validate a physical NIC.

The CPU figure uses the difference in the capture process's user and system
ticks in `/proc/PID/stat` around the sender command. It includes all capture
threads and excludes the final drain, the sender and kernel work charged to
other tasks. Use longer trials to reduce tick rounding and startup effects.

Paced runs also sample the capture process's resident memory about once
per second during traffic. The first, peak and last values come from
`VmRSS` and `RssAnon` in `/proc/PID/status`. Both are approximate and can
miss short spikes. Anonymous memory includes the flow tables and queues.
Total resident memory includes mapped pages and can count the event rings
twice because the consumer maps the ring data twice for wraparound.
Neither figure includes all kernel allocations.

To try smaller rings, prefix the runner with
`RUSTIFLOW_EXPERIMENT_RING_BYTES=8388608,8388608,268435456`. With eight
rings per family this requests 8 MiB per map, 128 MiB of ring data on
ingress or 256 MiB with both hooks. Check drops and latency under bursts
before reducing the buffer budget.

The runner forwards `RUSTIFLOW_REALTIME_SHARD_BATCH_SIZE` from the host.
For example, prefix the command with `RUSTIFLOW_REALTIME_SHARD_BATCH_SIZE=2048`
to try larger batches. At 88 bytes per packet and the default 512 queue
slots, a full shard queue can then hold 88 MiB of packet data. Allow
additional memory for source queues, spare buffers and active flows.

For the x86-64 staged lookup trial, add `--features staged-flow-lookup`
when building RustiFlow and prefix the runner with
`RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP=1`. The runner passes the switch
to the capture process. Leave it unset for the control run.

To try grouping workers by event ring, prefix the runner or a live capture
with `RUSTIFLOW_EXPERIMENT_SHARD_BY_RING=1`. Both hooks must use classifiers
with the same symmetric queue selection. With eight workers each ring has
one destination. With twelve workers each ring splits its flows between
two workers, with [weights that balance the workers across rings](experiments.md#grouping-workers-by-event-ring).
This can reduce the cost of sending small batches, at the
expense of fewer workers sharing the load of a busy ring. The default
distributes flows across all workers. Offline files and replay are unchanged.

### Paced veth traffic

Use `--pace-gbps 100` for a 100 Gbit/s target summed across the veth RX
and TX counters. Each worker paces batches against a monotonic clock using
the frame bytes it sent, including fanout. The sender can fall short of
the target. Check the actual delivery rate and the range of rates over
complete sampling intervals, about one second each. Individual batches
can burst. With no pacing option the sender runs flat out.

```bash
RUSTIFLOW_REALTIME_STATS=latency \
  uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
    --senders 28 --sender-cpus 0-13,16-29 --capture-cpus 14-15,30-31 \
    --frame-bytes 1514 --mixed --passes 15000 --pace-gbps 100 target/paced.parquet
```

### Sending standard frames with XDP

`--xdp-sender` uses Linux's BPF test runner with live frames to reduce
sender overhead. It requires a kernel with `BPF_F_TEST_XDP_LIVE_FRAMES`,
native XDP on veth, Clang with a BPF backend, Linux headers and libbpf
development files. The container also needs libbpf. The example uses
12 physical cores with SMT for generation and four for RustiFlow.

```bash
RUSTIFLOW_REALTIME_STATS=latency \
  uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
    --xdp-sender --mixed --flows 10080 --passes 30000 --frame-bytes 1514 \
    --senders 24 --sender-cpus 0-11,16-27 --capture-cpus 12-15,28-31 \
    --pace-gbps 210 target/xdp-sender.parquet
```

Each sender CPU cycles through both directions of its own flows. An XDP
program fills the headers, advances TCP sequence and acknowledgment
numbers, and redirects each frame to `send0`. The peer `cap0` runs a
pass-through XDP program followed by the usual RustiFlow TC classifiers.
The runner checks each CPU's pass count and the sender's TX counters in
addition to the capture and export checks. Frames have zero-filled
payloads. All traffic stays inside the disposable network namespace.

Use 75–2,048 bytes, at least four flows per sender and ingress capture
only. This mode is incompatible with `--single-udp`, `--ack-replies`,
`--both-hooks` and fanout. With the [experimental objects](experiments.md#building-the-experimental-ebpf-objects)
in `--objects`, the runner also accepts `RUSTIFLOW_EXPERIMENT_INGRESS=single-tc`
or `xdp-driver`. In the latter case RustiFlow supplies the native XDP
program itself. Generic XDP cannot run alongside this native program.

To test flow locality, compare the same command with and without
`--flow-burst 2`. By default each sender walks all its forward frames,
then all its reverse frames. A burst of two sends a forward frame and its
reply together before moving on. Values of 4, 8 and 16 send more consecutive
pairs. The frame sequence within each flow is unchanged. Senders can still
interleave, and arrival times and queue pressure will differ.

This option works with both fixed sizes and `--size-stats` on the XDP
sender. The burst size must divide twice the pass count. A burst of 16
defaults to 504 passes. Specify the same `--passes` in both runs and report
the burst size alongside the throughput. Reusing the same flow state while
it is in cache can substantially lower CPU cost.

### Variable frame sizes

Pass one or more local CAIDA size histograms to the XDP sender. For example,
use the two [April 2026 directions](../backbone-packet-size-research.md).
This workload exercises varying header lengths, windows, pure ACKs, TCP
data, UDP and ICMP in the same capture.

```bash
RUSTIFLOW_REALTIME_STATS=latency \
  uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
    --xdp-sender --size-stats target/packet-size-research/april2026-a.stats \
    --size-stats target/packet-size-research/april2026-b.stats \
    --flows 100000 --passes 704 --pace-gbps 80 --workers 12 \
    --senders 14 --sender-cpus 0-6,16-22 --capture-cpus 7-15,23-31 \
    target/variable.parquet
```

The generator combines native IPv4 and IPv6 transport counts by size.
With seed 58291, it samples a family and protocol per flow by packet
frequency, then draws 16 sizes for that pair, alternating directions.
The eight-pass cycle repeats with advancing TCP sequence and acknowledgment
numbers. Use a multiple of eight passes (default 504). The map stores 1,536
bytes of seeds per key, in addition to the capture buffers and flow state.

Histogram sizes are treated as Ethernet bytes, capped at 2,048 and raised
to fit the headers and a 60-byte minimum. Small TCP frames with at most
12 bytes left use padding and a pure ACK. Payloads are zero-filled. Every
key gets the same packet count. The sizes are synthetic draws, with no
trace timing, connection churn or observed flow popularity. Pacing uses
the mean frame size across the cycle. Check actual delivery, drops, latency
and shutdown backlog even when the average rate meets the target. The
runner also checks the family, protocol, length, flag and window totals
against the generated seeds.

### Exporting while capture is running

Short trials can leave all the Parquet writes until shutdown. To include
the cost of closing and reopening flows, use `--active-timeout`. This also
requests a sweep every second. RustiFlow checks whole elapsed seconds with
a strict greater-than comparison, so a timeout of two seconds expires a
flow at three seconds. Add `--early-export 1` for cumulative snapshots.

```bash
RUSTIFLOW_REALTIME_STATS=latency \
  uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
    --xdp-sender --mixed --flows 100000 --passes 512 --frame-bytes 1514 \
    --senders 16 --sender-cpus 0-7,16-23 --capture-cpus 8-15,24-31 --workers 12 \
    --pace-gbps 110 --active-timeout 2 --early-export 1 target/continuous.parquet
```

Check the printed row counts for `Active Timeout` and, with snapshots,
`None`. Increase the pass count if the sender finishes before those
boundaries. For packet accounting the runner excludes snapshots and adds
the closed rows for each bidirectional key, correcting for changes in
which endpoint sent the first packet. The resulting Parquet file retains
all the original rows. This mode requires bidirectional traffic.

### Live feature update latency

Set `RUSTIFLOW_REALTIME_STATS=latency` for the veth runner or a live capture
with info logging. The final `Realtime feature updates` line reports
packets processed before the shutdown handler started detaching the
classifiers and the remainder completed during shutdown. The first count
is a snapshot across workers. Packets still arriving during detach can
contribute to the remainder. For a finite test, stop the sender first.

Each worker samples every 1,021st event at the end of the batch that
updated its flow table. This includes ring, queue and processing time
since the eBPF timestamp. A flow can still be active and have no exported
row at this point. Check writer close and the exported counts separately.
`age_us_log2` bucket zero covers 0–1 µs. Bucket *n* starts at 2ⁿ µs, with
bucket 31 also including larger values. `max_age_us` is the maximum across
the samples. A short capture may have no samples. Use the same settings
for both builds when comparing timing. `RUSTIFLOW_REALTIME_STATS=1` also
records more expensive per-event source statistics.

### Generating more distinct flows per send

When the sender limits the veth rate, try `--fanout 32`. This requires
Clang with a BPF backend, Linux headers and libbpf development files on the
host, plus libbpf in the container. For example, on a 16-core host with
SMT siblings 16 CPUs apart, the following sends 860,160,000 veth frames.

```bash
uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
  --senders 14 --capture-cpus 14-15,30-31 --flows 14336 --fanout 32 \
  --frame-bytes 9014 --mixed --passes 30000 target/fanout.parquet
```

`--flows` still counts the final bidirectional flows. Divide it by
`--fanout` (1–128) to get the number of seed flows, which must be a
multiple of four and at least twice the sender count. The sender emits
one frame per seed and direction per pass. A generator on a separate
dummy interface changes the port pair for each copy before it enters the
veth. Moving the two ports by opposite amounts keeps the TCP or UDP
checksum valid. Every resulting flow sees the original sequence of
segments once, including with `--both-hooks`. No capture code changes.

Count the RX/TX frames at the capture interface. Clones can share the
same payload storage and arrive in groups. They reduce sender copy cost
and do not exercise NIC DMA, RSS, or the memory bandwidth of receiving
independently allocated packets. Report fanout, packet rate, frame size
and flow count with the result. Use the default fanout of one as a control.

### One long UDP flow

`--single-udp` sends 200,000 copies of one IPv4 datagram per pass through
ingress. Every copy is sent individually. The runner expects one row and
one uninterrupted forward bulk. It checks the packet counts, IP and
payload bytes, and bulk totals. At 1,514 bytes per frame, 16 passes are
enough to expose a 32-bit bulk-byte counter. Use 21,475 passes to cross
the packet counter boundary as well.

```bash
uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
  --single-udp --passes 16 --frame-bytes 1514 target/one-bulk.parquet
uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
  --single-udp --passes 21475 --frame-bytes 1514 target/long-flow.parquet
```

The longer test sends 4,295,000,000 frames. Keep it below the one-hour
active timeout and avoid pauses over one second, which would split the
bulk. All packets go to one ring and one shard, so this measures counter
integrity under sustained load, independently of multi-flow scaling.

## Optional profile-guided release build

On Linux, use the matching `llvm-tools-preview` component of the project
Rust toolchain. The script runs both Cargo builds under `target/pgo/`,
leaving `target/release/` alone. Compare the finished `target/pgo/rustiflow`
against a normal release on the same cores and with the same Cargo features.

```bash
bash docs/profiling/pgo.sh
target/pgo/rustiflow -f rustiflow --threads 12 --export-path target/pgo-run.parquet \
  replay-bench --flows 30000 --packets 20000000
```

This instruments the CLI with the workspace's normal fat LTO build, runs
five full-feature replay workloads across IPv4, IPv6 and three flow counts,
then trains on the generated two-million-packet UDP capture. To replace the
generated capture, supply one or more local training pcaps as arguments.
For example, to train with the staged lookup experiment enabled, run

```bash
RUSTIFLOW_PGO_FEATURES=staged-flow-lookup RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP=1 \
  bash docs/profiling/pgo.sh path/to/train.pcap
```

Set the same runtime switch when using that binary. The script runs
without root and does not train the kernel classifiers. Gains depend on
traffic mix and working set size. Reserve different captures for testing
and check live performance separately with `--binary target/pgo/rustiflow`
in the veth runner.

## Large offline files

On filesystems with transparent compression, the default zero-filled payloads
can make the storage workload much smaller than the file size. Use a fixed
seed to give each direction of each flow a repeatable random UDP payload.
Later passes reuse the same frames. This preserves timestamps, lengths,
flow counts and valid checksums. The example creates a 6.08 GB file.

```bash
python docs/profiling/generate_pcap.py target/storage.pcap --packets 20000000 --payload-seed 58291
taskset -c 0-5 target/release/rustiflow -f rustiflow --threads 5 \
  --export-path target/storage.parquet pcap target/storage.pcap
```

For cold runs, sync the file and request `POSIX_FADV_DONTNEED` on that file
before timing each process. For warm runs, read the whole file first. Check
the child's block input count in both cases. A preload can still leave
parts of a large file on disk. Include parser and writer shutdown in the
elapsed time.

## Baseline workflow

Run from the repository root. Pin timings to one set of physical cores (on nuccore, CPUs 0–5 are its six P-cores). Use the same Rust toolchains, packet counts, flow counts, worker counts, and output destination for before/after comparisons. The scripts are Bash and take an output directory and a pcap path.

```bash
cargo xtask ebpf-ipv4 --release
cargo xtask ebpf-ipv6 --release
cargo build --locked --profile profiling -p rustiflow

mkdir -p target/profile-baseline
python docs/profiling/generate_pcap.py target/profile-baseline/mixed.pcap
sha256sum target/profile-baseline/mixed.pcap

bash docs/profiling/userspace.sh target/profile-baseline/userspace target/profile-baseline/mixed.pcap
sudo bash docs/profiling/realtime.sh target/profile-baseline/realtime target/profile-baseline/mixed.pcap
bash docs/profiling/allocations.sh target/profile-baseline/allocations target/profile-baseline/mixed.pcap
```

The profiling scripts default to Parquet. Set `RUSTIFLOW_PROFILE_FORMAT=csv` to
reproduce the historical CSV runs. Set `RUSTIFLOW_PROFILE_BIN` to an absolute
path to compare an archived executable. Pass these variables through `sudo env`
when running the live harness.

The deterministic pcap defaults to 2 million Ethernet packets, spread evenly over 10,000 bidirectional UDP flows. IPv4 and IPv6 are equally represented, as are 24- and 448-byte UDP payloads. Endpoints and ports are stable per flow, packet direction alternates after every 10,000 packets, and pcap timestamps are 1 µs apart. The entire file is read offline. Live tests send the first 300,000 frames into a temporary veth with both endpoints in network namespaces. This measures the local software path. The live script temporarily changes `kernel.bpf_stats_enabled` for its instrumented passes and restores the previous setting on exit.

The userspace script runs one warmup and five measured repetitions per case. It records CPU call stacks separately with `perf record` using DWARF and the symbol-preserving Cargo profile. Samples use `sudo` on this host because unprivileged recording failed at `perf_event_paranoid=2`; userspace hardware counting worked without it. It is normal for the whole-command times and counters for replay to include event generation while the built-in replay summary excludes it. Use the same denominator and measurement interval when comparing changes.

Keep profiles, build objects, generated pcaps, and heap traces under `target/`. Record conclusions in the engineering notes, and commit only the compact CSVs those notes cite. For each prospective optimization, establish the expected metric and run the baseline and candidate under the same host conditions. Check exact output on a deterministic fixture and report throughput, CPU cost, capture loss, and run-to-run spread where applicable.

## Realtime shutdown with queued events

The `shutdown` mode of `ring_drain.sh` pauses capture, sends a mixed IPv4/IPv6
fixture, then queues Ctrl-C before resuming the process. Compare that export
with one from an uninterrupted run. Both must contain two flows with 125,000
packets each. The capture log also records the eBPF submission and drop counts.
Use a fresh directory under `target/` and build the release eBPF objects and
profiling binary first.

```bash
run="$PWD/target/profile-shutdown"
mkdir -p "$run"
python docs/profiling/generate_pcap.py "$run/mixed.pcap" --packets 250000 --flows 2
sudo bash docs/profiling/ring_drain.sh low "$run/control" "$run/mixed.pcap"
sudo bash docs/profiling/ring_drain.sh shutdown "$run/backlog" "$run/mixed.pcap"

deps="$PWD/target/profiling/deps"
parquet=$(find "$deps" -maxdepth 1 -name 'libparquet-*.rlib')
rustc --edition=2021 -L "dependency=$deps" --extern "parquet=$parquet" \
    docs/profiling/check_ring_parquet.rs -o "$run/check_ring_parquet"
"$run/check_ring_parquet" shutdown "$run/control" "$run/backlog"
```

## Additional profiles and compact records

For a live userspace stack sample, run the realtime script with a separate output directory and append `--sample-only`. To reproduce classifier hardware counts with BTF, stage separate objects:

```bash
btf_target="$PWD/target/profile-baseline/btf-target"
for family in ipv4 ipv6; do
    (
        cd "ebpf-$family"
        CARGO_TARGET_DIR="$btf_target" \
        CARGO_TARGET_BPFEL_UNKNOWN_NONE_RUSTFLAGS="-C debuginfo=2 -C link-arg=--btf" \
        cargo build --locked --target=bpfel-unknown-none --release -Z build-std=core
    )
done
sudo env RUSTIFLOW_EBPF_DIR="$btf_target/bpfel-unknown-none/release" \
    bash docs/profiling/realtime.sh target/profile-baseline/realtime-btf \
    target/profile-baseline/mixed.pcap --instrumented-only
```

Use the summarizers to convert raw results into CSV:

```bash
python docs/profiling/summarize_userspace.py target/profile-baseline/userspace \
    > target/profile-baseline/userspace.csv
python docs/profiling/summarize_realtime.py target/profile-baseline/realtime \
    target/profile-baseline/summary
```

Reproduce the offline CSV fingerprint and export diagnostics with:

```bash
RUST_LOG=info RUSTIFLOW_PROFILE_RESOURCE_SUMMARY=1 RUSTIFLOW_PROFILE_EXPORT_BREAKDOWN=1 \
    taskset -c 0-5 target/profiling/rustiflow -f rustiflow -o csv \
    --export-path target/profile-baseline/offline.csv --header --threads 4 \
    pcap target/profile-baseline/mixed.pcap
{
    head -n 1 target/profile-baseline/offline.csv
    tail -n +2 target/profile-baseline/offline.csv | LC_ALL=C sort
} | sha256sum
```

To compare the regular-file export tail, supply the archived CSV binary and a
profiling build of the candidate. The script runs one warmup and five measured
repetitions per writer, rotating their order, and writes its measurements to
`export-heavy.csv` in the output directory.

```bash
python docs/profiling/export_tail.py target/profile-parquet/baseline-rustiflow \
    target/profiling/rustiflow target/profile-baseline/mixed.pcap target/profile-parquet/tail
```

To compare CSV and Parquet in the same executable, omit the archived binary.
The matrix adds basic features for the offline capture and replays 10 million
IPv4 and IPv6 events to `/dev/null` with each feature set. The offline capture
and the short, export-heavy IPv4 replay write regular files. An even run count
gives each format the same number of first and second runs after warmup.

```bash
python docs/profiling/export_tail.py --matrix --runs 8 target/profiling/rustiflow \
    target/profile-baseline/mixed.pcap target/parquet-parity/final
```

The output directory contains the final regular files and all repetitions in
`writer-matrix.csv`. Use `command_s` for whole-command offline timing and
`replay_s` for replay timing including file close.

# Tier 1 development and profiling

Run from the RustiFlow root on Linux. Alternate matched builds after warmup.
Set `CAPTURE` to a CPU list accepted by `taskset -c`.
Record revision, toolchain, affinity, workers, input hash, network settings,
format, counts, CPU time, memory and spread. Keep failed runs. Verify closed
files independently. Use [Tier 2](../ethernet-gauntlet.md) for wire rates.

## Offline files

```bash
cargo xtask ebpf-ipv4 --release
cargo xtask ebpf-ipv6 --release
cargo build --locked --profile profiling -p rustiflow
mkdir -p report/profiling
out=$(mktemp -d "$PWD/report/profiling/run.XXXXXXXX")
d=docs/profiling
python3 "$d/generate_pcap.py" "$out/test.pcap" --payload-seed 58291
sha256sum "$out/test.pcap"
taskset -c "$CAPTURE" target/profiling/rustiflow -f rustiflow \
  --export-path "$out/flows.parquet" pcap "$out/test.pcap"
```

Time the full process for two million dual-stack UDP packets across
10000 flows. Preload for warm reads. For cold reads, sync the input
then request `POSIX_FADV_DONTNEED` on that file. Check actual block reads.
Compare `io-uring-prefetch` on regular files of at least 256 MiB.

## Userspace replay

Replace `pcap PATH` with `replay-bench --flows 100000 --packets 10000000`
and optionally `--ipv6`. Choose a new output each time. The internal timer
covers synthetic events through writer close. Whole-process timing adds
generation. Neither exercises the NIC.

Adapt hardcoded affinities and `cpu_core` perf events to your host.
`userspace.sh DIR PCAP` discards exports. For CSV and Parquet through close,
use `python3 docs/profiling/export_tail.py --matrix BINARY PCAP DIR`.
Privileged `realtime.sh DIR PCAP` uses tcpreplay on temporary veth links
and temporarily enables `kernel.bpf_stats_enabled`. Verify restoration
after interruptions.

## Hardware inventory and capture accounting

In the capture namespace, use Python 3.9+, iproute2 and ethtool.
Record `python3 docs/profiling/nic_inventory.py INTERFACE`.
In `docs/profiling/accounting/`, run `python3 counters.py snapshot INTERFACE --bracket-rx`
before and after traffic while capture remains attached. Save both JSON
outputs. Use `python3 counters.py delta BEFORE AFTER` then
`python3 ledger.py DELTA --evidence COHORT`. See [the JSON fields](accounting/ledger.py).
For split ingress maps add `--split-tc` to snapshots after building the helper.

```bash
mkdir -p target/accounting
cc -O2 docs/profiling/accounting/read_maps.c -lbpf -o target/accounting/read_maps
```

Check counter epochs, unrelated traffic and GRO/GSO aggregation. Missing
observations remain unknown. Compare independently sequenced frames, TC
matches, submissions, ring drops, decoded packets and terminal records
after drain. Exclude cumulative snapshots.
The isolated `accounting/run.py` driver writes named campaigns under
`report/profiling/accounting/`. Keep compiled helpers in `target/accounting/`.

## Isolated veth throughput

Use trusted code and objects. Docker grants NET_ADMIN, BPF and PERFMON
inside an isolated container. Install a C compiler and select disjoint
`SEND` and `CAPTURE` CPU sets, keeping SMT siblings together.

```bash
cargo build --locked --release -p rustiflow
uv run --no-project --with duckdb python -B "$d/veth_throughput.py" \
  --objects target/bpfel-unknown-none/release --senders 2 --sender-cpus "$SEND" \
  --capture-cpus "$CAPTURE" --passes 504 --mixed --frame-bytes 1514 "$out/live.parquet"
```

Veth bytes exclude FCS, preamble and gap. Both directions enter ingress
unless `--both-hooks` is specified. `--pace-gbps` paces batches. Compare
`--active-timeout 2 --early-export 1` to exercise streaming export.

### Variable frame sizes

Replace `--mixed --frame-bytes 1514` with `--xdp-sender --size-stats PATH`
using local CAIDA [A](https://www.caida.org/catalog/datasets/100g_trace_stats/metadata/100g-01/2026/20260416-130000/20260416-130000.dira.stats)
or [B](https://www.caida.org/catalog/datasets/100g_trace_stats/metadata/100g-01/2026/20260416-130000/20260416-130000.dirb.stats)
histograms. Install clang with BPF support and libbpf. Set `--passes` to
a multiple of eight. Seed 58291 samples protocol and size. Timing and
flow popularity are synthetic.

## Realtime shutdown with queued events

With release TC objects, the profiling binary and tcpreplay, compare
uninterrupted capture and Ctrl-C with queued events. Require zero ring
drops and two finalized flows of 125000 packets each. Use a clean build
with exactly one matching Parquet library.

```bash
python3 "$d/generate_pcap.py" "$out/two.pcap" --packets 250000 --flows 2
sudo -n bash "$d/ring_drain.sh" low "$out/control" "$out/two.pcap"
sudo -n bash "$d/ring_drain.sh" shutdown "$out/backlog" "$out/two.pcap"
deps=target/profiling/deps
rustc --edition=2021 -L "dependency=$deps" --extern "parquet=$(find "$deps" \
  -maxdepth 1 -name 'libparquet-*.rlib')" "$d/check_ring_parquet.rs" -o "$out/check"
"$out/check" shutdown "$out/control" "$out/backlog"
```

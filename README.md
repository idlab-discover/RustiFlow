![banner](figures/banner.jpg)

# RustiFlow: network flow feature extraction

RustiFlow reconstructs bidirectional network flows and extracts per-flow
features for intrusion detection research and dataset generation. It reads
pcap and pcapng files offline. On Linux it can also capture live traffic
through eBPF classifiers built with [Aya](https://aya-rs.dev/). Both modes feed
the same flow table, so their flow semantics match.

<a href="https://github.com/idlab-discover/RustiFlow/actions">![Badge displaying GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/idlab-discover/RustiFlow/rust.yml?logo=github)</a>
<a href="https://idlab-discover.github.io/RustiFlow"> ![Badge linking to the project documentation website](https://img.shields.io/website?url=https%3A%2F%2Fidlab-discover.github.io%2FRustiFlow&label=Documentation)</a> <a href="https://github.com/idlab-discover/RustiFlow/blob/main/LICENSE"> ![GitHub license](https://img.shields.io/github/license/idlab-discover/RustiFlow) </a>
![Ubuntu 24](https://img.shields.io/badge/Tested%20on%20ubuntu-purple?logo=ubuntu)

![Animated image showing network flows](figures/flows.gif)

## Quick start

After installing the [build prerequisites](#prerequisites), run
`cargo build --release` and use `target/release/rustiflow`. The standard
build needs no feature flags. Realtime capture requires Linux and capture
privileges. The examples below assume the binary is on your PATH.

```bash
rustiflow -f rustiflow pcap trace.pcap                            # writes output.parquet
rustiflow -f rustiflow -o csv --header pcap trace.pcap           # writes output.csv
sudo rustiflow -f rustiflow realtime eth0                        # Ctrl-C flushes and finalizes
rustiflow -c config.toml pcap trace.pcap                          # settings from a config file
rustiflow                                                         # interactive TUI
```

See the [configuration guide](docs/configuration.md) for deployment choices, advanced settings and measurements.

## Feature sets

Select a set with `-f`. See the [wiki](https://github.com/idlab-discover/RustiFlow/wiki)
for the individual features.

| Set | Columns | Notes |
| --- | ---: | --- |
| `basic` | 10 | Flow key, timestamps, duration, and expiration cause |
| `cic` | 100 | CICFlowMeter-style |
| `cidds` | 10 | CIDDS-style |
| `nfstream` | 71 | NFStream-inspired |
| `unsw-nb15` | 47 | [UNSW-NB15-inspired](docs/unsw-nb15.md) |
| `rustiflow` | 203 | Everything, including TCP quality signals (duplicate ACKs, zero windows, close style), retransmissions, and IP version, scope, and path locality |
| `custom` | — | Your own; start from [`custom_flow.rs`](rustiflow/src/flows/custom_flow.rs) |

`--drop-contaminant-features` removes raw identifiers such as exact IPs and
ports, so a model cannot learn shortcuts from them.

### UNSW-NB15

```bash
rustiflow -f unsw-nb15 -o csv --header --export-path unsw.csv pcap trace.pcap
```

Use `features = "UnswNb15"` in TOML. The profile exports the 47 feature
columns from the full dataset schema. The clean projection has 39 columns.
Offline capture provides HTTP and FTP metadata for supported plaintext
sessions. Live capture provides connection history and header-derived fields.
See the [feature definitions and compatibility notes](docs/unsw-nb15.md).

## Output

| `-o` | Result |
| --- | --- |
| `parquet` (default) | Typed, Snappy-compressed Apache Parquet. Without `--export-path` it writes `output.parquet` and refuses to overwrite an existing one. An explicit path is overwritten. |
| `csv` | Defaults to `output.csv` with the same overwrite rules as Parquet. Add `--header` for a header row. |
| `print` | Console output. `--header` applies. |

Parquet embeds the feature names and types, even for empty captures. Fields
shown as UTC dates in CSV are UTC microsecond timestamps in Parquet. Sorted
offline exports are deterministic across runs and thread counts.

## Command-line reference

`rustiflow --help` and `rustiflow <command> --help` give the full text.

| Option | Default | Meaning |
| --- | --- | --- |
| `-f, --features` | required without `-c` | Feature set |
| `-c, --config-file` | | Load settings from a TOML file |
| `--active-timeout` | 3600 s | Maximum flow lifetime |
| `--idle-timeout` | 120 s | Maximum gap without packets |
| `--early-export N` | off | Cumulative snapshot every N s per flow; see [Early export](#early-export) |
| `--expiration-check-interval` | 60 s | How often the flow table is swept |
| `--threads` | realtime 12, pcap 5 | Flow-table workers, capped at the logical CPU count |
| `-o, --output` | `parquet` | `parquet`, `csv`, or `print` |
| `--export-path` | `output.parquet` or `output.csv` | Output file |
| `--header` | off | Header row for CSV and console output |
| `--drop-contaminant-features` | off | Omit raw identifiers |
| `--packet-graph` | off | Live packet graph during realtime file exports |

Commands:

- `pcap <path>` reads a classic pcap or pcapng file.
- `realtime <interface> [--ingress-only] [--promiscuous]` captures live traffic.
- `replay-bench` benchmarks the realtime userspace pipeline; see [Replay benchmark](#replay-benchmark).

## Flow semantics

### Packet coverage

| Layer | Offline pcap | Realtime eBPF |
| --- | --- | --- |
| Link | Ethernet, Linux cooked capture, 802.1Q VLAN | Ethernet |
| Network | IPv4, IPv6 with extension headers | IPv4, IPv6 with extension headers |
| Transport | TCP, UDP, ICMP, ICMPv6 | TCP, UDP, ICMP, ICMPv6 |

Both modes skip non-initial IPv4 and IPv6 fragments, which lack a transport
header. Initial fragments are used, and nothing is reassembled. IPv6 ESP is
skipped because its payload is encrypted. Timestamp and packet-length sources
can differ slightly between offline and realtime input.

### Capture files

RustiFlow reads files with a pure-Rust reader and reproduces libpcap's default
microsecond behavior. A file that ends inside a record is read up to that
record, with a warning. A corrupt record, an invalid timestamp fraction, or an
out-of-range timestamp stops the read with an error naming the file offset.
RustiFlow finishes exporting earlier packets and exits with a nonzero status
on a read error. A successful read requires all flow workers to finish and
their combined packet count to match the number of decoded packets.

### TCP lifecycle

- A flow first seen as a SYN-ACK takes that packet's destination as the
  forward endpoint. Otherwise the first packet's source is forward.
- Handshake and FIN acknowledgments tolerate reordering, using wrapping TCP
  sequence arithmetic.
- `four_way_fin` includes three-segment closes (FIN, FIN|ACK, ACK).
  `simultaneous_fin` requires both FINs to carry ACKs that do not cover the
  peer's FIN.
- Packets that arrive after a flow was exported start a new flow, so observed
  packet counts are preserved. This includes retransmitted FINs.
- On TCP termination or reset, RustiFlow and CIC include the terminating
  packet, the last active interval and any final qualifying bulk in the
  exported record. Earlier versions could omit that interval and bulk.
- Retransmission counters keep at most 1,024 merged sequence ranges per
  direction and evict the lowest first. Retransmissions that overlap only
  evicted history can be missed. This is not full stream reassembly.

### Timing

- Durations use the earliest and latest observed timestamps.
- IATs follow processing order against a nondecreasing reference. A late packet
  adds a zero interval. Chronological order is not reconstructed.
- Idle periods are gaps above five seconds between packets of the same flow.
  Trailing silence before expiration or shutdown is not counted.
- Bulks need at least four nonzero-length packets, and a gap of more than one
  second ends one. Durations are fractional milliseconds and rates are bytes
  per second. A bulk with identical timestamps exports a rate of zero, which
  shows up as a positive bulk count with zero duration.
- These rules apply to both offline and realtime input.

### Early export

`--early-export N` emits cumulative snapshots of long-lived flows before their
final row:

- Snapshots follow a fixed schedule at N, 2N and subsequent intervals
  after the first packet received for that flow. A late packet can change
  the reported start time without shifting this schedule. The first packet
  at or after a boundary triggers one snapshot, even after several quiet
  intervals.
- Each snapshot is closed like a final row but has `flow_expire_cause` `None`.
  The flow stays open, and its final row repeats everything.
- `N` must be at least 1 and smaller than `--active-timeout`.

## Realtime capture

Realtime capture is Linux-only and needs root or `CAP_BPF`, `CAP_NET_ADMIN` and
`CAP_PERFMON`. It attaches tc classifiers for ingress and, unless
`--ingress-only` is given, egress. It detaches them on exit.

![RustiFlow Architecture Realtime](figures/realtime.png)

Ctrl-C detaches the capture hooks, drains queued events, and finalizes the
export. A busy capture can take time to finish writing. RustiFlow reports an
error if a flow worker fails or if the counts of kernel submissions, decoded
events and packets processed by the flow workers disagree.
When updating a manual installation, update the executable before replacing
the eBPF objects.

Run `python3 docs/profiling/nic_inventory.py INTERFACE` in the capture
namespace for a read-only [NIC inventory](docs/profiling/README.md#hardware-inventory-and-capture-accounting).
Missing fields mean unknown. Veth speed is a software readback.

### Promiscuous capture

A physical NIC drops unicast frames addressed to other MAC addresses. On a tap,
SPAN/mirror port, or backbone link, pass `--promiscuous`. RustiFlow joins a
promiscuous membership on a packet socket rather than setting the interface's
`PROMISC` flag. The kernel releases the membership when RustiFlow exits, even
on a crash, and a `promisc on` set by an operator stays in place. This needs
`CAP_NET_RAW` and the `AF_PACKET` socket family. Config files do not store the
flag, so pass it on the command line or in `RUSTIFLOW_REALTIME_ARGS`.

### Direct hardware receive experiment

On an isolated Linux mlx5 test port, the optional [verbs receiver](docs/profiling/verbs.md)
can steer unicast IP traffic directly to pinned host workers. **It diverts
traffic away from the kernel. Keep it off management and service interfaces.**
Build with `--features verbs-ingress`, set `RUSTIFLOW_EXPERIMENT_INGRESS=verbs`
and select 1 to 32 workers with `--threads` and `--ingress-only`.
For close control exchanges, `RUSTIFLOW_VERBS_REORDER_NS=1024` enables
bounded ordering by hardware timestamp. The default is completion order.
On x86-64 mlx5 hosts, `RUSTIFLOW_VERBS_STRIDING=1048576x64` enables
[multi-packet receive queues](docs/profiling/verbs.md#multi-packet-receive-queues)
with one hardware timestamp per frame. For larger bursts,
`RUSTIFLOW_VERBS_STRIDING=2097152x64` doubles the packet and completion
storage per queue. Check available locked memory and measure packet age.

### Tuning and experiments

The default RustiFlow exporter handles ordered two-way TCP and UDP and
expands to general state as needed. For a dedicated high-cardinality
one-way UDP workload, see the [layout measurements](docs/configuration.md#build-and-state).

For many simultaneous two-way flows, try the experimental
[deferred measurements](docs/profiling/experiments.md#deferred-measurements)
with `cargo build --release --features deferred-biflow`. This batches up to
16 observations per tuple and stores original endpoints separately. It
changes when statistics are calculated and keeps the full CSV and Parquet
schemas. TCP teardown and expiry stay immediate.

For larger tables, `--features dense-biflow,staged-flow-lookup` puts the
full lookup key and frequently updated state in a 128-byte entry on x86-64.
See [dense bidirectional state](docs/profiling/experiments.md#dense-bidirectional-state)
for memory costs, latency and how to enable staged lookup.

For flows with gaps, retransmissions or sequence wrap, the experimental
[`sparse-biflow`](docs/profiling/experiments.md#sparse-tcp-history) layout
can retain the dense measurements alongside ordinary TCP range history.
For changing advertised windows or TCP options, try
[`variable-biflow`](docs/profiling/experiments.md#variable-tcp-windows-and-headers).
It includes sparse sequence tracking and allocates extra statistics
only for the measurements that vary.

On Linux x86-64, the experimental [GPU fold worker](docs/profiling/experiments.md#gpu-fold-worker)
can process ordered measurement batches from either layout. Build with
`--features gpu-fold` and supply a positive `RUSTIFLOW_GPU_SLOTS` and an
absolute `RUSTIFLOW_GPU_LIBRARY` path to enable it. Cargo needs no CUDA
installation. Leave the feature out for a CPU-only build.

The [runtime inventory](docs/configuration.md#runtime-inventory) covers
queue limits, [event-ring sizing](docs/configuration.md#sizing-event-rings),
profiling and [experimental backends](docs/profiling/experiments.md).
Use `RUST_LOG=info` to see the selected TC objects and queue settings.

## Configuration file and TUI

A minimal file contains only `[config]` and `features = "Rustiflow"` on
separate lines. Omitted settings use the CLI defaults. Use `-c` in place
of all other global options. Combining them now reports an error because
previous versions silently ignored the CLI values. Capture options such
as `realtime eth0 --ingress-only` still apply.

```toml
[config]
features = "Nfstream"
active_timeout = 3600
idle_timeout = 120
early_export = 10               # optional
expiration_check_interval = 60
# threads = 8                   # omit for automatic selection

[output]
output = "Parquet"              # Parquet, Csv, or Print
export_path = "flows.parquet"
header = false
drop_contaminant_features = true
packet_graph = false
```

Running `rustiflow` without arguments opens a TUI that edits and saves these
files. Use the saved file with `rustiflow -c <file> pcap ...` or
`rustiflow -c <file> realtime <interface>`.

![The tui interface](figures/tui_rustiflow.GIF)

## Installing a release

Every release channel installs the same bundle,
`rustiflow-<version>-x86_64-linux.tar.gz`. It contains the binary, both eBPF
objects, a systemd template unit, example configuration, `install.sh`, a build
`MANIFEST`, and `SHA256SUMS`. Bundles need x86_64 Linux with glibc 2.36 or
newer (Debian bookworm, Ubuntu 24.04 and later) and an x86-64-v3 CPU (Intel
Haswell, AMD Zen, or newer).

```bash
tar -xzf rustiflow-<version>-x86_64-linux.tar.gz
sudo sh rustiflow-<version>-x86_64-linux/install.sh            # into /usr/local
sudo sh rustiflow-<version>-x86_64-linux/install.sh --prefix /opt/rustiflow
cd /usr/local && sha256sum -c share/rustiflow/INSTALLED.sha256  # verify later
```

The installer checks the bundle and refuses an unsupported CPU. It never writes
to `/etc`. Set `RUSTIFLOW_EBPF_DIR` to override embedded and installed objects.
A missing file in that directory is an error.

### Debian package

`debian/` repackages a bundle into `/usr` without rebuilding. The bundle
version must match `debian/changelog`, and the bundle must be built on
bookworm.

```bash
RUSTIFLOW_BUNDLE=/path/to/rustiflow-<version>-x86_64-linux.tar.gz dpkg-buildpackage -b -uc -us
sudo apt install ../rustiflow_<version>-1_amd64.deb
```

### systemd service

`rustiflow@<interface>.service` captures on one interface with only the
capabilities it needs. It is installed but not enabled:

```bash
sudo install -D -m 0644 /usr/share/rustiflow/config.toml.example /etc/rustiflow/eth0.toml
sudo install -D -m 0644 /usr/share/rustiflow/environment.example /etc/rustiflow/eth0.env  # optional
sudo systemctl daemon-reload
sudo systemctl enable --now rustiflow@eth0.service
```

Set extra realtime flags, such as `--promiscuous`, with
`RUSTIFLOW_REALTIME_ARGS` in the `.env` file. Relative export paths resolve
under `/var/lib/rustiflow/<interface>/`. For a `/usr/local` install, use
`/usr/local/share/rustiflow/...`.

### Container

Docker Desktop is not supported, because its `--network host` attaches to a VM
rather than the host.

```bash
docker build -t rustiflow .                     # Ubuntu 24.04 runtime
docker build --target slim -t rustiflow:slim .  # Debian bookworm-slim runtime
docker build --build-context bundle=target/dist -t rustiflow .  # from an existing bundle

docker run --rm -v "$PWD:/app" rustiflow -f basic -o print pcap /app/trace.pcap
docker run --rm --privileged --network host -v "$PWD:/app" rustiflow \
  -f cic --export-path /app/live.parquet realtime enp5s0
```

### Building a release bundle

The canonical bundle comes from the Dockerfile's bookworm stage:

```bash
docker build --target bundle \
  --build-arg RUSTIFLOW_COMMIT=$(git rev-parse HEAD) \
  --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) \
  --output type=local,dest=target/dist .
```

`cargo xtask dist` builds the same layout on the current host into
`target/dist/`. The result runs only on hosts with the same or newer glibc.
`cargo xtask install [--prefix DIR]` installs it. `--target-cpu` (default
`x86-64-v3`) sets the CPU the binary requires. `native` tunes for the build
host, and a lower level such as `x86-64-v2` suits older CPUs. In the container
build, pass `--build-arg RUSTIFLOW_TARGET_CPU=<cpu>`.

## Development

### Prerequisites

- Rust via [rustup](https://rustup.rs). `rust-toolchain.toml` pins the
  userspace toolchain. The eBPF crates use nightly with `rust-src`:
  `(cd ebpf-ipv4 && rustup toolchain install)` and likewise for `ebpf-ipv6`.
- `bpf-linker` 0.12.0. Use the upstream prebuilt binary, because building it
  with `cargo install` needs a matching system LLVM:

  ```bash
  curl -fL https://github.com/aya-rs/bpf-linker/releases/download/v0.12.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst \
    | tar --zstd -xf - -C "$HOME/.cargo/bin"
  ```

  Other platforms: see the [upstream releases](https://github.com/aya-rs/bpf-linker/releases/tag/v0.12.0).

### Build, run, test

```bash
cargo build --release                            # includes standard TC on native Linux with prerequisites
cargo xtask run -- --help                        # build and show CLI options
cargo test -p rustiflow
```

Native Linux release builds embed both TC classifiers when `bpf-linker` is
available. Install the pinned nightlies first. Compilation errors stop the build.
Without the linker, Cargo warns and builds userspace. For external objects
use `cargo xtask ebpf-ipv4 --release` and `cargo xtask ebpf-ipv6 --release`.
Debug and cross builds also use external files. RustiFlow checks
`<prefix>/lib/rustiflow/` then the matching development target directory.
Use `RUST_LOG=info` to see which objects load.

`cargo xtask` enforces the committed lockfiles. Pass `--locked` to direct Cargo
commands for the same guarantee. Set `RUST_LOG=info` or `RUST_LOG=debug` for
logs.

![RustiFlow Architecture Offline](figures/offline.png)

### Large offline captures

Linux x86-64 and AArch64 builds can add `--features io-uring-prefetch`
for regular captures of at least 256 MiB. Benchmark [cold and warm reads](docs/profiling/throughput.md#offline-files)
on your storage. Failed hints fall back to ordinary reads.

### Replay benchmark

`replay-bench` measures the realtime userspace pipeline without root, traffic,
or eBPF. It drains synthetic eBPF events through the same per-source
batching, dispatch, shard flow tables, and exporter as `realtime`:

```bash
cargo build --release
./target/release/rustiflow -f rustiflow --export-path /dev/null replay-bench --packets 50000000 --flows 100000
# Replay: packets=50000000 threads=12 wall_s=3.251 mpps=15.378 cpu_s=43.531 cpu_ns_per_packet=870.6 cpus_busy=13.39
```

Rates cover the first event through writer close, including final export.
Generation is excluded. RustiFlow checks processed counts before reporting.
Use many more packets than flows. The generator alternates TCP and UDP keys
across balanced sources. See `replay-bench --help` for traffic settings and
the [replay results](docs/profiling/throughput.md#userspace-replay) for comparisons.

### Profiling

`cargo build --profile profiling --features profiling` keeps symbols for `perf`
and enables `RUSTIFLOW_PROFILE_FLAMEGRAPH=<file.svg>`. Other hooks are
`RUSTIFLOW_PROFILE_RESOURCE_SUMMARY=1` and
`RUSTIFLOW_PROFILE_EXPORT_BREAKDOWN=1`. The [profiling guide](docs/profiling/README.md)
covers the workloads and scripts, and the
[engineering notes](docs/engineering-notes.md) record design decisions and
measurements.

With the sibling `concap` repository and a Kubernetes cluster,
`./scripts/concap_smoke.sh ../concap nmap-tcp-syn-version.yaml` runs a small
end-to-end capture and reprocesses it with the local checkout.

### Benchmarking

For multiple dedicated links, use the [independent receiver benchmark](docs/ethernet-gauntlet.md#concurrent-independent-links).

| Tier | Environment | Use |
| --- | --- | --- |
| 1 · Local | CPU-limited replay and veth, or home NICs up to 1 Gb/s | [Development and profiling](docs/profiling/README.md), [local campaigns](docs/benchmark-history.md) |
| 2 · Reference | Separate Linux sender and receiver on an isolated physical link | [Realtime throughput and packet accounting](docs/ethernet-gauntlet.md) |

For reference results, check both negotiated link speeds and measure Gb/s
and Mpps with capture off and live. Report RX misses, ring drops where
applicable and finalized versus sent packets. Label bursts and batched sends.

Use `--verbs-session-packets` with `mixed-sessions` to vary TCP turnover
on Tier 2. The default remains 1024 packets per connection. Use
`--verbs-windows` to vary the advertised TCP window independently or
`--verbs-tcp-options timestamp` to change the TCP header lengths.
With direct receive, add `--csv-visibility-ms 5` to measure when
completed rows become visible to a local reader.

Use [`scripts/ethernet/ladder.py`](docs/ethernet-gauntlet.md#reproducing-the-200-gbs-ladder)
to print the 200 Gb/s reference and validation commands.

The [Tier 2 guide](docs/ethernet-gauntlet.md) covers paced pktgen,
[long one-way trials with `--refresh-prime-at`](docs/ethernet-gauntlet.md#defaults-and-workload),
[direct receive](docs/ethernet-gauntlet.md#optional-direct-receiver),
[tagged sessions](docs/ethernet-gauntlet.md#tcp-connection-turnover) and
[Parquet verification](docs/ethernet-gauntlet.md#parquet-readback).
See the [matched trials](docs/engineering-notes.md) for results by workload.

![RustiFlow](figures/banner.jpg)

# RustiFlow

Extract bidirectional flow features from pcap, pcapng or live Linux
interfaces. Use a [release](#installing-a-release) or [build from source](#development).

## Quick start

```bash
rustiflow -f rustiflow pcap trace.pcap
rustiflow -f basic -o csv --header --export-path flows.csv pcap trace.pcap
rustiflow inspect
sudo rustiflow -f rustiflow --rotate-mib 256 realtime eth0 --ingress-only
```

Open the settings editor with `rustiflow` or see `rustiflow --help`.
To load [TOML](config.toml) instead of global settings, run
`rustiflow -c config.toml pcap trace.pcap` in a fresh output directory.
Missing files and unknown options fail before export. Capture options
follow the command. See [configuration and resource limits](docs/configuration.md).

## Feature sets

| `-f` | Columns | Contents |
| --- | ---: | --- |
| `basic` | 10 | Key, timestamps, duration and expiration |
| `rustiflow` | 203 | Full set including TCP quality, retransmissions and IP context |
| `cic` | 100 | CICFlowMeter-style |
| `cidds` | 10 | CIDDS-style |
| `nfstream` | 71 | NFStream-inspired |
| `unsw-nb15` | 47 | [UNSW-NB15](docs/unsw-nb15.md), including offline plaintext HTTP and FTP metadata |
| `custom` | — | [Define your own](rustiflow/src/flows/custom_flow.rs) |

`--drop-contaminant-features` excludes raw identifiers. See the
[feature reference](https://github.com/idlab-discover/RustiFlow/wiki).

## Output

Default Snappy Parquet uses UTC microsecond timestamps. CSV and `-o print`
accept `--header`. The implicit `output.parquet` and `output.csv` paths
protect existing files. **Explicit paths can overwrite files.** File exports
reject aliases of the opened capture and configuration files.
[Rotation](docs/configuration.md#file-rotation) publishes numbered members
after complete chunks, for example `flows.000001.parquet`. The size target
is approximate. Use a fresh series on a filesystem with hard links.

Check exit status before consuming files. Failure can leave readable
partial results. Success includes footer completion and file sync for
regular files. Directory entries are unsynced. Pipes and stdout are flushed.

## Flow semantics

* Ethernet IPv4 and IPv6 with TCP, UDP, ICMP and ICMPv6. Offline also reads
  Linux cooked and 802.1Q frames. Skip noninitial fragments and IPv6 ESP.
  No reassembly. Capture length and clock sources depend on the input.
* Offline timestamps use microseconds. An incomplete final record, corrupt
  record or invalid timestamp returns a nonzero exit status with the byte
  offset after flushing preceding packets. Configured snaplen is respected.
* The first source is forward, except a first SYN-ACK makes its destination
  forward. Handshake detection checks that the peer acknowledges the SYN
  within its sequence space, including Fast Open data, and the client
  acknowledges the peer SYN. Sequence numbers can wrap.
  `four_way_fin` includes FIN, FIN-ACK, ACK closes. With simultaneous FINs
  neither ACK covers the other FIN. Later packets start a new flow after
  export. Retransmission tracking retains up to 1,024 merged ranges per
  direction and evicts the lowest first.
* Duration spans the earliest and latest packet. A late packet adds a zero
  interarrival interval against a nondecreasing clock. Idle periods require
  gaps over five seconds between packets. Bulks require four nonempty packets
  with gaps at most one second. Zero-duration bulks report zero rate.
* `--early-export N` emits one cumulative snapshot on the first packet
  crossing one or more N-second boundaries since first arrival. Snapshot
  cause is `None`. Use only the final row when adding packet counts.

## Realtime capture

On Linux, `rustiflow inspect --json` lists visible interfaces and build
options without opening a capture or output. Pass names to restrict discovery,
for example `rustiflow inspect eth0 eth1`. RX and TX are kernel queue counts.
A matching RDMA port and clock do not guarantee direct queue support.

Linux TC/eBPF observes ingress and egress by default. Use root or
`CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`. For mirrored traffic add
`--promiscuous` with `CAP_NET_RAW`. The packet socket releases membership
at exit. After startup, Ctrl-C or SIGTERM detaches hooks, drains queues
and finalizes files.

For automation, run `rustiflow -f basic realtime eth0 --status-json` with
file output and no packet graph. Read JSON lines on stdout. Wait for
`ready` before sending traffic. Check `counters` for drops, then require
`finished` and exit code 0 after file finalization. Treat `failed` or
a missing final event as incomplete. Logs go to stderr.

TC counts kernel events. When GRO or GSO groups several segments into
one event, RustiFlow reports the extra segments at shutdown. Their
individual timestamps and packet features cannot be recovered.

**[Direct verbs](docs/profiling/verbs.md) diverts traffic away from the kernel.
Use only isolated test interfaces.** Build with `--features verbs-ingress`.
Run `sudo rustiflow -f rustiflow realtime eth1 --backend verbs` for
ingress only. Use `--threads` before `realtime` for one to 32 mlx5 queues.
Use `realtime eth1 --backend verbs --verify-rss` to check the queue
assignment of decoded packets. Use untagged traffic without IPv4
fragmentation. Packets outside the hardware filter remain invisible.
See [receiver settings](docs/profiling/experiments.md).

For unrelated networks, use separate flow tables and files even when
five-tuples overlap. Specify the interfaces in output order.

```bash
sudo rustiflow -f rustiflow --export-path capture realtime \
  --backend verbs --domain independent eth1 eth2
```

This creates a **new directory** with `port-0.parquet` and `port-1.parquet`.
See [multi-port limits](docs/profiling/verbs.md#independent-domains).

## Installing a release

For the standard bookworm build, use x86-64-v3 Linux with glibc 2.36 or
newer. Check the bundle’s `MANIFEST` for the CPU target. Locally built
bundles may require a newer glibc. Set the version to match your archive.

```bash
version=1.1.0
bundle="rustiflow-$version-x86_64-linux"
tar -xzf "$bundle.tar.gz"
sudo sh "$bundle/install.sh"
(cd /usr/local && sha256sum -c share/rustiflow/INSTALLED.sha256)
```

The installer verifies checksums, accepts `--prefix DIR` and leaves
`/etc` untouched. Set `RUSTIFLOW_EBPF_DIR` to override embedded and
installed objects. A missing file in that directory is an error.

### Debian package

Use a bookworm bundle matching `debian/changelog`. From the repository root
with the archive in the current directory, run

```bash
RUSTIFLOW_BUNDLE="$PWD/$bundle.tar.gz" dpkg-buildpackage -b -uc -us
sudo apt install "../rustiflow_$(dpkg-parsechangelog -SVersion)_amd64.deb"
```

### systemd service

Choose the capture interface explicitly. The unit starts disabled.
For Debian packages set `prefix=/usr`. Review the example before enabling.

```bash
prefix=/usr/local
iface=eth0
conf="/etc/rustiflow/$iface.toml"
sudo test -e "$conf" || sudo install -D -m 0644 "$prefix/share/rustiflow/config.toml.example" "$conf"
sudo systemctl daemon-reload
sudo systemctl enable --now "rustiflow@$iface.service"
```

Set `RUSTIFLOW_REALTIME_ARGS` in the optional `/etc/rustiflow/$iface.env`.
Relative paths resolve under `/var/lib/rustiflow/$iface/`. Archive the default
`output.parquet` before restarting. RustiFlow refuses to replace it.

### Container

Use a Linux host for live capture. Docker Desktop attaches to its VM.

```bash
docker build -t rustiflow .                     # Ubuntu 24.04 runtime
docker build --target slim -t rustiflow:slim .  # Debian bookworm-slim runtime
docker build --build-context bundle=target/dist -t rustiflow .  # from an existing bundle

docker run --rm -v "$PWD:/app" rustiflow -f basic -o print pcap /app/trace.pcap
docker run --rm --privileged --network host -v "$PWD:/app" rustiflow \
  -f cic --export-path /app/live.parquet realtime enp5s0
```

### Building a release bundle

Build the standard bundle with the Dockerfile’s bookworm stage.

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
cargo build --release --locked
cargo xtask run -- --help                        # build and show CLI options
cargo test --locked -p rustiflow
```

Native Linux release builds embed TC classifiers with `bpf-linker` and the
pinned nightlies. Without the linker, Cargo warns and builds userspace.
For external objects use `cargo xtask ebpf-ipv4 --release` and `cargo xtask ebpf-ipv6 --release`.
Debug and cross builds also use external files. RustiFlow checks
`<prefix>/lib/rustiflow/` then the matching development target directory.
Use `RUST_LOG=info` to see which objects load. `cargo xtask` enforces the
committed lockfiles.

![RustiFlow Architecture Offline](figures/offline.png)

### Large offline captures

Linux x86-64 and AArch64 builds can add `--features io-uring-prefetch`
for regular captures of at least 256 MiB. Benchmark [cold and warm reads](docs/profiling/README.md#offline-files)
on your storage. Failed hints fall back to ordinary reads.

### Benchmarking and profiling

For a local CPU check, run the [userspace replay](docs/profiling/README.md#userspace-replay)
without root. It includes flow updates and writer shutdown.

```bash
./target/release/rustiflow -f rustiflow --export-path /dev/null replay-bench --packets 50000000 --flows 100000
```

- **Tier 1** covers [offline, replay and veth](docs/profiling/README.md) and
  [local physical links](docs/benchmark-history.md).
- **Tier 2** uses [dedicated physical hosts](docs/ethernet-gauntlet.md).
  Isolate both ports from forwarding. Check both negotiated speeds.
  Compare capture off and live rates,
  misses, drops and finalized packet counts. For multiple links see
  [independent receivers](docs/ethernet-gauntlet.md#concurrent-independent-links).

Build with `cargo build --profile profiling --features profiling` for
`perf` symbols. Set `RUSTIFLOW_PROFILE_FLAMEGRAPH=profile.svg`,
`RUSTIFLOW_PROFILE_RESOURCE_SUMMARY=1` or `RUSTIFLOW_PROFILE_EXPORT_BREAKDOWN=1`.

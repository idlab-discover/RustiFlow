![RustiFlow](figures/banner.jpg)

# RustiFlow

Extract bidirectional flow features from pcap, pcapng or live Linux
interfaces. Use a [release](#installing-a-release) or [build from source](#development).

## Quick start

```bash
rustiflow -f rustiflow pcap trace.pcap
rustiflow -f basic -o csv --header --export-path flows.csv pcap trace.pcap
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

Linux TC/eBPF observes ingress and egress by default. Use root or
`CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON`. For mirrored traffic add
`--promiscuous` with `CAP_NET_RAW`. The packet socket releases membership
at exit. Ctrl-C detaches hooks, drains queues and finalizes files.

TC counts kernel events. When GRO or GSO groups several segments into
one event, RustiFlow reports the extra segments at shutdown. Their
individual timestamps and packet features cannot be recovered.

**[Direct verbs](docs/profiling/verbs.md) diverts traffic away from the kernel.
Use only isolated test interfaces.** Build with `--features verbs-ingress`.
Select `RUSTIFLOW_EXPERIMENT_INGRESS=verbs`, `--ingress-only` and
`--threads` for one to 32 mlx5 queues. See [receiver settings](docs/profiling/experiments.md).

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

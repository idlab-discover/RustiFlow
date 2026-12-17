# Full-feature throughput on Linux

17 December 2026. All rates here use `-f rustiflow` and the complete 203-column Parquet export. The baseline is `1483cfd9`. The initial replay and storage comparison used `4df64853`. Later builds are identified below. Both use Rust 1.99.0, locked dependencies and the ordinary release profile. The local Ryzen 9 5950X has 16 cores with SMT. The second host, nuccore, has an Intel Core Ultra 7 255H.

The three measurements answer different questions.

- Live traffic crosses a veth, the Linux classifiers, event rings and userspace. The frame bit rate uses bytes seen at that interface, excluding FCS, preamble and interframe gap. Traffic generation also consumes CPU on the capture host.
- Replay starts with synthetic records in memory. Its packet rate measures the userspace pipeline through writer close. It excludes event generation, NIC reception, the kernel and ring reads.
- Offline rates count input frames over the lifetime of the CLI process. They include file I/O, parsing, flow processing and export.

No physical port speed follows from these measurements. Use the [hardware worksheet](README.md#hardware-inventory-and-capture-accounting) and an independent sender for a wire test.

## Live capture

### Independent sends

These trials on the Ryzen use the [isolated veth runner](README.md#isolated-veth-throughput) with the default split ingress classifiers. Half the 10,000 flows use TCP and half use UDP, with equal numbers of IPv4 and IPv6 keys. Both directions enter through ingress. Each frame has its own send. The 28 sender threads ran on 14 cores and capture on the remaining two cores with SMT. The CLI requests eight shards, capped to the four logical CPUs in its affinity set. Timing includes interrupting the capture, draining the queues and closing the writer.

The [four pairs per frame size](veth-standard.csv) alternated the baseline and `57383b18`, which includes a Parquet field-write optimization. Every run reconciled the sender, veth, TC and exported packet totals with zero ring drops. Ranges include all repetitions.

| Frame | Frames per run | Baseline Gbit/s | Branch Gbit/s | Branch Mpps |
| --- | ---: | ---: | ---: | ---: |
| 1,514 B | 300 million | 119.79 (113.71–127.68) | 123.93 (119.10–130.53) | 10.23 (9.83–10.78) |
| 9,014 B | 100 million | 477.83 (472.97–478.87) | 485.16 (481.64–489.63) | 6.73 (6.68–6.79) |

The standard-frame ranges overlap. The generator and kernel use most of the cores, so these numbers measure the whole setup, including contention on the host. For the jumbo rows, change the frame size to 9014 and passes to 5000.

```bash
uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
  --mixed --senders 28 --sender-cpus 0-13,16-29 --capture-cpus 14-15,30-31 \
  --frame-bytes 1514 --passes 15000 target/direct.parquet
```

### Sustained software-path trials

The following runs used full RustiFlow capture with the ordinary split TC ingress hooks on the Ryzen. Each reconciled the sender and interface counters, both IP families and the closed Parquet output. All had zero reported drops and zero feature updates left for shutdown. These are individual capacity tests with different workloads. They do not measure speedup over the baseline.

| Sender and workload | Keys | Frames | Delivery Gbit/s | Through close Gbit/s | Through close Mpps | Seconds through close |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Independent sends, 1,514 B | 10,000 | 300,000,000 | 99.975 | 99.794 | 8.24 | 36.411 |
| XDP sender, 1,514 B | 10,080 | 604,800,000 | 201.536 | 201.145 | 16.61 | 36.418 |
| XDP sender, 1,514 B | 100,000 | 800,000,000 | 149.892 | 149.388 | 12.33 | 64.862 |
| XDP sender, active timeouts and early exports, 1,514 B | 100,000 | 102,400,000 | 109.818 | 107.395 | 8.87 | 11.549 |
| XDP sender, variable sizes, staged lookup | 100,000 | 140,800,000 | 79.950 | 78.674 | 12.26 | 11.482 |
| Fanout 16, 9,014 B | 10,752 | 387,072,000 | 814.839 | 813.192 | 11.28 | 34.325 |

The first four and last rows used the latency-instrumented build developed for `07ef156a`. The [XDP sender](README.md#sending-standard-frames-with-xdp) injects frames into an isolated veth pair. The 210 Gbit/s target in the second row had one-second intervals ranging from 102.955 to 217.271 Gbit/s. At the 150 Gbit/s target, the 100,000-key trial had 63 complete intervals spanning 145.760–153.455 Gbit/s. Its sampled p99 feature update age was between 16.384 and 32.767 ms. The [continuous export](README.md#exporting-while-capture-is-running) run produced 800,000 cumulative snapshots, 300,000 active expirations and 100,000 shutdown rows. Only the closed flows count toward packet totals.

The [variable-size trial](README.md#variable-frame-sizes) used the decoder developed for `3dbeb1f2` and sampled the two April 16 histograms from the [packet-size study](../backbone-packet-size-research.md). Its synthetic traffic averaged 802 bytes per frame with 36% at or below 128 bytes and 73% TCP. At the same 80 Gbit/s target the ordinary table finished 429,289 updates during shutdown. At 70 Gbit/s it kept up and achieved 68.637 Gbit/s through close.

[Fanout](README.md#generating-more-distinct-flows-per-send) creates separate packets with distinct port pairs and shared payload storage. The jumbo trial used 28 senders as above, `--mixed --flows 10752 --passes 18000 --fanout 16 --frame-bytes 9014 --pace-gbps 815`. Its 33 complete intervals ranged from 813.453 to 816.172 Gbit/s. For perspective, 800 Gbit/s on Ethernet requires about 65.02 Mpps at 1,518 bytes including FCS plus 20 byte-times of preamble and gap. The jumbo test processes about one sixth of that packet rate.

Overload was reproducible. In an unpaced 100,000-key trial with 20 XDP sender threads, TC dropped 118,485,822 of 300 million frames. A longer 300,000-key fanout run with 22 sender threads lost 52,503,139 of 1.2 billion jumbo frames. Exclude such runs from capacity claims. More sender threads also leave fewer cores for capture.

Reproduce the 100,000-key standard-frame trial from a matching release build with the [profiling setup](README.md#isolated-veth-throughput).

```bash
RUSTIFLOW_REALTIME_STATS=latency \
  uv run --no-project --with duckdb python -B docs/profiling/veth_throughput.py \
    --xdp-sender --mixed --flows 100000 --passes 4000 --frame-bytes 1514 \
    --workers 12 --senders 16 --sender-cpus 0-7,16-23 --capture-cpus 8-15,24-31 \
    --pace-gbps 150 target/standard-100k.parquet
```

### Counters under sustained load

The baseline reported 505,032,704 bulk bytes for a single 4,800,000,000-byte IPv4 UDP transfer. The branch widened these counters. A [one-flow run](README.md#one-long-udp-flow) with 21,475 passes on `4df64853` crossed the 32-bit packet boundary in 1,036.5 seconds. The one closed row contained 4,295,000,000 packets, 6,442,500,000,000 IP bytes and 6,322,240,000,000 payload bytes. Exactly one forward bulk held the full packet and IP byte totals. TC recorded zero drops.

## Userspace replay

The [initial replay series](userspace-replay.csv) compared `1483cfd9` with `4df64853` in six alternating pairs per workload. Values are median millions of events per second with observed ranges. Each run drained 20 million events, with 12 flow workers, eight sources, 512 packets per shard batch, a drain burst of 4,096 and a regular output file. Roughly half the events use TCP and half UDP. The IPv6 case uses 1,440 payload bytes, IPv4 uses 1,460. Virtual time advances at one million packets per second, so no timeout is expected. The flow count is the number of active keys. For each host and workload, the final pair's schema and rows matched in both directions with duplicate multiplicity, after subtracting the independent replay clock origins.

| CPU | IP | Keys | Baseline | Branch | Median change |
| --- | --- | ---: | ---: | ---: | ---: |
| AMD | IPv4 | 4,096 | 55.83 (54.34–56.46) | 65.76 (62.05–69.19) | +17.8% |
| AMD | IPv4 | 30,000 | 33.35 (30.72–36.16) | 50.50 (48.60–51.89) | +51.4% |
| AMD | IPv4 | 100,000 | 14.91 (14.05–15.08) | 21.15 (20.73–21.67) | +41.9% |
| AMD | IPv6 | 100,000 | 14.42 (12.27–14.96) | 20.50 (17.80–21.47) | +42.1% |
| AMD | IPv4 | 300,000 | 10.01 (9.42–10.38) | 13.62 (11.97–14.64) | +36.1% |
| Intel | IPv4 | 4,096 | 45.68 (36.87–48.73) | 57.04 (52.92–72.99) | +24.9% |
| Intel | IPv4 | 30,000 | 30.78 (28.43–35.70) | 47.01 (43.93–47.72) | +52.7% |
| Intel | IPv4 | 100,000 | 12.35 (12.15–12.89) | 19.00 (18.71–19.59) | +53.9% |
| Intel | IPv6 | 100,000 | 12.22 (12.13–12.56) | 18.45 (17.96–19.02) | +51.0% |
| Intel | IPv4 | 300,000 | 9.20 (8.85–9.31) | 12.90 (12.69–13.19) | +40.3% |

Example for one run from the repository root, with the binary and worker count fixed across arms.

```bash
target/release/rustiflow -f rustiflow --threads 12 --export-path target/100k.parquet \
  replay-bench --packets 20000000 --flows 100000 --sources 8 \
  --payload-bytes 1460 --drain-burst 4096
```


### Follow-up on nuccore

The later series in the same CSV compares the baseline against `02689efc` with the same workload. Six rounds alternated three builds. The staged column uses `--features staged-flow-lookup` and `RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP=1`. All 15 final files matched on all 203 columns after accounting for the replay clock origin.

| IP | Keys | Baseline Mpps | Release Mpps | Staged Mpps |
| --- | ---: | ---: | ---: | ---: |
| IPv4 | 4,096 | 48.60 (43.90–53.18) | 71.43 (53.46–78.96) | 72.45 (68.67–75.79) |
| IPv4 | 30,000 | 30.49 (29.39–31.95) | 48.89 (44.34–53.40) | 55.60 (52.28–65.38) |
| IPv4 | 100,000 | 12.42 (12.09–12.87) | 19.51 (18.97–20.11) | 20.77 (20.39–21.40) |
| IPv6 | 100,000 | 12.25 (11.94–12.50) | 19.19 (18.61–19.41) | 20.13 (19.68–20.23) |
| IPv4 | 300,000 | 9.08 (8.98–9.24) | 13.00 (12.51–13.20) | 13.43 (12.74–13.65) |

At 100,000 IPv4 keys, median process CPU dropped from 1,035 to 610 ns per event in the release build. Active table size matters. A small, cache-resident workload can give a misleading picture of the cost on a busy link.

## Offline files

The [storage fixture](README.md#large-offline-files) contains 20 million dual-stack UDP frames in 10,000 flows, or 6,080,000,024 bytes including pcap headers. The Ryzen filesystem uses transparent compression, so its payloads use seed 58291. The Intel fixture uses the default zero fill. Each arm on a host reads the same file, uses CPUs 0–5 with five shards and writes a regular Parquet file. The finished files have the same schema and values as the baseline, including 5,480,000,000 IP bytes in total.

The [storage series](offline-storage.csv) gives individual trials. The table shows median Mpps and the observed range. These runs compare `1483cfd9` and `4df64853`. The latter was built four ways. **Hints** adds `--features io-uring-prefetch`. **PGO** uses the default [profile-guided build](README.md#optional-profile-guided-release-build). **Combined** was trained on three generated files covering UDP, TCP and TCP resets, with `staged-flow-lookup` and `io-uring-prefetch` compiled in. Staging was off for these measurements. The combined column changes both the build and the training set.

| CPU and cache | Baseline | Release | Hints | PGO | Combined |
| --- | ---: | ---: | ---: | ---: | ---: |
| AMD, cold | 6.77 (6.73–6.83) | 9.13 (9.03–9.15) | 10.98 (10.87–11.05) | 9.56 (9.07–9.58) | 10.95 (10.93–10.96) |
| AMD, warm | 9.13 (9.08–9.19) | 17.95 (17.81–18.05) | 17.82 (17.76–17.99) | 23.72 (23.68–24.12) | 23.28 (23.14–23.39) |
| AMD, 2 GiB limit | 4.46 (4.24–6.69) | 5.87 (5.50–9.06) | 10.32 (9.94–10.77) | 6.33 (5.94–7.65) | 9.91 (9.65–10.24) |
| Intel, cold | 7.47 (7.06–7.86) | 11.74 (11.61–11.91) | 15.63 (15.53–15.74) | 14.15 (13.91–14.23) | 18.75 (18.64–18.95) |
| Intel, warm | 9.60 (9.46–9.73) | 17.28 (16.76–17.46) | 16.98 (16.69–17.26) | 23.92 (23.64–24.32) | 23.65 (23.17–24.15) |

Each row used four alternating repetitions per build, six for warm Intel. Cold runs requested eviction on the input file before each process and read 5.66 GiB according to the child's block I/O counters. Warm measurements began after two consecutive full passes without block input. All timed warm runs also recorded zero block input. The limited run used a separate systemd scope with `MemoryMax=2G` and `MemorySwapMax=0`, requesting eviction once at the start. Each trial read 5.12–5.66 GiB.

The hints overlap sixteen 512 KiB ranges with sequential reads. Cold throughput rose on both hosts. On AMD that cost CPU time, from 199 to 260 ns per packet. On Intel it fell from 277 to 234 ns. Two 4 MiB requests slowed one host during tuning. The feature remains optional. With `io_uring_setup` denied or `io_uring_enter` rejected, the ordinary reader still exported the same rows.

### Semantic checks

The offline and replay checks compared decoded values, allowing for parallel row order. Additional fixtures covered PCAP and PCAPNG byte order, timestamp resolution, truncation, TCP resets and sequence wrap, both IP families, and clean exports. Multi-shard realtime replay can assign different final expiry causes near a sweep boundary because the randomly seeded shards start sweeping at different timestamps. This also occurs between baseline runs. Use a single shard with one source to compare exact expiry causes across builds.

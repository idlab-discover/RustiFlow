# Durable Ethernet benchmark history

The campaign runner keeps a local DuckDB at `~/.local/share/rustiflow/benchmarks/history.duckdb` (or under `$XDG_DATA_HOME`). Each campaign records its UUID, UTC timestamps, idea, hypothesis, optional reference campaign, host, backend, Git revision, dirty paths, binary and harness hashes, environment overrides, NIC driver, and requested matrix. Each planned trial gets a database row before traffic starts. Metrics and failures commit after each cell. Raw reports and finalized exports live beside the database in `runs/<uuid>/`. Back up the entire directory between runs. Cargo cleanup leaves these records intact.

## Run a campaign

Install the local reader into a virtual environment. The privileged workers use the Python standard library. The SSH peer needs iproute2 and iperf3 for the UDP backend.

```bash
uv venv --python /usr/bin/python3 target/ethernet-venv
uv pip install --python target/ethernet-venv/bin/python duckdb==2.0.1
bench=(target/ethernet-venv/bin/python -B scripts/ethernet/history.py)
```

Invoke the campaign runner as the local user who owns the database and SSH configuration. The runner uses noninteractive sudo for local workers. For directly cabled ports or a dedicated local veth pair, load pktgen and use the existing host harness. The interface names identify the topology in the run record. Reserve pktgen for the campaign. [Physical setup and frame definitions](ethernet-gauntlet.md).

```bash
"${bench[@]}" run --idea 'CAIDA profile reference' \
  --hypothesis 'Both mixes reach target without ring drops' \
  --rx "$RX" --tx "$TX" --cpus "$CPUS" --rates 1 --sizes caida-a caida-b \
  --exports baseline full-parquet --seconds 15 --repeat 3
```

For split hosts, the local server runs the iperf3 receiver and RustiFlow on ingress. An unprivileged SSH command starts a bounded IPv4 UDP client on the peer, bound to its Ethernet address. SSH may use a separate management network. The test port must be available and allow TCP control and UDP data on the receiver. This backend supports fixed sizes. It uses one stable UDP tuple by default, whereas pktgen exercises many tuples. A fixed 512-byte Ethernet frame corresponds to 466 bytes of UDP payload. The sender's requested payload bitrate accounts for Ethernet overhead.

```bash
"${bench[@]}" run --idea 'Physical ingress reference' \
  --hypothesis 'Compare actual offered rate and ring drops with capture off and on' \
  --peer nuccore --peer-ip 192.168.0.100 --local-ip 192.168.0.239 \
  --rx enp5s0 --port 53317 --rates 1 --sizes min 512 mtu \
  --exports baseline basic-csv full-csv full-parquet early-parquet --seconds 5 --repeat 2
```

To send from the local machine to the peer, add `--send-to-peer` to the split-host command above. The local iperf3 server sends the test payload using reverse mode, and the peer reports UDP delivery. RustiFlow observes both directions on the local interface. The campaign records a separate outbound backend, receiver-side NIC snapshots and received UDP payload Gbit/s.

Use `--reference UUID` on a new experiment to link its hypothesis to a previous campaign. Record the observed result with `assess`. A completed benchmark and a supported hypothesis are separate fields.

```bash
"${bench[@]}" compare "$REFERENCE_UUID" "$CANDIDATE_UUID"
"${bench[@]}" assess "$CANDIDATE_UUID" inconclusive 'The offered load changed between runs.'
```

The comparison prints medians and repetition counts for overlapping completed cells, matching host, generator backend, interface names, peer addresses, duration, requested rate, size and export mode. Positive deltas indicate increases. Inspect the campaign contexts for changes in build, kernel, CPU placement and workload. Compare capture CPU and drops at comparable delivered pps. Repeat short runs before treating a difference as a regression.

## Query the records

Open DuckDB read-only between campaigns. The runner holds a write connection for the campaign. The example queries work in the DuckDB CLI or via `duckdb.connect(path, read_only=True).execute(sql).fetchall()`.

```sql
-- Find related ideas and their assessments, including incomplete experiments.
SELECT id, started, idea, hypothesis, status, verdict, assessment, reference_id
FROM campaigns WHERE idea ILIKE '%ingress%' OR hypothesis ILIKE '%ring%'
ORDER BY started DESC;

-- Recover exactly which part of the matrix ran or failed.
SELECT id, repetition, gbps, size, export_mode, status, error, artifact_dir
FROM results ORDER BY campaign_started DESC, repetition, gbps, size, export_mode;

-- Compare CPU, memory, load and loss for like cells.
SELECT id, backend, gbps, size, export_mode, count(*) AS n,
       median(offered_gbps), median(capture_cpu_pct), median(peak_rss_mib),
       max(ring_dropped)
FROM results WHERE status = 'complete' GROUP BY ALL ORDER BY id, size, export_mode;

-- Get the evidence and suggested next check for an individual trial.
SELECT diagnosis, metrics, artifact_dir FROM results
WHERE id = ? AND repetition = ? AND size = ? AND export_mode = ? AND gbps = ?;
```

| Metric | Interpretation |
| --- | --- |
| Offered Gbit/s | Sender-reported successful packets per second × nominal mean wire bytes × 8. Physical delivery also needs receiver evidence. |
| Capture CPU % | RustiFlow user + system CPU ticks during the load window. 100% is one logical CPU. The peer window includes SSH client startup and teardown. |
| Host CPU % | Busy share across all logical CPUs over that same window. Includes unrelated work and kernel networking. |
| Peak RSS MiB | Kernel high-water RSS for the RustiFlow process through exit, including mapped pages. Heap size and whole-system memory usage have different meanings. |
| Capture user/system seconds, shutdown seconds | Whole-process CPU and elapsed time from SIGINT through export flush and exit. |
| Sender/sink CPU % | iperf3's process CPU measurements on the peer and local receiver. For pktgen, generation executes in kernel threads. |
| NIC, eBPF and UDP counters | NIC deltas and eBPF counters include background ingress. iperf3 reports application sequence gaps. These measure different points in the path. |
| Export rows, benchmark shutdown rows/packets | Reads the finalized file. Filters benchmark UDP addresses and peer flow ports and counts shutdown rows, excluding cumulative early snapshots. Basic CSV omits packet counts. Long tests with flow expiration can also have final rows with other close reasons. |

The per-trial diagnosis flags observed shortfalls and suggests a test to localize them. A generator that misses target in capture-off runs limits what the run can establish about RustiFlow. Ring drops locate loss at event submission. A UDP sequence gap with zero ring drops can arise downstream of capture or upstream of the host. Use the filtered export packet count, NIC counters and sink report together before assigning a cause.

The `metrics.rx_driver_delta` object holds changed receiver ethtool counters, including driver-specific queue and pause counters. Use `index UUID` to refresh those deltas from archived snapshots. For peer trials, `--streams N` splits the same aggregate bitrate over N UDP flows.

### First local references

| Campaign UUID | Measurement |
| --- | --- |
| `7f0d408e-a152-439e-8dd3-5d67f122d572` | Nuccore to local physical ingress, 1 Gbit/s requested, three fixed sizes, five export modes, two five-second repeats |
| `47588ecc-0ae9-4abf-bc69-29d8817b1786` | Linked minimum-frame four-stream experiment, capture off and full Parquet |
| `f74f4ae8-e332-4952-b3e5-703c47f1959f` | Local veth, Linux pktgen CAIDA A and B, capture off and full Parquet |

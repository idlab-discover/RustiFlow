# Configuration

## Standard use

### User settings

Open the TUI with `rustiflow` or use one settings source before the input,
e.g. `rustiflow -f rustiflow pcap trace.pcap` or `rustiflow -c config.toml
realtime eth0 --ingress-only`. [TOML](../config.toml) uses underscore names
under `[config]` and `[output]`. Always select capture scope on the CLI.
Missing files and unknown keys fail before output opens. Check old files
for ignored options, including misspellings of `drop_contaminant_features`.
The legacy `performance_mode` alias for `packet_graph` remains valid.

* Active and idle timeouts default to 3600 and 120 seconds. Whole seconds
  must exceed the threshold. Sweeps default to 60 seconds. `--early-export`
  requires a positive interval below the active timeout. Snapshots are cumulative.
* Default output is Snappy Parquet. Implicit paths protect existing files.
  **Explicit paths can truncate files.** RustiFlow checks the capture header
  and rejects output aliases of open inputs before truncating a regular file.
  Use unique paths per process,
  `-o csv --header` for CSV or `-o print` for stdout. Use
  `--drop-contaminant-features` to omit identifiers. `--packet-graph`
  requires realtime file output without debug logging.
* `--threads` must be positive. Defaults are five workers offline or twelve for realtime and
  replay, capped by available logical CPUs.

### File rotation

`--rotate-mib 256` or `rotate_mib = 256` under `[output]` starts a numbered
series such as `flows.000001.parquet`, `flows.000002.parquet`. Extensionless
paths get a numeric suffix. Use a fresh base name on a filesystem supporting
hard links. Existing members or `.partial` files block startup. The base path
is untouched. Rotation is off by default and unavailable for stdout.

Each file repeats the requested CSV header or Parquet schema. The positive
MiB target is checked after a complete text chunk or row group, before the
Parquet footer. RustiFlow syncs and closes each file before publishing its
numbered name. A failed run can leave complete members and a `.partial` file.
Check exit status and readback. Directory changes are not synced.

### Build and state

Native Linux builds with `bpf-linker` embed standard TC objects. TC observes
both hooks unless `--ingress-only` is set. `--promiscuous` changes interface
reception and requires privileges. Use [verbs](profiling/verbs.md) only on
isolated ports because steering diverts traffic away from the kernel.

Cargo features add to [compact-biflow](profiling/experiments.md#compact-flow-state).
Use `--no-default-features` for scalar state. Add `--features compact-flow`
to that command for one-way UDP.

### Runtime inventory

Prefix each variable with `RUSTIFLOW_`.

| Setting | Default or use |
| --- | --- |
| `EBPF_DIR` | Exclusive object directory if supplied. Otherwise embedded objects first. |
| `EXPERIMENT_INGRESS` | Split TC unless selecting an [experimental backend](profiling/experiments.md#building-the-experimental-ebpf-objects) or verbs. |
| `REALTIME_SHARD_BATCH_SIZE` | 512 packets |
| `REALTIME_SHARD_QUEUE_CAPACITY`, `REALTIME_SOURCE_DISPATCH_QUEUE_CAPACITY` | 512 and 1024 batches respectively |
| `TEXT_QUEUE_CAPACITY`, `PARQUET_QUEUE_CAPACITY` | 256 rows per text encoder, direct Parquet projection unless configured |
| `REALTIME_STATS` | `1` for full instrumentation, `latency` for sampling, `bounded` for [verbs bounds](profiling/verbs.md#feature-age-bounds) |
| `PROFILE_EXPORT_BREAKDOWN`, `PROFILE_RESOURCE_SUMMARY` | Set to 1 for [profiling](profiling/README.md). Measure overhead separately. |

## Sizing event rings

Eight 64 MiB rings per family per hook require 1 GiB for ingress or
2 GiB for both. Supply peak packets/s on each family's busiest software
ring across enabled hooks. Omit `--ingress-only` for both.

```bash
python3 docs/profiling/size_event_rings.py --ingress-only --cap-mib 65 \
  --stall-ms 120 --ipv4-hot-pps 1350000 --ipv6-hot-pps 10000
```

Set `RUSTIFLOW_EXPERIMENT_RING_BYTES` to the resulting IPv4 size, IPv6 size
and total cap in bytes. Ring sizes must be powers of two of at least one
host page. Budget separately for metadata, flows and export. Smaller rings
may drop events during stalls.

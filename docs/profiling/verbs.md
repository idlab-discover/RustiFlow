# Direct host capture on mlx5

**Use an isolated receive port. Never select a management or service
interface.** Steering diverts unicast traffic addressed to the port MAC
away from the kernel, including IPv6 control packets. Use untagged
Ethernet with unfragmented IPv4 TCP/UDP/ICMP or IPv6. Promiscuity and
packet graphs are unsupported.

## Run

Linux requires a C compiler, libibverbs development headers and an mlx5
provider. Verify device mapping, port 1, raw steering, hardware clock
access, locked memory limits and `hw_counters/out_of_buffer`.
Choose a fresh output path and 1–32 queues.

```bash
cargo build --locked --release -p rustiflow --features verbs-ingress
sudo -n env RUSTIFLOW_REALTIME_STATS=bounded \
  RUST_LOG=info target/release/rustiflow --threads "$QUEUES" -f rustiflow \
  --export-path "$OUT" realtime "$RX" --backend verbs
```

The legacy `RUSTIFLOW_EXPERIMENT_INGRESS=verbs` selection still requires
`--ingress-only`. Clear this variable before selecting `--backend tc`.
Conflicting selections fail before output opens. After startup, a periodic
check of the carrier transition count, interface index, MTU and MAC fails
the run if any change. Restart capture after a link failure.

Each queue busy-polls one of the first allowed logical CPUs. Choose
affinity with `taskset`. Each registers 32768 buffers of MTU + 18 rounded
up to 256 bytes, or 48 MiB at MTU 1500. `RUSTIFLOW_VERBS_RESERVE_PER_QUEUE`
defaults to 4096 initial flow entries.

## Independent domains

```bash
sudo -n env RUST_LOG=info target/release/rustiflow -f rustiflow \
  --threads 16 -o csv --header --export-path run1 realtime \
  --backend verbs --domain independent "$RX0" "$RX1"
```

Each input has its own tables, writer and history. Input order assigns
`run1/port-0.csv`, `run1/port-1.csv` and so on. The directory must be new
(default `output`). Rotation applies per file. Console output is unsupported.
Traffic spanning ports is counted separately, including mirrored packets.
Do not use this mode to join asymmetric traffic.

The total worker budget is divided evenly with earlier inputs receiving
any remainder. Defaults allow up to twelve workers per port in aggregate,
capped by available CPUs. Each port needs 1–32 queues. Wait for
`Waiting for Ctrl-C...` with `RUST_LOG=info` before sending. Ports attach
and detach sequentially. A port error, writer failure or reported hardware
buffer miss returns nonzero. Discard partial groups.

## Multi-packet receive queues

On coherent x86-64 with mlx5 striding RQ support, try
`RUSTIFLOW_VERBS_STRIDING=1048576x64`. Use power-of-two counts from 32768
through 2097152 for 64-byte strides or 1048576 for 256-byte strides.
Budget separately for completions and flow state. Unsupported layouts
fail at startup. Exclude filler completions. Recycle a block only after
releasing all frames, including reordered packets.

## Semantics and checks

* Symmetric Toeplitz hashing includes ports for IPv4 TCP and UDP.
  Address-only hashing can overload one queue. Verify both directions.
  IPv4 fragments can bypass protocol steering, including initial fragments.
  Use a pcap containing them. RustiFlow does no reassembly.
* The pcap decoder skips unsupported traffic. TCP payload collection stays
  off. Hardware timestamps use a fixed startup offset to UTC. Watch for drift.
* Stop sending and allow delivery before Ctrl-C removes steering, drains
  completions and flushes flows. Require successful exit. Netdev RX excludes
  diverted traffic. `out_of_buffer` covers the whole port. Reconcile physical,
  received, parsed and exported test packets independently.

## Feature age bounds

On a stable port clock, `bounded` measures from the earliest arrival in a
group through flow updates plus 1 µs for truncation. `upper_us` reports
the maximum. `packets_by_bound` must sum to processed packets. Check
deferred work and export separately.

## Closely spaced packets

`RUSTIFLOW_VERBS_REORDER_NS` accepts 0 (off) through 1000000. Each queue
retains up to 64 frames between polls and preserves completion order for
ties. Hardware timestamps can regress within a flow. Sorting can change
packet order. Compare delay, `late` arrivals and `forced` early releases.
`remaining` must be zero at exit. No cross-queue ordering is guaranteed.

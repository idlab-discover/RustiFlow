# Direct host capture on mlx5

The optional Linux `verbs-ingress` build polls raw Ethernet completions on a
dedicated test port. All parsing, flow updates and export run on the host CPU.
TC remains the default.

**Use an isolated receive port.** Hardware steering diverts traffic away from
the kernel. Never select a management interface or a port carrying services.
The rules match unicast frames addressed to the port MAC for IPv4 TCP, UDP,
ICMP and all IPv6, including unicast control packets. Keep management on a
different NIC. This experiment requires `--ingress-only`, without
`--promiscuous` or the packet graph. Use ordinary untagged Ethernet.
It does not capture transit MACs, multicast or broadcast traffic.

## Run

Install the development headers for libibverbs and mlx5 (Ubuntu
`libibverbs-dev`), a C compiler and a working mlx5 provider. Check the
interface, its associated verbs device and port 1, hardware clock, and
`hw_counters/out_of_buffer`. The process needs permission to steer raw
packets, read the hardware clock and register memory. On the isolated
SLICES hosts the following ran under noninteractive sudo.

```bash
RUSTFLAGS="-C target-cpu=native" cargo build --locked --release -p rustiflow \
  --features verbs-ingress,staged-flow-lookup
sudo -n env RUSTIFLOW_EXPERIMENT_INGRESS=verbs RUSTIFLOW_REALTIME_STATS=latency \
  target/release/rustiflow --threads 16 -f rustiflow -o csv --header \
  --export-path flows.csv realtime "$RX" --ingress-only
```

Set `--threads` explicitly to a power of two from 1 to 32. Each worker polls
one receive queue on one of the first allowed logical CPUs, in ascending
order. Use `taskset` to choose that set. Busy polling uses those CPUs even
at idle. Each queue registers 32,768 buffers, each sized to MTU plus 18
bytes rounded up to 256 bytes. At MTU 1500 this costs 48 MiB per queue
before descriptors and flow state. `RUSTIFLOW_VERBS_RESERVE_PER_QUEUE`
reserves initial flow-table entries per queue (4096 by default, 0 to grow
on demand). This is a capacity hint, not a limit.

## Semantics and checks

* A symmetric Toeplitz key steers both directions to one worker. IPv4 TCP
  and UDP include ports. IPv4 ICMP and IPv6 hash addresses alone. A single
  IPv6 address pair can therefore concentrate load on one queue. The fixed
  key is suitable for a controlled lab. It provides no protection against
  deliberate queue imbalance.
* Workers decode frames with the pcap parser, skip unsupported frames, return
  completed slots, then update ordinary realtime flow tables in receive
  order. The existing flow type, lifecycle, timeouts and writer apply. The
  decoder sees entire frames, with the same padding and length conventions
  as offline Ethernet. TCP application payload collection remains off.
* Each completion carries a hardware timestamp. The provider converts raw
  ticks to the port clock. At startup the shortest of 16 bracketed clock
  reads supplies a fixed UTC offset. This preserves packet intervals. Clock
  drift affects absolute times. Keep the hardware clock stable during a run.
  Sampled latency uses the same port clock at the end of the update batch.
* Ctrl-C removes steering rules, drains completed frames and flushes open
  flows. A worker failure invalidates the run. The reported drop count is
  the change in the **port-wide** verbs out-of-buffer counter. It can include
  other users, and cannot detect every loss. The normal netdev RX packet
  count excludes diverted packets. Check physical counters, completed frames,
  parsed packets, and the final export independently.

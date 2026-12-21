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

Set `--threads` explicitly to a value from 1 to 32. Each worker polls
one receive queue on one of the first allowed logical CPUs, in ascending
order. Use `taskset` to choose that set. Busy polling uses those CPUs even
at idle. Each queue registers 32,768 buffers, each sized to MTU plus 18
bytes rounded up to 256 bytes. At MTU 1500 this costs 48 MiB per queue
before descriptors and flow state. `RUSTIFLOW_VERBS_RESERVE_PER_QUEUE`
reserves initial flow-table entries per queue (4096 by default, 0 to grow
on demand). This is a capacity hint, not a limit.

With a power-of-two worker count, the receive indirection table contains
one slot per queue. Otherwise the receiver uses the largest supported
power of two up to 1024 slots, assigning slots to queues in turn. Each
queue gets the same number of slots or one extra. This lets you leave
whole cores free for export. Compare packet counts per queue because
traffic distribution can still be uneven.

## Multi-packet receive queues

On a coherent x86-64 host with mlx5 striding RQ support for raw Ethernet,
set `RUSTIFLOW_VERBS_STRIDING=1048576x64` to let each queue receive multiple
packets per work request. The default uses ordinary provider polling and
one buffer per frame. An unsupported layout or device fails at startup.

The value selects the number of strides per queue and their width in
bytes. Use a power of two starting at 32,768. The maximum is 2,097,152 for
64-byte strides and 1,048,576 for 256-byte strides. The NIC stores each
frame in one or more adjacent strides within a
32 KiB block. A 364-byte Ethernet frame including FCS occupies six 64-byte
strides or two 256-byte strides. Unused space at the end of a block can
produce a filler completion. It contributes no packet or timestamp.

Plan for both the registered packet memory and the completion ring. For
example, `1048576x64` uses 64 MiB of packet storage per worker. On the
tested provider, the separate ring of uncompressed 64-byte completions
uses another 128 MiB. At `2097152x64` budget 128 MiB for packets and
256 MiB for completions, or about 10.5 GiB across 28 workers on the
same provider. Check the memory registration limit and leave room for
flow state and export queues. A deeper ring can absorb a short burst.
Measure feature age and sustained processing through repeated bursts
before attributing any improvement to worker throughput.

The worker owns the receive and completion rings through
[`mlx5dv_init_obj`](https://man7.org/linux/man-pages/man3/mlx5dv_init_obj.3.html).
It checks each completion and passes the original frame and hardware
timestamp through the same parser. It returns a block to the NIC only
after all its frames have been released, including any held by the
ordering window. The application still receives a completion per packet.

## Semantics and checks

* A symmetric Toeplitz key steers both directions to one worker. IPv4 TCP
  and UDP include ports. IPv4 ICMP and IPv6 hash addresses alone. A single
  IPv6 address pair can therefore concentrate load on one queue. The fixed
  key is suitable for a controlled lab. It provides no protection against
  deliberate queue imbalance.
* Workers decode frames with the pcap parser, skip unsupported frames, return
  completed slots, then update ordinary realtime flow tables in completion
  order by default. The existing flow type, lifecycle, timeouts and writer apply. The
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

## Feature age bounds

Set `RUSTIFLOW_REALTIME_STATS=bounded` with info logging to keep the usual
latency samples and also cover every processed packet. Each worker tracks
the earliest and latest arrival in a group. After the flow updates finish,
it reads the port clock and subtracts the earliest arrival. It adds 1 µs
to allow for truncation to whole microseconds. The result bounds every
packet in the group, even when completions arrive out of timestamp order.
It includes queueing and can include time spent waiting for later batches.
Check CSV completion separately.

The worker measures at a batch boundary once the group reaches 1,024
packets or spans 250 µs of arrival time. It also measures after 512 polls
without a parsed packet and at shutdown. These triggers do not cap delay.
The `Verbs age` log line reports the largest bound in `upper_us` and
counts **packets** in `packets_by_bound`. Bucket *n* starts at 2ⁿ µs,
and bucket 31 includes larger values. The bucket counts must sum to the
worker's processed packet count.

The bound assumes a stable port clock throughout the capture. A failed
group clock read, a reading earlier than an arrival in the group or a
decrease between group readings invalidates the run. Steps between
readings may go undetected. The extra clock reads and bookkeeping have
a cost, so use the same setting for comparisons.

## Closely spaced packets

The NIC may complete a packet before one with an earlier hardware timestamp
on the same queue. An ACK ending one connection can then follow the SYN of
the next connection on that tuple. To reduce these inversions, try
`RUSTIFLOW_VERBS_REORDER_NS=1024`. Its range is 0 (off) to 1,000,000 ns.

Each poller sorts the pending and newly completed descriptors by nanosecond
timestamp, preserving completion order for ties. It releases packets at
least one window behind the newest timestamp. On a quiet queue it flushes
after a full window without another completion. It retains up to 64 frames
between polls and releases the oldest first if necessary. This adds work
and delay. Measure feature age and losses with and without the window.

The per-queue log counts frames older than an already released timestamp
(`late`), frames released early to make room (`forced`) and descriptors
left at exit (`remaining`, expected zero). Ordering is local to each queue.
The window cannot infer the original order of ties or repair network loss.

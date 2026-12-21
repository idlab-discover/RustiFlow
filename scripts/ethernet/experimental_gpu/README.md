# GPU grouping probe

This Tier 1 diagnostic measures a **reduced feature set on predecoded input**.
It does no capture, packet decoding, expiration, TCP lifecycle management,
retransmission range merging or export. Use the Tier 2 controller
for full RustiFlow measurements.

## Run

Build on Linux with CUDA 13 development headers, NVRTC, a C compiler and
the NVIDIA driver library. Set `CUDA_HOME` to the toolkit prefix. The
default `CUDA_ARCH=sm_120` targets both RTX 5080 and RTX 5090. The output
binaries need only the matching GPU architecture and driver on the target.
There is no Rust dependency or change to the receiver.

```sh
# At the RustiFlow root
scripts/ethernet/experimental_gpu/build.sh
cd target/ordered-gpu
../../scripts/ethernet/experimental_gpu/check.sh

# Deploy either pair or both pairs on the measurement machine.
sha256sum probe ordered.cubin probe-wide wide.cubin
nvidia-smi --query-gpu=name,driver_version,pci.bus_id,pcie.link.gen.max,pcie.link.width.max --format=csv
for batch in 4096 16384 65536; do
    for depth in 1 2; do
        ./probe ordered.cubin 300000 6291456 3 "$batch" "$depth"
        ./probe-wide wide.cubin 300000 6291456 3 "$batch" "$depth"
    done
done
```

Arguments after the module filename give the key population, descriptors
per lap, laps, maximum batch size and number of device input slots (1 or 2).
The host pins an immutable replay corpus. The default example uses 384 MiB.
A production feed would fill reusable pinned slots and wait for upload
completion before reuse. This probe bypasses that fill cost.

The generator uses seed 42, uniform sampling with replacement over both
directions, mixed IPv4 and IPv6 TCP and UDP, the `mix-364` data sizes and
the Tier 2 `session_segment` and `build_frame` helpers. Flow ordinals start
at a random point within a 1024-packet cycle. One unpaced source has no
per-sender spacing constraint. Laps repeat the same descriptors, advancing
their timestamps. This exercises the table without modeling a continuous
TCP stream. `seen` reports observed keys. The example visits all 300,000.
A 16,384-packet batch takes about 251 µs to fill at 65.25 Mpps aggregated,
or 7.03 ms for one of 28 evenly loaded queues. The probe assumes a shared
batch and leaves host coordination out of the measurement.

## What is timed

Wall throughput includes host submission, pinned upload of 64 bytes per
packet, exact bidirectional grouping, per-key sorting, ordered updates,
slot reuse waits and final device drain. Timing starts with an empty
table after a discarded warmup batch. Two slots let one transfer overlap
the previous reduction. A single ordered compute stream owns the table.
Each row stores nine FP64 Welford series for packet length, payload and
interarrival time across the whole flow and each direction. It also stores
the full key and a rolling order digest. Rows persist across all batches.
No external traffic or host fallback runs.

| Executable and module | Row | Measurements |
| --- | ---: | --- |
| `probe ordered.cubin` | 432 B | The nine series above, with integer totals and extrema, microsecond intervals and FP64 moments |
| `probe-wide wide.cubin` | 1,376 B | FP64 totals and extrema, millisecond intervals, bulk transitions, subflows, active and idle periods, header lengths, nonempty payloads, flags, windows, duplicate ACKs and sequence discontinuities |

The wide model charges each packet for a larger mutable state. It uses
the fixed transport header lengths generated here. It tracks SYN, FIN and
payload sequence space modulo 2³². A deviation from the expected next
serial increments a discontinuity counter, including at replay seams.
It cannot distinguish a gap from a retransmission. An open bulk closes
after a direction change or a gap above one second. A run requires four
packets. The readback preserves the last in-progress bulk and active
period. Neither model closes sessions, recycles keys or emits records.
At 300k keys the wide rows alone occupy 412.8 MB of device memory.

The output is one JSON object per successful call. Stage times sum CUDA
event intervals, which can overlap. Batch latencies cover the interval
from the start of the upload on the GPU through reduction, including
dependencies on earlier batches. They exclude fill, host scheduling before
upload, final state download and validation. `drain_us` measures wall time
after the last submission until the remaining slots retire. `download_ms`
measures the final readback to pageable host memory separately.
`device_bytes` covers explicit device allocations. Driver overhead and
the context require additional memory. `upload_GBps` uses decimal bytes
per second. The descriptor payload at 65.25 Mpps requires 4.176 GB/s
upstream before readback, protocol overhead or NIC traffic.

## Ordering and checks

Like mojopps `group.mojo` and `continuation.mojo`, the device uses immutable
representatives and full endpoint comparisons. Here each key has a linked
list of batch ordinals. Atomic insertion decides ownership. One leader
restores input order using merge sort, chooses the first packet's direction
and updates the persistent row. The launch boundary protects the current
batch and previously initialized rows. Different keys can run concurrently.
A hot key still has a serial dependency chain. The one-key check deliberately
exercises this slow case. Following Flywheel's reusable-slot strategy, each
input slot waits for its last consumer before being overwritten.

The host knows the generator's tuple and direction IDs. These never reach
the device. A serial direct-index reference uses those IDs and the same
measurement formulas. It compares all row bytes after sorting by full key.
Both compilers disable floating-point contraction. This independently
checks classification, ordering, direction, state persistence and values
across devices. The build also runs fixed numerical tests of the wide
formulas. These checks do not establish parity with RustiFlow's 203-column
CSV. A failed transfer, invalid argument, capacity error or differing row
causes a nonzero exit.

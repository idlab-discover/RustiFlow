# GPU grouping probe

Tier 1, predecoded descriptors. Linux requires CUDA 13 headers, NVRTC,
the driver library and a C compiler. Set `CUDA_HOME` and `CUDA_ARCH`
(default `sm_120`). Deploy matching binaries and modules.

```sh
scripts/ethernet/experimental_gpu/build.sh
cd target/ordered-gpu
../../scripts/ethernet/experimental_gpu/check.sh
sha256sum probe ordered.cubin probe-wide wide.cubin
./probe ordered.cubin 300000 6291456 3 16384 2
./probe-wide wide.cubin 300000 6291456 3 16384 2
```

Arguments after the module give keys, descriptors per lap, laps, batch
limit and device slots (1 or 2). Seed 42 samples both directions of mixed
IPv4 and IPv6 TCP and UDP using `mix-364`. Laps repeat a pinned corpus
with new timestamps. The example pins 384 MiB.

Wall time covers 64-byte uploads, grouping by full key, restoring input
order, updates and drain. Stage timings can overlap. Batch latency starts
at device upload. Filling slots, capture, decoding, expiration, export,
final download and validation are excluded. Compare `download_ms`
separately. A hot key serializes.

The 432-byte rows track directional and total length, payload and interval
moments. Wide rows (1,376 bytes) also track bulk, activity and TCP signals.
Sequence deviations include replay seams. Neither models TCP lifecycle or
retransmission ranges. A serial reference compares sorted rows byte for
byte. Use [Tier 2](../../../docs/ethernet-gauntlet.md) for full-pipeline tests.

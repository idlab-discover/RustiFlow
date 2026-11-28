# Host Ethernet realtime gauntlet

Use two dedicated host-visible Ethernet ports on one Linux server. Cable card A directly to card B. Linux pktgen transmits via A to B's MAC. RustiFlow runs on the server and captures ingress on B. The same procedure works with other Ethernet NICs. Swap TX and RX to test the reverse path. Each rate is one-way offered Ethernet load on the negotiated link.

## Before hardware arrives

From the repo root, generate the complete matrix with Python 3. The planner has no package dependencies or device access.

```sh
python3 scripts/ethernet/gauntlet.py plan > /tmp/ethernet-cases.tsv
```

The 225 cases cross 1, 2.5, 5, 10, 20, 40, 100, 200 and 400 Gbit/s with five packet-size profiles and five capture/export modes. The first mode measures generator and NIC capacity with capture off. The others write actual files using basic CSV, full RustiFlow CSV, full RustiFlow Parquet and full Parquet with cumulative two-second early exports and a one-second expiration sweep.

| Profile | Ethernet bytes including FCS × packet share |
| --- | --- |
| min | 64 × 100% |
| 512 | 512 × 100% |
| mtu | 1518 × 100% |
| caida-a | 85 × 28%, 255 × 8%, 741 × 4%, 1286 × 14%, 1490 × 46% |
| caida-b | 81 × 43%, 248 × 13%, 753 × 4%, 1247 × 8%, 1503 × 32% |

CAIDA's April 16, 2026 100G backbone capture reports zero capture loss in both directions. We summed the IPv4 and native IPv6 total columns by size, then grouped sizes into ≤128, 129–511, 512–1023, 1024–1399 and ≥1400 bytes. Each representative size is the rounded packet-weighted bin mean. Percentages use largest-remainder rounding to 100 to match pktgen's integer mix precision. We map each representative size to a synthetic untagged frame including FCS. CAIDA's exact link overhead convention is uncertain. The sizes model the contrast between the measured directions. Traffic is synthetic IPv4 UDP, with random destination ports across roughly 64k tuples. Protocol mix, locality, TCP teardown, bursts and bidirectional timing would require separate workloads. [CAIDA statistics](https://www.caida.org/catalog/datasets/100g_trace_stats/), [histograms and source calculations](backbone-packet-size-research.md).

Target pps = target bit/s ÷ (8 × mean wire bytes). Each frame consumes an additional 8 bytes of preamble/SFD and 12 byte-times of inter-frame gap. Pktgen accepts the frame length excluding the 4-byte FCS. At 400 Gbit/s, minimum frames require 595.24 Mpps, compared with 32.51 Mpps at 1518 bytes. The runner divides pps across workers, uses one TX queue per worker, and sets pktgen's per-worker `ratep`. Integer nanosecond pacing, CPU, PCIe and queue limits can materially change the achieved rate.

## Bring up the pair

1. Identify the exact cards, ports, cable and host PCI functions. Verify Ethernet mode, carrier, negotiated speed and full duplex on both PFs with `ethtool DEV`. Confirm host PF traffic reaches the physical ports. In BlueField DPU mode an embedded switch connects the host PF to the uplink. This harness assumes that forwarding is provisioned. Record the SKU and active port configuration before treating 400 GbE as available. [NVIDIA representor model](https://docs.nvidia.com/doca/archive/doca-v1.5.5/vswitch-and-representors-model/index.html).
2. Use an otherwise idle direct cable, with neither PF bridged or forwarding the benchmark subnet. The generator supplies the peer MAC and benchmark IPs directly. Check port-level counters on both cards during the first baseline to verify cable traversal. Record PCIe width/speed, NUMA placement, CPU/IRQ affinity, RSS and storage destination. Choose generator CPUs local to TX and reserve separate CPU capacity for RX and RustiFlow.
3. Build matching eBPF objects and a release binary using the repository build commands below. Ensure `ip`, `ethtool`, Python 3 and a kernel with `CONFIG_NET_PKTGEN` are available. Load pktgen on the host. Reserve pktgen exclusively during runs because its start/stop controls apply to the entire network namespace. The runner rejects already configured pktgen devices.
4. Upstream netdev maintainers use the kernel networking kselftests, including the real-device `drivers/net/hw` suite. Its two-interface ethtool test exercises speed negotiation on a connected pair. Run applicable link/driver selftests separately during commissioning since they can change link state. The timed workload uses the kernel's pktgen interface and collects ethtool driver counters and iproute2 link statistics. [Netdev maintainer testing guidance](https://docs.kernel.org/process/maintainer-netdev.html), [upstream paired-port ethtool test](https://github.com/torvalds/linux/blob/v6.12/tools/testing/selftests/drivers/net/hw/ethtool.sh), [kernel pktgen HOWTO](https://docs.kernel.org/networking/pktgen.html).

```sh
cargo xtask ebpf-ipv4 --release && cargo xtask ebpf-ipv6 --release
cargo build --release --locked -p rustiflow
sudo modprobe pktgen
```

## Run and interpret

Set TX, RX and CPUS to the chosen dedicated PF names and comma-separated CPU IDs. Start with a low-rate baseline, then repeat the identical case with capture enabled. Use a fresh output directory per trial.

```bash
trial=(python3 scripts/ethernet/gauntlet.py run --tx "$TX" --rx "$RX" --cpus "$CPUS")
sudo "${trial[@]}" --rate 1 --size caida-b --export baseline --out target/ethernet/smoke-baseline
sudo "${trial[@]}" --rate 1 --size caida-b --export full-csv --out target/ethernet/smoke-csv
```

After commissioning, this Bash loop executes the planned matrix once. Use a fresh root for each repeat. Allow storage for the actual exports. The default traffic window is 15 seconds per case, with additional time for startup and final flush.

```bash
set -e
root=target/ethernet/repeat-1
while read -r rate size export_mode pps; do
    sudo "${trial[@]}" --rate "$rate" --size "$size" --export "$export_mode" \
        --out "$root/$rate-$size-$export_mode"
done < <(tail -n +2 /tmp/ethernet-cases.tsv)
```

Inspect `summary.json` for target and achieved pps, estimated offered wire Gbit/s, pktgen errors, sender/receiver netdev packet deltas, and RustiFlow matched, submitted and ring-dropped counts. The wire estimate uses pktgen's successful transmissions, worker timestamps and the nominal profile mean. Per-worker reports preserve actual mix counts. Confirm offered load independently with physical port TX/RX counters in the before/after ethtool reports. Driver counter names and byte accounting vary. Snapshots include drain time and any background traffic.

For each rate/size, compare the baseline to the capture trials and report the achieved fraction and any losses at each stage. If the baseline peaks below target, report the measured ceiling and leave RustiFlow capacity at the requested load undetermined. A successful process exit records trial completion. Review counters and exported rows for acceptance. Check the finalized file with a CSV or Parquet reader and compare final per-flow packet counts where the schema provides them. Early snapshots are cumulative, so summing all snapshot rows overcounts. Keep the case manifest, driver settings, capture log and output with the summary. Repeat borderline cases and reverse the physical direction before drawing a capacity conclusion.

For timestamped subsets, repeats, CPU and peak memory measurements, and queryable experiment assessments, use the [DuckDB campaign runner](benchmark-history.md).

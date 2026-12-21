# Locating capture count discrepancies

A clean shutdown reconciles TC submissions, decodes and exports. Check
wire completeness separately with a sequence-checked frame source.
These routed veth trials used split legacy TC ingress at `0dca76d5`.
For trial timings, hashes and validation logs, run
`git show ade540ec:docs/profiling/overnight-capture-accounting.md`.

## Where the counts parted

One run offered 16,000 UDP datagrams per family plus 16 deliberately unhandled Ethernet frames. An independent packet socket counted complete, sequence-checked frames after the router. Every measured run delivered exactly 16,000 IPv4 and 16,000 IPv6 reference frames with zero reference socket drops. Every count in the table was identical across all four repetitions of both arms. The table uses lower-device TC on `cap0`. GRO is the receive-side setting and GSO the sender-side setting.

| Tagging | GRO | GSO | Link RX units incl. 16 other | Link RX bytes | TC submitted IPv4 / IPv6 | File rows | First observed difference |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| Plain | off | off | 32,016 | 18,048,960 | 16,000 / 16,000 | 2 | All target counts agree |
| Plain | off | on | 2,016 | 16,488,960 | 1,000 / 1,000 | 2 | By link RX |
| Plain | on | off | 32,016 | 17,600,736 | 1,000 / 1,000 | 2 | Between link RX and TC |
| Plain | on | on | 2,016 | 16,460,736 | 1,000 / 1,000 | 2 | By link RX |
| C-tag | off | off | 32,016 | 18,048,960 | 16,000 / 16,000 | 2 | All target counts agree |
| C-tag | on | on | 2,016 | 16,460,736 | 1,000 / 1,000 | 2 | By link RX |
| S+C tags | off | off | 32,016 | 18,176,960 | 0 / 0 | 0 | Lower TC EtherType dispatch |
| S+C tags | on | on | 2,016 | 16,468,736 | 0 / 0 | 0 | By link RX, then lower TC dispatch |

Each plain or single-tag run exported 8,192,000 payload bytes per family.
The TC observer saw 16 segments per aggregated packet. Header counts and
timing changed even though payload totals matched. With stacked tags,
lower TC saw EtherType 0x8100. Moving to the innermost `tag17` interface
restored both families with offloads disabled. A separate raw pcap replay
matched all 32,000 frames with offloads on or off.

Stopping the reader isolated actual ring loss. TC matched 864,000 frames
per family. IPv4 submitted all of them. One hot 64 MiB IPv6 ring accepted
838,860 records and counted 25,140 reserve failures. After draining, the
two exported rows accounted for 1,702,860 packets.

## Counter scope and interval handling

| Observation | Source and interpretation |
| --- | --- |
| Independent frame truth | Successful UDP sends establish the offered segment count. A separate AF_PACKET receiver on the outgoing reference leg checks every family marker, unique sequence, payload body, frame size and declared IP/UDP lengths. The final packet socket statistics include its own drop count. The raw holdout uses the input pcap record census and tcpreplay success/failed/truncated/retry counts. |
| Link packets, bytes, errors, drops, missed | RTM_GETLINK `stats64.rx` via `ip -j -s -s link show dev DEV`. All traffic at this device participates. The veth measurements above show why RX packets and bytes need an explicit unit. A virtual device can expose a generic zero missed counter despite lacking a physical MAC. |
| NIC misses/no-buffer, queue packets/bytes/drops/allocation failures | Named `ethtool -S` fields, including igc `rx_missed_errors`, `rx_no_buffer_count` and `rx_queue_N_*`. Raw names survive subtraction. The sum covers the reported RX queues only when each exposes a packet delta. Aliases and possible overlapping drop reasons are kept separate. |
| Softnet | First three hexadecimal columns of `/proc/net/softnet_stat` for processed, dropped and time_squeeze. The 13th column identifies the CPU. Deltas are taken per CPU before summing. These counters include other devices and protocol processing. A squeeze counts an exhausted processing budget. |
| Parsed TC matches, submissions, ring reserve failures | The exact program IDs attached to this interface's legacy ingress hook, their referenced map IDs, ring-family names and the native per-CPU `u64` slots. `SUBMITTED_EVENT` is the kernel-truncated name for `SUBMITTED_EVENTS`. Matched equals submitted plus `DROPPED_PACKETS`. Unrecognized frames can run both classifiers and increment neither. |
| Decoded events | With existing `RUSTIFLOW_REALTIME_STATS=1`, one unique terminal event count or zero-drained message per ring, summed separately for each family. The baseline independently enforces combined decoded equals submitted after detachment and drain. Its per-family decoder reading is unknown. |
| Live userspace progress (profiling build) | SIGUSR1 samples each ingress source’s existing decoded event count and the writer’s successfully appended Parquet groups. The writer publishes cumulative rows and packet sums per family after group close. Appended groups can still be buffered. |
| Exported packets and bytes | Inotify `IN_CLOSE_WRITE` on the *regular output file*, followed by successful process exit. An independent Rust reader checks the 203-column footer and projects IP version, endpoints, protocol, packet count and IP/payload byte totals from every row. The two fixture flows can be separated from incidental flows. Early cumulative exports were disabled. |

Each snapshot records boot ID, network namespace inode, interface name/index/MAC, program/map identity and monotonic begin/end. The pair provides a lower and upper bound on source-to-source elapsed time. Real reads are sequential. Samples around a quiet sender isolate the traffic interval. With ongoing traffic, read skew and work in flight can contribute differences. The pinned binary exposes per-family source totals at shutdown. The optional profiling build also exposes live decode and row-group progress at requested barriers.

A change of boot/namespace/interface identity or backwards/overlapping sample times rejects the pair. A change of program or map ID invalidates that counter. A decrease in any link or selected driver field invalidates the corresponding source group. A decrease in a per-CPU TC slot, including one hidden by a rising sum, invalidates that map delta. A softnet CPU-set change or falling counter invalidates the softnet interval. Missing fields produce nulls. Same-identity resets followed by regrowth beyond the previous reading, complete undetected wraps and remove/recreate with identical visible identity require an external reset/maintenance epoch.

## Sampling during traffic

Bracket TC reads with two link RX reads per snapshot. For consecutive
snapshots A and B the possible delta spans `B.first − A.last` through
`B.last − A.first`. All 60 active windows disagreed with a single link
reading, yet every TC sum fit its bracket. Median width was 14,896 units.
Use quiet boundaries for exact totals. Extra instrumentation also raised
median capture CPU during sending by 12.1% in the plain off/off control.

Live Parquet counts can lag decoded packets until row groups close.
Compare packet sums after writer close. In the three-burst test, row counts
varied with expiration while all files held 89,643 IPv4 and 6,357 IPv6 packets.

Only the patched profiling binary below supports live progress checks.
Use `RUSTIFLOW_PROBE_COUNTS=1`, `RUSTIFLOW_REALTIME_STATS=1`, ingress-only
capture and info logging. Send SIGUSR1 only after the listener logs readiness.

Passive I226-V samples at 1 Gb/s showed no misses. They lacked an independent
frame count. Use the [Tier 2 procedure](../ethernet-gauntlet.md) for wire tests.

## Reproduction and diagnostic use

Use fresh output directories. The original runs used Linux 6.18 on nuccore.
Set `TRACE` to the absolute path of the raw pcap for the trace controls.
Historical input hashes are in the full report linked above.

```bash
d=docs/profiling/accounting
out=target/accounting
mkdir -p "$out"
cargo xtask ebpf-ipv4 --release
cargo xtask ebpf-ipv6 --release
cargo build --locked --profile profiling -p rustiflow --bin rustiflow
gcc -Wall -Wextra -Werror -O2 "$d/read_maps.c" -lbpf -o "$out/read_maps"
clang -O2 -g -target bpfel -Wall -Werror -c "$d/shape.bpf.c" -o "$out/shape.bpf.o"
rustc --edition=2021 "$d/read_export.rs" -L dependency=target/profiling/deps \
  --extern parquet="$(ls target/profiling/deps/libparquet-*.rlib)" -o "$out/read_export"
lab() {
  sudo -n env PYTHONDONTWRITEBYTECODE=1 bash "$d/topology.sh" taskset -c 15 python3 "$@"
}
lab "$d/run.py" headroom final-headroom --reps 4
lab "$d/run.py" paired final-paired --reps 4
lab "$d/run.py" shape final-witness --reps 1
lab "$d/run.py" vlan final-vlan --reps 1
lab "$d/run.py" background final-noise --reps 1
lab "$d/run.py" steps final-steps --reps 0
lab "$d/run.py" pressure final-pressure --groups 54000 --reps 0
lab "$d/trace.py" "$TRACE" final-trace
lab "$d/moving.py" "$out/final-trace" final-moving

# Build the diagnostic copy from the pinned tree with its own target directory.
probe="$out/probe-src"
mkdir "$probe"
git archive 0dca76d5d8dfc1235178758282ce0682bfd96b90 Cargo.toml Cargo.lock \
  rust-toolchain.toml .cargo common rustiflow xtask ebpf-ipv4 ebpf-ipv6 | tar -x -C "$probe"
git apply --directory="$probe" "$d/userspace-probe.patch"
(cd "$probe" && cargo fmt --all -- --check && \
  cargo build --locked --profile profiling -p rustiflow --bin rustiflow && \
  cargo test --locked -p rustiflow && cargo clippy --locked -p rustiflow --all-targets -- -D warnings)
lab "$d/userspace.py" "$out/final-trace" "$probe/target/profiling/rustiflow" verified-userspace
```

The shell driver owns three disposable namespaces and two veth pairs. `send0 → cap0` is the experimental hop. The capture namespace routes via `exit0 → sink0` with TX segmentation disabled on exit0 and GRO disabled on sink0. Permanent neighbors and isolated addresses constrain the traffic to those links. `UDP_SEGMENT` sends sixteen 512-byte UDP payloads per call, alternating families at 32 kpps total. The independent reference sees 554/574-byte Ethernet frames with 540/560 declared IP bytes. The sender emits one 60-byte EtherType 0x88b5 frame per 64 groups. These counts exclude FCS, preamble/SFD and interframe gap. For sender GSO, the reference verifies segments as individual frames on the outgoing hop. The incoming veth can carry the entire group in one skb.

The controller ran on CPU 15, sender on P core 4, reference on P core 5 and RustiFlow on P cores 0–3 with two flow shards, ingress only and default full RustiFlow Parquet export. The harness sets capture GRO and receive UDP GRO forwarding explicitly and sets sender GSO and TX UDP segmentation together. It saves `ethtool -k` readbacks for all four ends. Single tags use VID 17, stacked tags outer VID 9 and inner VID 17. Capture/export options and addresses were fixed across paired arms. The shape observer ran only in the separate witness/VLAN controls.

```bash
# Inspect any completed generated interval, including both family exports
python3 -B "$d/ledger.py" "$out/final-paired/1-plain-on-off-maps"
```

For an operator-supplied interval, run snapshots in the capture namespace. `--split-tc` selects the pinned split-ingress map layout. Omit it for NIC-only measurements. Access failures return partial observations with diagnostics. The optional evidence file supplies an independently verified cohort, non-target link units excluded by the classifier, and comparable drained totals. Use mixed or unknown scope when other packets cannot be separated, and leave unavailable evidence absent. Terminal export counts require non-overlapping finalized flows with early cumulative snapshots excluded.

```bash
python3 -B "$d/counters.py" snapshot "$dev" --split-tc --bracket-rx > "$out/before.json"
# Bracket the intended interval
python3 -B "$d/counters.py" snapshot "$dev" --split-tc --bracket-rx > "$out/after.json"
python3 -B "$d/counters.py" delta "$out/before.json" "$out/after.json" > "$out/delta.json"
python3 -B "$d/ledger.py" "$out/delta.json" --evidence "$out/cohort.json"
```

For the raw pcap holdout the sidecar is `{"scope":"isolated","reference_frames":{"4":29881,"6":2119},"other_link_units":0,"drained":true,"decoded":{"4":29881,"6":2119},"exported":{"4":29881,"6":2119}}`. For a live interval set `drained` to false and supply per-family `decoded` and `appended_packets` deltas. The signed interval balances are submitted minus decoded and decoded minus appended. Previously buffered work may make either balance negative. Physical passive snapshots use no sidecar. The diagnostic reports device-wide pressure separately from cohort attribution. A difference identifies the earliest observed accounting disagreement. Balanced losses and unrelated traffic can cancel, and absent hardware fields limit localization.

The physical observation used only these queries, with CPU 15 affinity for ethtool and snapshots.

```bash
dev=enp86s0
physical="$out/final-physical"
mkdir "$physical"
sudo -n taskset -c 15 ethtool "$dev" >"$physical/link.txt"
for flag in i l g k c; do
  sudo -n taskset -c 15 ethtool "-$flag" "$dev" >"$physical/$flag.txt"
done
for attr in vendor device current_link_speed current_link_width; do
  cat "/sys/class/net/$dev/device/$attr" >"$physical/pci-$attr"
done
for n in 0 1 2 3; do
  sudo -n taskset -c 15 python3 -B "$d/counters.py" snapshot "$dev" >"$physical/s$n.json"
  if (( n < 3 )); then sleep 4; fi
done
for n in 1 2 3; do
  python3 -B "$d/counters.py" delta "$physical/s$((n-1)).json" "$physical/s$n.json" >"$physical/d$n.json"
  python3 -B "$d/ledger.py" "$physical/d$n.json" >"$physical/a$n.json"
done
```

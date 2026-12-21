# RustiFlow agent guide

## Working rules

- Apply this guide first when editing Rust. Keep changes local, follow the existing
  structure and review the diff before committing one logical change at a time.
- Follow rustfmt and Clippy. Prefer exhaustive matches, named options over boolean
  flags, inline format arguments and whole-value assertions.
- Keep lifecycle and TCP teardown in `BasicFlow`, reusable measurements in
  `rustiflow/src/flows/features/` and schema decisions in each exporter.
- Keep pcap and realtime semantics aligned. Check timestamp sources, packet
  lengths and expiration with deterministic fixtures. Keep raw identifiers out
  of contamination-free exports.
- Preserve output compatibility. Update the README and examples for CLI, config
  or schema changes. See [configuration decisions](docs/configuration.md).

## Build and test

Use Linux for realtime and performance validation. With `bpf-linker` available,
`cargo build --release` embeds standard TC objects on native Linux builds.

- After Rust edits, run `cargo fmt` and the relevant `cargo test -p rustiflow`
  tests. Run `cargo check -p rustiflow` after dependency changes and check
  affected crates when editing shared code.
- For flow table or expiration changes, also run
  `cargo test -p rustiflow --features experiment-deadline-index,staged-flow-lookup`.
- For RustiFlow state changes, test the default `compact-biflow` layout and both
  [CI variants](.github/workflows/rust.yml). Run `cargo test -p rustiflow` with
  `--no-default-features` for scalar and add `--features compact-flow` for forward.
  The forward layout targets high-cardinality one-way UDP.

## Performance experiments

- **Tier 1** covers local pcap, replay, veth and 1 Gb/s home NIC checks. Label
  these results. Alternate matched builds and record CPU affinity, IP version,
  tuple count, traffic mix and output format. On `rgbcore`, capture on
  `rustiflow-t0` with peer `rustiflow-p0` in namespace `rustiflow-peer`.
- **Tier 2** is the realtime reference. Use two dedicated Linux hosts and
  [the benchmark procedure](docs/ethernet-gauntlet.md) with
  `scripts/ethernet/benchmark.py`. Check negotiated speed on both ports.
  Distinguish paced pktgen from bursts and batched eMPW, and default TC
  capture from optional direct verbs.
- Measure Gb/s and Mpps with capture off and live. Report RX misses, ring
  drops where applicable and finalized versus sent test packets after flush.
  Direct verbs bypasses the eBPF ring. Keep workload-specific tuning and
  results in [engineering notes](docs/engineering-notes.md).

## Remote machines

Use SSH only for RustiFlow work. Ask the user to provide any required remote
workspace and install any missing dependencies. If unsure whether a remote
command is appropriate, ask before running it.

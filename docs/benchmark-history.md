# Tier 1 campaign history

Use a [dedicated pair](ethernet-gauntlet.md) with pktgen loaded and reserved.
Build the release binary and both [TC objects](profiling/README.md#offline-files).
Run as the database owner. Local workers need `sudo -n`. Set `CPUS` to
comma-separated CPU numbers, with at most one worker per TX queue.

```bash
bench=(uv run --no-project --with duckdb python -B scripts/ethernet/history.py \
  --db report/benchmarks/history.duckdb)
"${bench[@]}" run --idea 'Ingress' --hypothesis 'No ring drops at 1 Gb/s' \
  --rx "$RX" --tx "$TX" --cpus "$CPUS" --rates 1 --sizes 512 mtu \
  --exports baseline full-parquet --seconds 15 --repeat 3
```

For an authorized IPv4 peer, replace `--tx` and `--cpus` with
`--peer HOST --peer-ip ADDRESS --local-ip ADDRESS --port PORT`.
Allow iperf3 TCP control and UDP data. Use fixed sizes. `--send-to-peer`
reverses traffic and captures both directions locally.

Keep the database and sibling `runs/` together and private. They include
`RUSTIFLOW_*` settings. Link runs with `--reference UUID`. Use
`compare REFERENCE CANDIDATE` for matched completed trials, check failures
and delivered rates separately, then `assess UUID VERDICT NOTE`. Exclude
cumulative snapshots. Basic CSV lacks packet counts.

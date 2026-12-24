# UNSW-NB15 feature extraction

```bash
rustiflow -f unsw-nb15 -o csv --header --export-path unsw.csv pcap trace.pcap
```

The 47 fields follow the [full dataset dictionary](https://research.unsw.edu.au/projects/unsw-nb15-dataset).
Join `attack_cat` and `Label` separately. Segmentation, ordering, timeout
and service inference affect compatibility with published rows.
`--drop-contaminant-features` removes addresses, ports, initial TCP sequences
and absolute timestamps. Derived service and connection counts remain.

## Definitions used by RustiFlow

* The first observed packet sets orientation. Each direction uses its first
  TTL or hop limit, TCP window and sequence. Missing values use zero.
  Service lookup tries destination then source. State follows observed
  handshake, traffic directions and teardown. `ct_state_ttl` uses
  [thesis algorithm 3.3](https://www.researchgate.net/publication/328784548_Designing_an_online_and_reliable_statistical_anomaly_detection_framework_for_dealing_with_large_high-speed_network_traffic).
* Bytes count IP lengths. Directional load is
  `8 × (bytes − integer mean size) / duration`, or zero at zero duration.
  Loss counts observed TCP retransmissions.
* Start and end use whole Unix seconds. Duration and matched handshake
  intervals use seconds. Directional interarrival means and population
  standard deviations use milliseconds.

### Application metadata

Offline plaintext HTTP/1.x on ports 80, 8000 and 8080 counts requests,
methods and uncompressed response body bytes. FTP on port 21 counts
commands and detects supplied USER/PASS arguments without checking acceptance.
Output omits payloads and arguments. Limits are 16 KiB per packet, 8 KiB
per header or line and 128 unmatched requests. Gaps, unsupported framing,
compression or header-only realtime capture can make values unavailable
(`-1`). Zero means observed zero or inapplicable.

### Connection windows

Offline rows count themselves and up to 99 following completed connections
across workers, sorted by end time, start time and directional five-tuple.
Timestamps retain microseconds for ordering. Buffering grows with timeout
and flow rate. If a row predates the published watermark, reorder the capture
by timestamp and rerun. Realtime and replay count up to 99 preceding
connections in export order. Snapshots never enter other rows' windows.

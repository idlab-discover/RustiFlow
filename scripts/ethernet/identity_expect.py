#!/usr/bin/env python3
"""Convert a completed tagged verbs_tx JSON stream to identity_rx expectations.

On a dedicated test port, start the receiver and wait for its ready line.
Pass 0 for mixed-streams, or the matching TCP session length. The remaining
arguments select a striding depth (0 for 2048-byte ordinary slots) and RX CPUs.

    identity_rx mlx5_0 "$TX_MAC" "$RX_MAC" 10000 65536 0 262144 0 1 2 3

Use the raw sender JSON before calibrate.py reduces counts to digests.

    verbs_tx_empw mlx5_1 "$TX_MAC" "$RX_MAC" 1518x100 10000 500000 5 \\
        mixed-streams --tagged 0 1 2 3 > tx.json
    python3 identity_expect.py < tx.json

Feed the converted text to the open receiver's stdin. It waits up to 360 s,
allows 250 ms for flight, detaches and drains. A mismatch emits JSON and exits 4.
Queue IDs are indexed by tuple, with -1 for unseen and -2 for split flows.
Reordering counts first observations below the largest data ordinal seen.
For each such pair, ordering compares directions and NIC timestamps.
An earlier timestamp on the late packet recovers that pair under timestamp
sorting. A tie cannot resolve it. A later timestamp preserves the inversion.
Controls have no tags. Their counts are checked by flags and direction only.
"""
import json
import sys


def expectations(tx):
    counts, payload = tx["counts"], tx["payload_bytes"]
    sent, session = tx["sent"], tx["session_packets"]
    if (tx["tagged"] is not True or tx["errors"] or not 0 < sent == tx["generated"] == tx["completed"]
            or tx["completion_events"] * tx["post_batch"] != sent):
        raise ValueError("expected a successful tagged sender with full completion accounting")
    if (not isinstance(counts, list) or not isinstance(payload, list)
            or not 0 < len(counts) == len(payload) <= 1200000 or len(counts) % 2
            or any(type(n) is not int or n < 0 for values in (counts, payload) for n in values)
            or sum(counts) != sent or (session and (not 32 <= session <= 4096 or session & (session - 1)))):
        raise ValueError("expected raw per-direction counts, payload bytes and a valid session length")
    flows = len(counts) // 2
    yield f"RFTX1 {flows} {session} {sent}"
    for i in range(flows):
        yield f"{counts[i]} {counts[i + flows]} {payload[i]} {payload[i + flows]}"


if __name__ == "__main__":
    try:
        for line in expectations(json.load(sys.stdin)):
            print(line)
    except (KeyError, ValueError, TypeError) as error:
        sys.exit(f"invalid sender JSON ({error})")

#!/usr/bin/env python3
"""Convert a completed tagged verbs_tx JSON stream to identity_rx expectations.

On a dedicated test port, start the receiver and wait for its ready line.
Pass 0 for mixed-streams, or the matching TCP session length. The remaining
arguments select a striding depth (0 for 2048-byte ordinary slots) and RX CPUs.

    cc -O3 -march=native -pthread -Irustiflow/src/realtime/verbs \\
        scripts/ethernet/identity_rx.c -libverbs -lmlx5 -o identity_rx
    identity_rx mlx5_0 "$TX_MAC" "$RX_MAC" 10000 65536 0 262144 0 1 2 3

Use the raw sender JSON before calibrate.py reduces counts to digests.

    verbs_tx_empw mlx5_1 "$TX_MAC" "$RX_MAC" 1518x100 10000 500000 5 \\
        mixed-streams --tagged 0 1 2 3 > tx.json
    python3 identity_expect.py < tx.json

For fixed IPv4 UDP, use udp:N with N TX workers. The limit (700000 here)
now bounds packets per TX worker. Gaps refer to that worker's packet stream.
Order is checked within each tuple and worker, since multiple workers can
send the same tuple. The eight-byte tag precedes a zero-filled payload tail.

    identity_rx mlx5_0 "$TX_MAC" "$RX_MAC" 10000 700000 udp:4 262144 0 1 2 3
    verbs_tx_empw mlx5_1 "$TX_MAC" "$RX_MAC" 64 10000 500000 5 --tagged 0 1 2 3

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

MAX_FLOWS = 1_000_000


def expectations(tx):
    counts, payload = tx["counts"], tx["payload_bytes"]
    sent, session = tx["sent"], tx["session_packets"]
    if (tx["tagged"] is not True or tx["errors"] or not 0 < sent == tx["generated"] == tx["completed"]
            or tx["completion_events"] * tx["post_batch"] != sent):
        raise ValueError("expected a successful tagged sender with full completion accounting")
    if (not isinstance(counts, list) or not isinstance(payload, list)
            or not 0 < len(counts) == len(payload) <= 2 * MAX_FLOWS
            or any(type(n) is not int or n < 0 for values in (counts, payload) for n in values)
            or sum(counts) != sent):
        raise ValueError("expected raw per-direction counts and payload bytes")
    if tx.get("udp_worker_tags"):
        workers, size = tx["workers"], tx["frame_bytes"]
        if (session or len(counts) > MAX_FLOWS or not 1 <= len(workers) <= 32 or not 64 <= size <= 9018
                or any(w["sent"] != w["completed"] or w["sent"] < 0 for w in workers)
                or sum(w["sent"] for w in workers) != sent
                or any(b != n * (size - 46) for n, b in zip(counts, payload))):
            raise ValueError("inconsistent fixed UDP transmission")
        yield f"RFTU1 {len(counts)} {len(workers)} {sent} {size}"
        yield " ".join(str(w["sent"]) for w in workers)
        for n, b in zip(counts, payload):
            yield f"{n} 0 {b} 0"
        return
    if len(counts) % 2 or (session and (not 32 <= session <= 4096 or session & (session - 1))):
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

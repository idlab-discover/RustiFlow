#!/usr/bin/env python3
"""Pipe raw tagged TX JSON through this filter into identity_rx after ready.

Use isolated, preflighted links only. See docs/ethernet-gauntlet.md.
Build with cc -O3 -march=native -pthread -Irustiflow/src/realtime/verbs
scripts/ethernet/identity_rx.c -libverbs -lmlx5 -o identity_rx (one line).
Run identity_rx without arguments for its interface. Supply raw per-worker
counts before calibrate.py replaces them with digests. Exit 4 signals a mismatch.

For fixed UDP use udp:N with N TX workers. LIMIT is per worker for
UDP, per tuple for streams. Queue -1 means unseen and -2 split.
Ordering uses first observations. Untagged TCP controls are count-only.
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

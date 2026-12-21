// Cost model for the scalar statistics updated by a mixed TCP/UDP stream.
// The probe feeds monotone microsecond timestamps and finite replay laps.
#pragma once

typedef struct {
    Samples header, window;
    Samples bulk_packets, bulk_bytes, bulk_ms;
    U64 flags[8], nonempty, zero_window, duplicates, discontinuities;
    U32 next_seq, previous_ack;
    U16 candidate_window, initial_window;
    U16 sequence_valid, candidate_valid;
} Direction;

typedef struct {
    U64 start, packets, bytes, direction;
} OpenBulk;

typedef struct {
    Direction sides[2];
    OpenBulk bulk;
    U64 subflows, active_start;
    Samples active_ms, idle_ms;
} Wide;

LOCAL void observe_tcp(Direction *d, const Packet *p) {
    for (U32 j = 0; j < 8; ++j) d->flags[j] += (p->flags >> j) & 1;
    if (!d->window.n) d->initial_window = p->window;
    add_sample(&d->window, p->window);
    d->zero_window += p->window == 0;
    // A pure ACK is a duplicate candidate until the next segment from this
    // side. One contiguous prefix suffices to detect a serial discontinuity.
    if (p->flags == 16 && !p->payload) {
        d->duplicates += d->candidate_valid && d->previous_ack == p->ack
                                         && d->candidate_window == p->window;
        d->candidate_valid = 1;
        d->candidate_window = p->window;
        d->previous_ack = p->ack;
    } else {
        d->candidate_valid = 0;
    }
    U32 length = p->payload + (p->flags & 1) + ((p->flags >> 1) & 1);
    if (length) {
        d->discontinuities += d->sequence_valid && d->next_seq != p->seq;
        d->next_seq = p->seq + length;
        d->sequence_valid = 1;
    }
}

LOCAL void close_bulk(Wide *w, U64 last) {
    OpenBulk *bulk = &w->bulk;
    if (bulk->packets < 4) return;
    Direction *d = &w->sides[bulk->direction];
    add_sample(&d->bulk_packets, (double)bulk->packets);
    add_sample(&d->bulk_bytes, (double)bulk->bytes);
    add_sample(&d->bulk_ms, (double)(last - bulk->start) / 1000.0);
}

LOCAL void observe_wide(Wide *w, const Packet *p, U64 now, U64 last, U32 reverse) {
    Direction *d = &w->sides[reverse];
    d->nonempty += p->payload != 0;
    add_sample(&d->header, p->key.proto == 6 ? 20 : 8);
    if (p->key.proto == 6) observe_tcp(d, p);

    U64 gap = now - last;
    if (!w->subflows) {
        w->subflows = 1;
        w->active_start = now;
    } else {
        w->subflows += gap > 1000000;
        if (gap > 5000000) {
            if (last > w->active_start)
                add_sample(&w->active_ms, (double)(last - w->active_start) / 1000.0);
            add_sample(&w->idle_ms, (double)gap / 1000.0);
            w->active_start = now;
        }
    }

    OpenBulk *bulk = &w->bulk;
    if (!bulk->packets || bulk->direction != reverse || gap > 1000000) {
        close_bulk(w, last);
        bulk->direction = reverse;
        bulk->start = now;
        bulk->packets = 0;
        bulk->bytes = 0;
    }
    ++bulk->packets;
    bulk->bytes += p->length;
}

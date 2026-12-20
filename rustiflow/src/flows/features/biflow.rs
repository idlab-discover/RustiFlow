//! Measurements for an ordered two-way flow with a fixed header layout.
//! The caller restores the general summaries before a gap, timestamp or
//! count overflow, or a packet requiring a different length adjustment.
use crate::packet_features::PacketFeatures;

use super::{
    header_stats::HeaderLengthStats,
    iat_stats::IATStats,
    packet_stats::PacketLengthStats,
    payload_stats::PayloadLengthStats,
    util::{FeatureStats, Moments},
};

// Extrema are offsets in microseconds. The floating-point sum and Welford
// updates still operate on each interval in milliseconds, in arrival order.
#[derive(Clone, Copy, Default)]
struct Intervals {
    moments: Moments,
    total: f64,
    min: u32,
    max: u32,
}

impl Intervals {
    fn observe(&mut self, micros: u32, count: u32) {
        self.min = if count == 1 {
            micros
        } else {
            self.min.min(micros)
        };
        self.max = self.max.max(micros);
        let millis = f64::from(micros) / 1_000.0;
        self.total += millis;
        self.moments.add(millis, count.into());
    }

    fn summary(&self, packets: u32) -> FeatureStats {
        if packets < 2 {
            return FeatureStats::new();
        }
        self.moments.summary(
            packets - 1,
            self.total,
            f64::from(self.min) / 1_000.0,
            f64::from(self.max) / 1_000.0,
        )
    }
}

#[derive(Clone, Default)]
pub(in crate::flows) struct RelativeTimes {
    aggregate: Intervals,
    direction: [Intervals; 2],
    pub(in crate::flows) counts: [u32; 2],
    first: [u32; 2],
    last: [u32; 2],
}

impl RelativeTimes {
    /// The caller checks that the new timestamp fits and the packet count
    /// can grow. Before this update, n packets imply n − 1 intervals.
    pub(in crate::flows) fn observe(&mut self, age: u32, gap: u32, d: usize) {
        let n = self.counts[0] + self.counts[1];
        if n > 0 {
            self.aggregate.observe(gap, n);
        }
        let count = self.counts[d];
        if count == 0 {
            self.first[d] = age;
        } else {
            self.direction[d].observe(age - self.last[d], count);
        }
        self.last[d] = age;
        self.counts[d] += 1;
    }

    pub(in crate::flows) fn summary(&self, start: i64) -> IATStats {
        let mut iat = IATStats::new();
        for d in 0..2 {
            if self.counts[d] > 0 {
                iat.timing.observe(start + i64::from(self.first[d]), d == 0);
                iat.timing.observe(start + i64::from(self.last[d]), d == 0);
            }
        }
        iat.iat = self.aggregate.summary(self.counts[0] + self.counts[1]);
        iat.fwd_iat = self.direction[0].summary(self.counts[0]);
        iat.bwd_iat = self.direction[1].summary(self.counts[1]);
        iat
    }
}

// Packet and payload lengths differ by a fixed offset. The extrema and
// byte totals follow exactly (u32 counts × u16 bytes fit in f64). Keep
// separate moments because floating-point rounding is position dependent.
#[derive(Clone, Default)]
struct Sizes {
    packet: Moments,
    payload: Moments,
    bytes: u64,
    min: u16,
    max: u16,
    nonempty: u32,
}

impl Sizes {
    fn repeated(n: u32, length: u16, offset: u16) -> Self {
        if n == 0 {
            return Self::default();
        }
        let payload = length - offset;
        Self {
            packet: Moments::constant(length.into()),
            payload: Moments::constant(payload.into()),
            bytes: u64::from(length) * u64::from(n),
            min: length,
            max: length,
            nonempty: if payload == 0 { 0 } else { n },
        }
    }

    fn observe(&mut self, packet: &PacketFeatures, n: u32) {
        self.packet.add(packet.length.into(), n.into());
        self.payload.add(packet.data_length.into(), n.into());
        self.bytes += u64::from(packet.length);
        self.min = if n == 1 {
            packet.length
        } else {
            self.min.min(packet.length)
        };
        self.max = self.max.max(packet.length);
        self.nonempty += u32::from(packet.data_length != 0);
    }

    fn summaries(&self, n: u32, offset: u16) -> (FeatureStats<u16>, FeatureStats<u16>) {
        if n == 0 {
            return (FeatureStats::for_u16(), FeatureStats::for_u16());
        }
        let payload = self.bytes - u64::from(n) * u64::from(offset);
        (
            self.packet
                .summary(n, self.bytes as f64, self.min, self.max),
            self.payload
                .summary(n, payload as f64, self.min - offset, self.max - offset),
        )
    }
}

#[derive(Clone, Default)]
pub(in crate::flows) struct Lengths {
    header: u8,
    offset: u16,
    // Zero length makes the caller leave the compact representation.
    first: u16,
    varying: bool,
    dir: [Sizes; 2],
    payload: Moments,
}

impl Lengths {
    pub(in crate::flows) fn accepts(&self, packet: &PacketFeatures) -> bool {
        if self.first == 0 {
            return packet.length >= packet.data_length;
        }
        packet.header_length == self.header
            && packet.length.checked_sub(packet.data_length) == Some(self.offset)
    }

    pub(in crate::flows) fn observe(
        &mut self,
        packet: &PacketFeatures,
        d: usize,
        counts: [u32; 2],
    ) {
        if !self.varying {
            if self.first == packet.length {
                return;
            }
            if self.first == 0 {
                self.header = packet.header_length;
                self.offset = packet.length - packet.data_length;
                self.first = packet.length;
                return;
            }
            self.dir = counts.map(|n| Sizes::repeated(n, self.first, self.offset));
            self.payload = Moments::constant((self.first - self.offset).into());
            self.varying = true;
        }
        self.dir[d].observe(packet, counts[d] + 1);
        self.payload.add(
            packet.data_length.into(),
            (counts[0] + counts[1] + 1).into(),
        );
    }

    pub(in crate::flows) fn restore(
        &self,
        counts: [u32; 2],
        packets: &mut PacketLengthStats,
        headers: &mut HeaderLengthStats,
        payload: &mut PayloadLengthStats,
    ) {
        let [fwd, bwd] = counts;
        let n = fwd + bwd;
        if n == 0 {
            return;
        }
        let constant;
        let sizes = if self.varying {
            &self.dir
        } else {
            constant = counts.map(|n| Sizes::repeated(n, self.first, self.offset));
            &constant
        };
        (packets.fwd_packet_len, payload.fwd_payload_len) = sizes[0].summaries(fwd, self.offset);
        (packets.bwd_packet_len, payload.bwd_payload_len) = sizes[1].summaries(bwd, self.offset);
        payload.fwd_non_zero_payload_packets = sizes[0].nonempty.into();
        payload.bwd_non_zero_payload_packets = sizes[1].nonempty.into();
        payload.payload_len = if self.varying {
            self.payload.summary(
                n,
                payload.fwd_payload_len.get_total() + payload.bwd_payload_len.get_total(),
                packets.flow_min() as u16 - self.offset,
                packets.flow_max() as u16 - self.offset,
            )
        } else {
            FeatureStats::repeated(self.first - self.offset, n.into())
        };
        *headers = HeaderLengthStats::constant(self.header, fwd.into(), bwd.into());
    }
}

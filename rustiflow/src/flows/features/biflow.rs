//! Measurements for an ordered two-way flow with a fixed header layout.
//! The caller restores the general summaries before a gap, timestamp or
//! count overflow, or a packet requiring a different length adjustment.
use crate::packet_features::PacketFeatures;

use super::{
    bulk_stats::{BulkState, BulkStats},
    header_stats::HeaderLengthStats,
    iat_stats::IATStats,
    packet_stats::PacketLengthStats,
    payload_stats::PayloadLengthStats,
    util::{FeatureStats, Moments},
};

// Extrema are offsets in microseconds. The floating-point sum and Welford
// updates still operate on each interval in milliseconds, in arrival order.
#[derive(Clone, Copy, Default)]
#[cfg_attr(feature = "gpu-fold", repr(C))]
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
#[cfg_attr(feature = "gpu-fold", repr(C))]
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

#[derive(Clone, Copy, Default)]
struct Layout {
    header: u8,
    offset: u16,
}

impl Layout {
    fn accepts(&self, packet: &PacketFeatures, first: bool) -> bool {
        if first {
            return packet.length >= packet.data_length;
        }
        packet.header_length == self.header
            && packet.length.checked_sub(packet.data_length) == Some(self.offset)
    }

    fn from_packet(packet: &PacketFeatures) -> Self {
        Self {
            header: packet.header_length,
            offset: packet.length - packet.data_length,
        }
    }
}

#[derive(Clone, Default)]
pub(in crate::flows) struct Lengths {
    layout: Layout,
    // Zero length makes the caller leave the compact representation.
    first: u16,
    varying: bool,
    dir: [Sizes; 2],
    payload: Moments,
}

impl Lengths {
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
                self.layout = Layout::from_packet(packet);
                self.first = packet.length;
                return;
            }
            self.dir = counts.map(|n| Sizes::repeated(n, self.first, self.layout.offset));
            self.payload = Moments::constant((self.first - self.layout.offset).into());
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
            constant = counts.map(|n| Sizes::repeated(n, self.first, self.layout.offset));
            &constant
        };
        (packets.fwd_packet_len, payload.fwd_payload_len) =
            sizes[0].summaries(fwd, self.layout.offset);
        (packets.bwd_packet_len, payload.bwd_payload_len) =
            sizes[1].summaries(bwd, self.layout.offset);
        payload.fwd_non_zero_payload_packets = sizes[0].nonempty.into();
        payload.bwd_non_zero_payload_packets = sizes[1].nonempty.into();
        payload.payload_len = if self.varying {
            self.payload.summary(
                n,
                payload.fwd_payload_len.get_total() + payload.bwd_payload_len.get_total(),
                packets.flow_min() as u16 - self.layout.offset,
                packets.flow_max() as u16 - self.layout.offset,
            )
        } else {
            FeatureStats::repeated(self.first - self.layout.offset, n.into())
        };
        *headers = HeaderLengthStats::constant(self.layout.header, fwd.into(), bwd.into());
    }
}

/// Statistics that can be folded together later in original arrival order.
/// Lifecycle, expiration and TCP checks remain on the live packet path.
#[derive(Clone, Default)]
#[repr(C)]
pub(in crate::flows) struct Summaries {
    pub(in crate::flows) completed_bulks: Option<Box<BulkStats>>,
    pub(in crate::flows) iat: RelativeTimes,
    pub(in crate::flows) current: Option<BulkState>,
    #[cfg(not(feature = "variable-biflow"))]
    pub(in crate::flows) lengths: Lengths,
    #[cfg(feature = "variable-biflow")]
    pub(in crate::flows) lengths: variable::Adaptive,
}

impl Summaries {
    pub(in crate::flows) fn observe(
        &mut self,
        packet: &PacketFeatures,
        fwd: bool,
        age: u32,
        gap: u32,
    ) {
        let d = usize::from(!fwd);
        let counts = self.iat.counts;
        self.iat.observe(age, gap, d);
        self.lengths.observe(packet, d, counts);
        if let Some(bulk) = BulkState::observe(&mut self.current, packet, fwd) {
            self.completed_bulks
                .get_or_insert_with(|| Box::new(BulkStats::new()))
                .finalize_bulk(bulk);
        }
    }
}

#[cfg(not(feature = "deferred-biflow"))]
pub(in crate::flows) type Measurements = Summaries;

#[cfg(not(feature = "deferred-biflow"))]
impl Summaries {
    pub(in crate::flows) fn count(&self) -> u32 {
        self.iat.counts[0] + self.iat.counts[1]
    }

    pub(in crate::flows) fn accepts(&self, packet: &PacketFeatures) -> bool {
        self.lengths.layout.accepts(packet, self.lengths.first == 0)
    }

    pub(in crate::flows) fn snapshot(&self, _start: i64) -> &Self {
        self
    }

    #[cfg(test)]
    pub(in crate::flows) fn seed_count_limit(&mut self, _start: i64) {
        self.iat.counts = [u32::MAX, 0];
    }
}

#[cfg(all(feature = "deferred-biflow", not(feature = "dense-biflow")))]
mod deferred;
#[cfg(feature = "gpu-fold")]
pub(crate) mod gpu;
#[cfg(feature = "deferred-biflow")]
mod samples;
#[cfg(feature = "variable-biflow")]
mod variable;
#[cfg(all(feature = "deferred-biflow", not(feature = "dense-biflow")))]
pub(in crate::flows) use deferred::Measurements;
#[cfg(feature = "dense-biflow")]
mod dense;
#[cfg(feature = "dense-biflow")]
pub(in crate::flows) use dense::Measurements;

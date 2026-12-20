//! A fixed packet, header and payload size needs only one count for all
//! three distributions. Keep exact Welford states once any size changes.
use super::{
    header_stats::HeaderLengthStats,
    packet_stats::PacketLengthStats,
    payload_stats::PayloadLengthStats,
    util::{FeatureStats, FlowFeature},
};
use crate::packet_features::PacketFeatures;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Sizes {
    packet: u16,
    payload: u16,
    header: u8,
}

impl From<&PacketFeatures> for Sizes {
    fn from(packet: &PacketFeatures) -> Self {
        Self {
            packet: packet.length,
            payload: packet.data_length,
            header: packet.header_length,
        }
    }
}

/// A constant prefix in both directions needs just two counts. If a
/// length changes, restore all per-direction and combined statistics
/// before adding that first distinct sample in its original order.
#[derive(Clone, Copy, Default)]
pub(crate) struct ConstantLengths {
    sizes: Sizes,
    fwd: i64,
    bwd: i64,
}

impl ConstantLengths {
    pub fn observe(&mut self, packet: &PacketFeatures, forward: bool) -> bool {
        let sample = Sizes::from(packet);
        let count = self.fwd + self.bwd;
        if count == 0 {
            self.sizes = sample;
        } else if sample != self.sizes || count >= 1 << 37 {
            return false;
        }
        let count = if forward {
            &mut self.fwd
        } else {
            &mut self.bwd
        };
        *count += 1;
        true
    }

    pub fn restore(
        self,
        packets: &mut PacketLengthStats,
        headers: &mut HeaderLengthStats,
        payload: &mut PayloadLengthStats,
    ) {
        let Self { sizes, fwd, bwd } = self;
        packets.fwd_packet_len = FeatureStats::repeated(sizes.packet, fwd);
        packets.bwd_packet_len = FeatureStats::repeated(sizes.packet, bwd);
        *headers = HeaderLengthStats::constant(sizes.header, fwd, bwd);
        payload.payload_len = FeatureStats::repeated(sizes.payload, fwd + bwd);
        payload.fwd_payload_len = FeatureStats::repeated(sizes.payload, fwd);
        payload.bwd_payload_len = FeatureStats::repeated(sizes.payload, bwd);
        payload.fwd_non_zero_payload_packets = if sizes.payload == 0 { 0 } else { fwd };
        payload.bwd_non_zero_payload_packets = if sizes.payload == 0 { 0 } else { bwd };
    }
}

#[derive(Clone)]
pub(crate) struct Summaries {
    pub packets: FeatureStats<u16>,
    pub payload: FeatureStats<u16>,
    pub headers: HeaderLengthStats,
    pub nonempty: i64,
}

impl Summaries {
    fn repeated(sizes: Sizes, n: i64) -> Self {
        Self {
            packets: FeatureStats::repeated(sizes.packet, n),
            payload: FeatureStats::repeated(sizes.payload, n),
            headers: HeaderLengthStats::constant(sizes.header, n, 0),
            nonempty: if sizes.payload == 0 { 0 } else { n },
        }
    }

    fn observe(&mut self, packet: &PacketFeatures, previous: i64) {
        self.packets.add_value(packet.length);
        self.payload.add_value(packet.data_length);
        self.headers.update(packet, true, previous);
        self.nonempty += i64::from(packet.data_length != 0);
    }
}

#[derive(Clone)]
enum Distribution {
    Constant(Sizes, i64),
    Varying(Box<Summaries>),
}

#[derive(Clone)]
pub(crate) struct ForwardLengths(Distribution);

impl ForwardLengths {
    pub fn new() -> Self {
        Self(Distribution::Constant(Sizes::default(), 0))
    }

    pub fn constant(&self) -> Option<ConstantLengths> {
        match self.0 {
            Distribution::Constant(sizes, fwd) => Some(ConstantLengths { sizes, fwd, bwd: 0 }),
            Distribution::Varying(_) => None,
        }
    }

    pub fn count(&self) -> i64 {
        match &self.0 {
            Distribution::Constant(_, n) => *n,
            Distribution::Varying(stats) => stats.packets.get_count(),
        }
    }

    pub fn observe(&mut self, packet: &PacketFeatures, previous: i64) {
        match &mut self.0 {
            Distribution::Constant(sizes, n) => {
                let sample = Sizes::from(packet);
                if *n == 0 || *sizes == sample {
                    *sizes = sample;
                    *n += 1;
                    return;
                }
                let mut stats = Box::new(Summaries::repeated(*sizes, *n));
                stats.observe(packet, previous);
                self.0 = Distribution::Varying(stats);
            }
            Distribution::Varying(stats) => stats.observe(packet, previous),
        }
    }

    pub fn summaries(&self) -> Summaries {
        match &self.0 {
            Distribution::Constant(sizes, n) => Summaries::repeated(*sizes, *n),
            Distribution::Varying(stats) => stats.as_ref().clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::row::CsvRow;

    fn fields(stats: &Summaries) -> (String, i64) {
        let mut line = String::new();
        let mut row = CsvRow::new(&mut line);
        stats.packets.write_fields(&mut row);
        stats.payload.write_fields(&mut row);
        stats.headers.write_fields(&mut row);
        (line, stats.nonempty)
    }

    #[test]
    fn lengths_expand_on_any_changed_component_after_a_constant_prefix() {
        for (length, data_length, header_length) in
            [(64, 0, 8), (65, 0, 8), (64, 1, 8), (64, 0, 12)]
        {
            let mut stats = ForwardLengths::new();
            let mut expected = Summaries {
                packets: FeatureStats::for_u16(),
                payload: FeatureStats::for_u16(),
                headers: HeaderLengthStats::new(),
                nonempty: 0,
            };
            for i in 0..30 {
                let (length, data_length, header_length) = if i < 24 {
                    (64, 0, 8)
                } else {
                    (length, data_length, header_length)
                };
                let packet = PacketFeatures {
                    length,
                    data_length,
                    header_length,
                    ..Default::default()
                };
                stats.observe(&packet, i);
                expected.observe(&packet, i);
                assert_eq!(stats.count(), i + 1);
                assert_eq!(fields(&stats.summaries()), fields(&expected));
                assert_eq!(
                    matches!(stats.0, Distribution::Constant(..)),
                    (length, data_length, header_length) == (64, 0, 8)
                );
            }
        }
    }
}

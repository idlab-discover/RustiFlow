//! A fixed packet, header and payload size needs only one count for all
//! three distributions. Keep exact Welford states once any size changes.
use super::{
    header_stats::HeaderLengthStats,
    util::{FeatureStats, FlowFeature},
};
use crate::packet_features::PacketFeatures;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Sizes {
    packet: u16,
    payload: u16,
    header: u8,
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
            headers: HeaderLengthStats::forward(sizes.header, n),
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

    pub fn count(&self) -> i64 {
        match &self.0 {
            Distribution::Constant(_, n) => *n,
            Distribution::Varying(stats) => stats.packets.get_count(),
        }
    }

    pub fn observe(&mut self, packet: &PacketFeatures, previous: i64) {
        match &mut self.0 {
            Distribution::Constant(sizes, n) => {
                let sample = Sizes {
                    packet: packet.length,
                    payload: packet.data_length,
                    header: packet.header_length,
                };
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

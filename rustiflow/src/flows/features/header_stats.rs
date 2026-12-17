use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::{
    directional_stats::DirectionalStats,
    util::{FeatureStats, FlowFeature},
};

#[derive(Clone)]
pub struct HeaderLengthStats {
    lengths: DirectionalStats,
}

impl HeaderLengthStats {
    #[cfg(feature = "compact-flow")]
    pub(super) fn forward(length: u8, count: i64) -> Self {
        Self {
            lengths: DirectionalStats::Constant {
                value: u16::from(length),
                fwd: count,
                bwd: 0,
            },
        }
    }

    pub fn new() -> Self {
        Self {
            lengths: DirectionalStats::new(),
        }
    }
}

impl FlowFeature for HeaderLengthStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        self.lengths
            .add_value(u16::from(packet.header_length), is_forward);
    }

    fn close(&mut self, _last_timestamp_us: i64, _cause: FlowExpireCause) {
        // No active state to close
    }

    fn write_fields(&self, output: &mut impl Record) {
        self.lengths.write_fields(output);
    }

    fn headers() -> String {
        format!(
            "{},{},{}",
            FeatureStats::dump_headers("header_len"),
            FeatureStats::dump_headers("fwd_header_len"),
            FeatureStats::dump_headers("bwd_header_len"),
        )
    }
}

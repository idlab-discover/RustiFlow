use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::util::{FeatureStats, FlowFeature};

#[derive(Clone)]
pub struct HeaderLengthStats {
    pub header_len: FeatureStats<u16>,
    pub fwd_header_len: FeatureStats<u16>,
    pub bwd_header_len: FeatureStats<u16>,
}

impl HeaderLengthStats {
    pub fn new() -> Self {
        HeaderLengthStats {
            header_len: FeatureStats::for_u16(),
            fwd_header_len: FeatureStats::for_u16(),
            bwd_header_len: FeatureStats::for_u16(),
        }
    }
}

impl FlowFeature for HeaderLengthStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        self.header_len.add_value(u16::from(packet.header_length));
        if is_forward {
            self.fwd_header_len
                .add_value(u16::from(packet.header_length));
        } else {
            self.bwd_header_len
                .add_value(u16::from(packet.header_length));
        }
    }

    fn close(&mut self, _last_timestamp_us: i64, _cause: FlowExpireCause) {
        // No active state to close
    }

    fn write_fields(&self, output: &mut impl Record) {
        self.header_len.write_fields(output);
        self.fwd_header_len.write_fields(output);
        self.bwd_header_len.write_fields(output);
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

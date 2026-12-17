use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::util::FlowFeature;

pub(in crate::flows) const SUBFLOW_TIMEOUT: i64 = 1_000_000; // 1s

#[derive(Clone)]
pub struct SubflowStats {
    pub subflow_count: i64,
}

impl SubflowStats {
    pub fn new() -> Self {
        SubflowStats { subflow_count: 0 }
    }
}

impl FlowFeature for SubflowStats {
    fn update(&mut self, packet: &PacketFeatures, _is_forward: bool, last_timestamp_us: i64) {
        if self.subflow_count == 0 {
            self.subflow_count = 1;
            return;
        }

        let current_ts = packet.timestamp_us;
        if (current_ts - last_timestamp_us) > SUBFLOW_TIMEOUT {
            self.subflow_count += 1;
        }
    }

    fn close(&mut self, _last_timestamp: i64, _cause: FlowExpireCause) {
        // No active state to close
    }

    fn write_fields(&self, output: &mut impl Record) {
        output.field(self.subflow_count);
    }

    fn headers() -> String {
        "subflow_count".to_string()
    }
}

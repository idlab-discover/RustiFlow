use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::util::{FeatureStats, FlowFeature};

#[derive(Clone)]
pub struct WindowSizeStats {
    pub fwd_init_window_size: u16,
    pub bwd_init_window_size: u16,
    pub window_size: FeatureStats<u16>,
    pub fwd_window_size: FeatureStats<u16>,
    pub bwd_window_size: FeatureStats<u16>,
}

impl WindowSizeStats {
    pub fn new() -> Self {
        WindowSizeStats {
            fwd_init_window_size: 0,
            bwd_init_window_size: 0,
            window_size: FeatureStats::for_u16(),
            fwd_window_size: FeatureStats::for_u16(),
            bwd_window_size: FeatureStats::for_u16(),
        }
    }
}

impl FlowFeature for WindowSizeStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        self.window_size.add_value(packet.window_size);
        if is_forward {
            if self.fwd_window_size.get_count() == 0 {
                self.fwd_init_window_size = packet.window_size;
            }
            self.fwd_window_size.add_value(packet.window_size);
        } else {
            if self.bwd_window_size.get_count() == 0 {
                self.bwd_init_window_size = packet.window_size;
            }
            self.bwd_window_size.add_value(packet.window_size);
        }
    }

    fn close(&mut self, _last_timestamp_us: i64, _cause: FlowExpireCause) {
        // No active state to close
    }

    fn write_fields(&self, output: &mut impl Record) {
        output.field(self.fwd_init_window_size);
        output.field(self.bwd_init_window_size);
        self.window_size.write_fields(output);
        self.fwd_window_size.write_fields(output);
        self.bwd_window_size.write_fields(output);
    }

    fn headers() -> String {
        format!(
            "{},{},{},{},{}",
            "fwd_init_window_size",
            "bwd_init_window_size",
            FeatureStats::dump_headers("window_size"),
            FeatureStats::dump_headers("fwd_window_size"),
            FeatureStats::dump_headers("bwd_window_size"),
        )
    }
}

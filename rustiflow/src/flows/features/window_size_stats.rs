use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::{
    directional_stats::DirectionalStats,
    util::{FeatureStats, FlowFeature},
};

#[derive(Clone)]
pub struct WindowSizeStats {
    fwd_init_window_size: Option<u16>,
    bwd_init_window_size: Option<u16>,
    windows: DirectionalStats,
}

impl WindowSizeStats {
    #[cfg(feature = "compact-biflow")]
    pub(in crate::flows) fn constant(value: u16, fwd: i64, bwd: i64) -> Self {
        Self {
            fwd_init_window_size: (fwd > 0).then_some(value),
            bwd_init_window_size: (bwd > 0).then_some(value),
            windows: DirectionalStats::Constant { value, fwd, bwd },
        }
    }

    pub fn new() -> Self {
        Self {
            fwd_init_window_size: None,
            bwd_init_window_size: None,
            windows: DirectionalStats::new(),
        }
    }
}

impl FlowFeature for WindowSizeStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        let initial = if is_forward {
            &mut self.fwd_init_window_size
        } else {
            &mut self.bwd_init_window_size
        };
        initial.get_or_insert(packet.window_size);
        self.windows.add_value(packet.window_size, is_forward);
    }

    fn close(&mut self, _last_timestamp_us: i64, _cause: FlowExpireCause) {
        // No active state to close
    }

    fn write_fields(&self, output: &mut impl Record) {
        output.field(self.fwd_init_window_size.unwrap_or_default());
        output.field(self.bwd_init_window_size.unwrap_or_default());
        self.windows.write_fields(output);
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

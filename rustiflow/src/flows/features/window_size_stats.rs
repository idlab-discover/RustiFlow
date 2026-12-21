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

    pub(in crate::flows) fn observe(&mut self, value: u16, is_forward: bool) {
        let initial = if is_forward {
            &mut self.fwd_init_window_size
        } else {
            &mut self.bwd_init_window_size
        };
        initial.get_or_insert(value);
        self.windows.add_value(value, is_forward);
    }
}

impl FlowFeature for WindowSizeStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        self.observe(packet.window_size, is_forward);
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

// Keep the three variable Welford series and both initial values in a
// single allocation. Reuse DirectionalStats for the exact update order.
#[cfg(feature = "variable-biflow")]
#[derive(Clone)]
pub(super) struct VariableWindows {
    initial: [Option<u16>; 2],
    stats: [FeatureStats<u16>; 3],
}

#[cfg(feature = "variable-biflow")]
impl VariableWindows {
    pub(super) fn from_constant(value: u16, counts: [u32; 2]) -> Self {
        Self {
            initial: counts.map(|n| (n != 0).then_some(value)),
            stats: DirectionalStats::from_constant(value, counts[0].into(), counts[1].into()),
        }
    }

    pub(super) fn observe(&mut self, value: u16, forward: bool) {
        self.initial[usize::from(!forward)].get_or_insert(value);
        DirectionalStats::observe(&mut self.stats, value, forward);
    }

    pub(super) fn snapshot(&self) -> WindowSizeStats {
        WindowSizeStats {
            fwd_init_window_size: self.initial[0],
            bwd_init_window_size: self.initial[1],
            windows: DirectionalStats::Varying(Box::new(self.stats.clone())),
        }
    }
}

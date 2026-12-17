use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::util::{FeatureStats, FlowFeature};

pub(in crate::flows) const ACTIVE_IDLE_TIMEOUT_US: i64 = 5_000_000; // 5s

#[derive(Clone)]
pub struct ActiveIdleStats {
    active_start: i64, // Microseconds since epoch
    active_end: i64,
    pub active_stats: FeatureStats,
    pub idle_stats: FeatureStats,
}

impl ActiveIdleStats {
    #[cfg(feature = "compact-flow")]
    pub(in crate::flows) fn uninterrupted(first: i64, last: i64) -> Self {
        Self {
            active_end: last,
            ..Self::new(first)
        }
    }

    pub fn new(timestamp_us: i64) -> Self {
        ActiveIdleStats {
            active_start: timestamp_us,
            active_end: timestamp_us,
            active_stats: FeatureStats::new(),
            idle_stats: FeatureStats::new(),
        }
    }
}

impl FlowFeature for ActiveIdleStats {
    fn update(&mut self, packet: &PacketFeatures, _is_forward: bool, _last_timestamp_us: i64) {
        let current_ts = packet.timestamp_us.max(self.active_end);
        let idle_gap_us = current_ts - self.active_end;

        if idle_gap_us > ACTIVE_IDLE_TIMEOUT_US {
            let active_duration_us = self.active_end - self.active_start;
            if active_duration_us > 0 {
                self.active_stats
                    .add_value(active_duration_us as f64 / 1_000.0);
            }
            self.idle_stats.add_value(idle_gap_us as f64 / 1_000.0);
            self.active_start = current_ts;
        }
        self.active_end = current_ts;
    }

    fn close(&mut self, _last_timestamp_us: i64, _cause: FlowExpireCause) {
        // If the active period is not empty, we add it to the active stats
        let duration = self.active_end - self.active_start;
        if duration > 0 {
            self.active_stats.add_value(duration as f64 / 1_000.0);
            self.active_start = self.active_end;
        }
    }

    fn write_fields(&self, output: &mut impl Record) {
        self.active_stats.write_fields(output);
        self.idle_stats.write_fields(output);
    }

    fn headers() -> String {
        format!(
            "{},{}",
            FeatureStats::dump_headers("active"),
            FeatureStats::dump_headers("idle"),
        )
    }
}

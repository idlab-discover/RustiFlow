use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::timing_stats::TimingStats;
use super::util::{FeatureStats, FlowFeature};

#[derive(Clone)]
pub struct IATStats {
    pub fwd_iat: FeatureStats,
    pub bwd_iat: FeatureStats,
    pub iat: FeatureStats,
    /// Directional ranges also hold the most recent timestamps for IAT.
    pub timing: TimingStats,
}

impl IATStats {
    pub fn new() -> Self {
        IATStats {
            fwd_iat: FeatureStats::new(),
            bwd_iat: FeatureStats::new(),
            iat: FeatureStats::new(),
            timing: TimingStats::new(),
        }
    }
}

impl FlowFeature for IATStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        let current_ts_us = packet.timestamp_us;

        let duration_ms = |last_timestamp_us: Option<i64>| {
            last_timestamp_us
                .map(|ts_us| current_ts_us.saturating_sub(ts_us).max(0) as f64 / 1_000.0)
        };

        if let Some(dur) = duration_ms(self.timing.last_timestamp_us()) {
            self.iat.add_value(dur);
        }

        let previous = self.timing.observe(current_ts_us, is_forward);
        if let Some(dur) = duration_ms(previous) {
            let stats = if is_forward {
                &mut self.fwd_iat
            } else {
                &mut self.bwd_iat
            };
            stats.add_value(dur);
        }
    }

    fn close(&mut self, last_timestamp_us: i64, cause: FlowExpireCause) {
        self.timing.close(last_timestamp_us, cause);
    }

    fn write_fields(&self, output: &mut impl Record) {
        self.iat.write_fields(output);
        self.fwd_iat.write_fields(output);
        self.bwd_iat.write_fields(output);
    }

    fn headers() -> String {
        format!(
            "{},{},{}",
            FeatureStats::dump_headers("iat"),
            FeatureStats::dump_headers("fwd_iat"),
            FeatureStats::dump_headers("bwd_iat")
        )
    }
}

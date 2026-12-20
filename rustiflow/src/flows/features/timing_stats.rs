use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::util::FlowFeature;

#[derive(Clone, Copy)]
struct TimeRange {
    first_us: i64,
    last_us: i64,
}

impl TimeRange {
    fn first_ms(self) -> f64 {
        self.first_us as f64 / 1_000.0
    }

    fn last_ms(self) -> f64 {
        self.last_us as f64 / 1_000.0
    }

    fn duration_ms(self) -> f64 {
        (self.last_us - self.first_us) as f64 / 1_000.0
    }
}

#[derive(Clone)]
pub struct TimingStats {
    fwd: Option<TimeRange>,
    bwd: Option<TimeRange>,
}

impl TimingStats {
    pub fn new() -> Self {
        Self {
            fwd: None,
            bwd: None,
        }
    }

    pub(super) fn last_timestamp_us(&self) -> Option<i64> {
        self.fwd.map(|r| r.last_us).max(self.bwd.map(|r| r.last_us))
    }

    /// Return the previous maximum in this direction for interarrival time.
    pub(in crate::flows) fn observe(&mut self, timestamp_us: i64, is_forward: bool) -> Option<i64> {
        let direction = if is_forward {
            &mut self.fwd
        } else {
            &mut self.bwd
        };
        if let Some(range) = direction {
            let previous = range.last_us;
            range.first_us = range.first_us.min(timestamp_us);
            range.last_us = previous.max(timestamp_us);
            Some(previous)
        } else {
            *direction = Some(TimeRange {
                first_us: timestamp_us,
                last_us: timestamp_us,
            });
            None
        }
    }

    pub fn first_timestamp_fwd_ms(&self) -> f64 {
        self.fwd.map_or(0.0, TimeRange::first_ms)
    }

    pub fn first_timestamp_bwd_ms(&self) -> f64 {
        self.bwd.map_or(0.0, TimeRange::first_ms)
    }

    pub fn last_timestamp_fwd_ms(&self) -> f64 {
        self.fwd.map_or(0.0, TimeRange::last_ms)
    }

    pub fn last_timestamp_bwd_ms(&self) -> f64 {
        self.bwd.map_or(0.0, TimeRange::last_ms)
    }

    pub fn get_fwd_duration(&self) -> f64 {
        self.fwd.map_or(0.0, TimeRange::duration_ms)
    }

    pub fn get_bwd_duration(&self) -> f64 {
        self.bwd.map_or(0.0, TimeRange::duration_ms)
    }
}

impl FlowFeature for TimingStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        self.observe(packet.timestamp_us, is_forward);
    }

    fn close(&mut self, _last_timestamp: i64, _cause: FlowExpireCause) {
        // No active state to close
    }

    fn write_fields(&self, output: &mut impl Record) {
        output.field(self.first_timestamp_fwd_ms());
        output.field(self.first_timestamp_bwd_ms());
        output.field(self.last_timestamp_fwd_ms());
        output.field(self.last_timestamp_bwd_ms());
        output.field(self.get_fwd_duration());
        output.field(self.get_bwd_duration());
    }

    fn headers() -> String {
        [
            "first_timestamp_fwd",
            "first_timestamp_bwd",
            "last_timestamp_fwd",
            "last_timestamp_bwd",
            "fwd_duration_ms",
            "bwd_duration_ms",
        ]
        .join(",")
    }
}

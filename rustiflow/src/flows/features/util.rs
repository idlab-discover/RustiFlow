use crate::flows::row::Record;

use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

pub trait FlowFeature: Send + Sync + Clone {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, last_timestamp: i64);

    fn close(&mut self, last_timestamp: i64, cause: FlowExpireCause);

    /// Append fields in header order.
    fn write_fields(&self, output: &mut impl Record);

    #[cfg(test)]
    fn dump(&self) -> String {
        let mut output = String::new();
        self.write_fields(&mut crate::flows::row::CsvRow::new(&mut output));
        output
    }

    fn headers() -> String
    where
        Self: Sized;
}

/// Welford updates must follow arrival order.
#[derive(Clone, Copy, Default)]
#[cfg_attr(feature = "gpu-fold", repr(C))]
pub(super) struct Moments {
    mean: f64,
    m2: f64,
}

impl Moments {
    pub(super) fn constant(mean: f64) -> Self {
        Self { mean, m2: 0.0 }
    }

    pub(super) fn add(&mut self, value: f64, count: i64) {
        let delta = value - self.mean;
        if delta == 0.0 {
            return;
        }
        self.mean += delta / count as f64;
        let delta2 = value - self.mean;
        self.m2 += delta * delta2;
    }

    #[cfg(feature = "compact-biflow")]
    pub(super) fn summary<T>(self, count: u32, total: f64, min: T, max: T) -> FeatureStats<T> {
        debug_assert_ne!(count, 0);
        FeatureStats {
            count: i64::from(count),
            total,
            min,
            max,
            moments: self,
        }
    }
}

/// Preserve input precision for extrema and use f64 for accumulation.
#[derive(Clone)]
pub struct FeatureStats<T = f64> {
    total: f64,
    min: T,
    max: T,
    moments: Moments,
    // One flow can exceed 2^32 packets before expiration.
    count: i64,
}

impl FeatureStats {
    pub fn new() -> Self {
        Self::empty(f64::MAX, f64::MIN)
    }

    pub fn dump_headers(prefix: &str) -> String {
        format!("{prefix}_total,{prefix}_mean,{prefix}_std,{prefix}_max,{prefix}_min")
    }
}

impl FeatureStats<u16> {
    pub fn for_u16() -> Self {
        Self::empty(u16::MAX, u16::MIN)
    }

    pub(super) fn repeated(value: u16, count: i64) -> Self {
        if count == 0 {
            return Self::for_u16();
        }
        Self {
            count,
            total: f64::from(value) * count as f64,
            moments: Moments::constant(f64::from(value)),
            min: value,
            max: value,
        }
    }
}

impl<T: Copy + PartialOrd + Into<f64>> FeatureStats<T> {
    fn empty(min: T, max: T) -> Self {
        Self {
            total: 0.0,
            min,
            max,
            moments: Moments::default(),
            count: 0,
        }
    }

    pub fn get_total(&self) -> f64 {
        self.total
    }

    pub fn get_min(&self) -> f64 {
        if self.count > 0 {
            self.min.into()
        } else {
            0.0
        }
    }

    pub fn get_max(&self) -> f64 {
        if self.count > 0 {
            self.max.into()
        } else {
            0.0
        }
    }

    pub fn get_mean(&self) -> f64 {
        self.moments.mean
    }

    pub fn get_std(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            (self.moments.m2 / self.count as f64).sqrt()
        }
    }

    pub fn get_count(&self) -> i64 {
        self.count
    }

    fn update_min(&mut self, value: T) {
        if value < self.min {
            self.min = value;
        }
    }

    fn update_max(&mut self, value: T) {
        if value > self.max {
            self.max = value;
        }
    }

    pub fn add_value(&mut self, value: T) {
        self.update_min(value);
        self.update_max(value);
        let value = value.into();
        self.total += value;
        self.count += 1;
        self.moments.add(value, self.count);
    }

    pub fn write_fields(&self, output: &mut impl Record) {
        output.field(self.get_total());
        output.field(self.get_mean());
        output.field(self.get_std());
        output.field(self.get_max());
        output.field(self.get_min());
    }
}

/// Zero for a zero denominator.
pub fn safe_div(numerator: f64, denominator: f64) -> f64 {
    if denominator == 0.0 {
        0.0
    } else {
        numerator / denominator
    }
}

/// Zero for a zero denominator.
pub fn safe_div_int(numerator: i64, denominator: i64) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 / denominator as f64
    }
}

/// Zero for zero duration.
pub fn safe_per_second_rate(value: f64, duration_usec: f64) -> f64 {
    safe_div(value, duration_usec / 1_000_000.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::features::packet_stats::PacketLengthStats;

    #[test]
    fn samples_at_the_current_mean_still_weight_later_updates() {
        let mut stats = FeatureStats::for_u16();
        for value in [0, 4, 2, 2, 12] {
            stats.add_value(value);
        }
        assert_eq!(
            (
                stats.count,
                stats.total,
                stats.min,
                stats.max,
                stats.moments.mean,
                stats.moments.m2
            ),
            (5, 20.0, 0, 12, 4.0, 88.0)
        );
    }

    #[test]
    fn packet_counts_cross_the_32_bit_boundary() {
        let mut lengths = PacketLengthStats::new();
        let mut sample = FeatureStats::for_u16();
        sample.add_value(64);
        sample.count = i64::from(u32::MAX);
        sample.total = 64.0 * f64::from(u32::MAX);
        lengths.fwd_packet_len = sample;
        lengths.bwd_packet_len.add_value(64);
        assert_eq!(lengths.flow_count(), 1 << 32);
        lengths.fwd_packet_len.add_value(64);
        assert_eq!(
            (
                lengths.flow_count(),
                lengths.flow_mean(),
                lengths.flow_std()
            ),
            ((1 << 32) + 1, 64.0, 0.0),
        );
    }
}

use super::util::FeatureStats;
use crate::flows::row::Record;

/// Measurements for the whole flow and each direction. Fixed-width headers
/// and unchanged advertised windows can use a single sample with two counts.
/// Allocate all three Welford states together when a value changes.
#[derive(Clone)]
pub(super) enum DirectionalStats {
    Constant { value: u16, fwd: i64, bwd: i64 },
    Varying(Box<[FeatureStats<u16>; 3]>),
}

impl DirectionalStats {
    pub(super) fn new() -> Self {
        Self::Constant {
            value: 0,
            fwd: 0,
            bwd: 0,
        }
    }

    pub(super) fn from_constant(value: u16, fwd: i64, bwd: i64) -> [FeatureStats<u16>; 3] {
        [fwd + bwd, fwd, bwd].map(|count| FeatureStats::repeated(value, count))
    }

    pub(super) fn add_value(&mut self, sample: u16, forward: bool) {
        match self {
            Self::Constant { value, fwd, bwd } => {
                if *value == sample || *fwd + *bwd == 0 {
                    *value = sample;
                    let count = if forward { fwd } else { bwd };
                    *count += 1;
                    return;
                }
                // Restore the exact prefix before observing the first different sample.
                let mut stats = Box::new(Self::from_constant(*value, *fwd, *bwd));
                Self::observe(&mut stats, sample, forward);
                *self = Self::Varying(stats);
            }
            Self::Varying(stats) => Self::observe(stats, sample, forward),
        }
    }

    pub(super) fn observe(
        [flow, fwd, bwd]: &mut [FeatureStats<u16>; 3],
        value: u16,
        forward: bool,
    ) {
        flow.add_value(value);
        let direction = if forward { fwd } else { bwd };
        direction.add_value(value);
    }

    pub(super) fn write_fields(&self, output: &mut impl Record) {
        let expanded;
        let stats = match self {
            Self::Constant { value, fwd, bwd } => {
                expanded = Self::from_constant(*value, *fwd, *bwd);
                &expanded
            }
            Self::Varying(stats) => stats.as_ref(),
        };
        for summary in stats {
            summary.write_fields(output);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::row::CsvRow;

    #[test]
    fn directional_stats_preserve_empty_and_constant_prefixes_on_promotion() {
        for value in [0, 20, 32, u16::MAX] {
            for reverse_at in [0, 8, 24, 25, 30] {
                let mut stats = DirectionalStats::new();
                let mut all = FeatureStats::for_u16();
                let mut forward = FeatureStats::for_u16();
                let mut reverse = FeatureStats::for_u16();
                let samples = std::iter::repeat_n(value, 24).chain([8, 0, 65535, value, 12]);
                for (i, sample) in samples.enumerate() {
                    let fwd = i < reverse_at;
                    stats.add_value(sample, fwd);
                    all.add_value(sample);
                    let direction = if fwd { &mut forward } else { &mut reverse };
                    direction.add_value(sample);

                    let mut actual = String::new();
                    let mut expected = String::new();
                    stats.write_fields(&mut CsvRow::new(&mut actual));
                    let mut row = CsvRow::new(&mut expected);
                    for summary in [&all, &forward, &reverse] {
                        summary.write_fields(&mut row);
                    }
                    assert_eq!(actual, expected);
                }
            }
        }
    }
}

//! Sample the age of live events when their batch has updated the flow
//! table. The elapsed time includes waiting in the ring and both queues.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use super::{read_clock_us, PacketFeatures};

// Coprime to the usual power-of-two batch sizes. The sample walks across
// a full batch instead of always measuring its last packet.
const STRIDE: usize = 1021;
const BUCKETS: usize = 32;

// Each worker writes its own count. Keep other workers off the same line.
#[repr(align(64))]
#[derive(Default)]
struct Completed(AtomicU64);

pub(super) struct CaptureLatency {
    realtime_offset_us: i64,
    completed: Box<[Completed]>,
    histogram: [AtomicU64; BUCKETS],
    maximum_us: AtomicU64,
}

impl CaptureLatency {
    pub(super) fn new(shards: usize, realtime_offset_us: i64) -> Self {
        Self {
            realtime_offset_us,
            completed: (0..shards).map(|_| Completed::default()).collect(),
            histogram: Default::default(),
            maximum_us: AtomicU64::new(0),
        }
    }

    pub(super) fn record(&self, shard: usize, previous: u64, batch: &[PacketFeatures]) {
        self.record_with_clock(shard, previous, batch, || {
            read_clock_us(libc::CLOCK_MONOTONIC)
        });
    }

    pub(super) fn record_with_clock(
        &self,
        shard: usize,
        previous: u64,
        batch: &[PacketFeatures],
        now_us: impl FnOnce() -> anyhow::Result<i64>,
    ) {
        self.completed[shard]
            .0
            .store(previous + batch.len() as u64, Relaxed);
        // Sample by packet count. Sampling the first packet of every batch
        // would overrepresent quiet rings and very short drains.
        let skip = STRIDE - 1 - (previous % STRIDE as u64) as usize;
        if skip >= batch.len() {
            return;
        }
        if let Ok(now) = now_us() {
            self.sample(&batch[skip..], now);
        }
    }

    fn sample(&self, packets: &[PacketFeatures], now_us: i64) {
        let now = now_us + self.realtime_offset_us;
        for packet in packets.iter().step_by(STRIDE) {
            let age = now.saturating_sub(packet.timestamp_us).max(0) as u64;
            let bucket = (age.max(1).ilog2() as usize).min(BUCKETS - 1);
            self.histogram[bucket].fetch_add(1, Relaxed);
            self.maximum_us.fetch_max(age, Relaxed);
        }
    }

    pub(super) fn completed(&self) -> u64 {
        self.completed.iter().map(|n| n.0.load(Relaxed)).sum()
    }

    pub(super) fn log(&self, before_detach: u64) {
        let histogram = self.histogram.each_ref().map(|n| n.load(Relaxed));
        let samples: u64 = histogram.iter().sum();
        let maximum = self.maximum_us.load(Relaxed);
        let remaining = self.completed() - before_detach;
        log::info!(
            "Realtime feature updates before_detach={before_detach} during_shutdown={remaining} \
             stride={STRIDE} samples={samples} max_age_us={maximum} age_us_log2={histogram:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_cross_batch_boundaries_and_use_the_event_clock() {
        let stats = CaptureLatency::new(2, 1_000);
        let mut packets: Vec<_> = std::iter::repeat_with(PacketFeatures::default)
            .take(2 * STRIDE + 5)
            .collect();
        stats.record(0, 0, &packets[..STRIDE - 1]);
        stats.record(1, 0, &packets[..1]);
        assert_eq!(stats.completed(), STRIDE as u64);
        assert_eq!(
            stats.histogram.each_ref().map(|n| n.load(Relaxed)),
            [0; BUCKETS]
        );
        stats.record(0, STRIDE as u64 - 1, &packets[STRIDE - 1..]);
        assert_eq!(stats.completed(), packets.len() as u64 + 1);
        assert_eq!(
            stats.histogram.iter().map(|n| n.load(Relaxed)).sum::<u64>(),
            2
        );

        let stats = CaptureLatency::new(1, 1_000);
        packets[0].timestamp_us = 1_017;
        packets[STRIDE].timestamp_us = 1_050;
        packets[2 * STRIDE].timestamp_us = 1_035;
        stats.sample(&packets, 49);
        let mut expected = [0; BUCKETS];
        expected[0] = 1;
        expected[3] = 1;
        expected[5] = 1;
        assert_eq!(
            stats.histogram.each_ref().map(|n| n.load(Relaxed)),
            expected
        );
        assert_eq!(stats.maximum_us.load(Relaxed), 32);
    }
}

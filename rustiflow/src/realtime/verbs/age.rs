//! Conservative feature age for every parsed packet. One clock read after
//! processing a group bounds the delay of all of its packets, including
//! earlier batches and any packet that completed out of timestamp order.
use super::PacketFeatures;
use anyhow::ensure;

const PACKETS: u64 = 1024;
const SPAN_US: i64 = 250;
const IDLE_POLLS: u32 = 512;

#[derive(Default)]
pub(super) struct AgeBounds {
    pending: u64,
    earliest: i64,
    latest: i64,
    idle: u32,
    last_read: Option<i64>,
    groups: u64,
    maximum_us: u64,
    packets_by_bound: [u64; 32],
}

impl AgeBounds {
    pub(super) fn observe(
        &mut self,
        batch: &[PacketFeatures],
        now: impl FnOnce() -> anyhow::Result<i64>,
    ) -> anyhow::Result<()> {
        if let Some(first) = batch.first() {
            if self.pending == 0 {
                self.earliest = first.timestamp_us;
                self.latest = first.timestamp_us;
            }
            for packet in batch {
                self.earliest = self.earliest.min(packet.timestamp_us);
                self.latest = self.latest.max(packet.timestamp_us);
            }
            self.pending += batch.len() as u64;
            self.idle = 0;
            if self.pending < PACKETS && self.latest.saturating_sub(self.earliest) < SPAN_US {
                return Ok(());
            }
        } else {
            if self.pending == 0 {
                return Ok(());
            }
            self.idle += 1;
            if self.idle < IDLE_POLLS {
                return Ok(());
            }
        }
        self.measure(now)
    }

    pub(super) fn measure(
        &mut self,
        now: impl FnOnce() -> anyhow::Result<i64>,
    ) -> anyhow::Result<()> {
        if self.pending == 0 {
            return Ok(());
        }
        let now = now()?;
        ensure!(
            now >= self.latest && self.last_read.is_none_or(|previous| now >= previous),
            "hardware clock moved backwards or preceded an arrival"
        );
        // Both event and completion times are truncated to whole microseconds.
        let upper_us = now.abs_diff(self.earliest).saturating_add(1);
        let bucket = (upper_us.ilog2() as usize).min(self.packets_by_bound.len() - 1);
        self.packets_by_bound[bucket] += self.pending;
        self.maximum_us = self.maximum_us.max(upper_us);
        self.groups += 1;
        self.last_read = Some(now);
        self.pending = 0;
        Ok(())
    }

    pub(super) fn log(&self, index: usize, processed: u64) -> anyhow::Result<()> {
        let packets: u64 = self.packets_by_bound.iter().sum();
        ensure!(
            packets == processed,
            "incomplete age bounds for queue {index}"
        );
        log::info!(
            "Verbs age queue={index} packets={packets} groups={} upper_us={} packets_by_bound={:?}",
            self.groups,
            self.maximum_us,
            self.packets_by_bound
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn packet(timestamp_us: i64) -> PacketFeatures {
        PacketFeatures {
            timestamp_us,
            ..Default::default()
        }
    }

    #[test]
    fn bounds_out_of_order_batches_and_flushes_the_tail() {
        let mut ages = AgeBounds::default();
        ages.observe(&[packet(45), packet(30)], || unreachable!())
            .unwrap();
        ages.observe(&[packet(20), packet(275)], || Ok(300))
            .unwrap();
        ages.observe(&[packet(312)], || unreachable!()).unwrap();
        ages.measure(|| Ok(312)).unwrap();
        ages.measure(|| unreachable!()).unwrap();
        let mut expected = [0; 32];
        expected[8] = 4;
        expected[0] = 1;
        assert_eq!(
            (ages.packets_by_bound, ages.maximum_us, ages.groups),
            (expected, 281, 2)
        );
        ages.log(0, 5).unwrap();
    }

    #[test]
    fn measures_busy_and_quiet_groups_without_polling_an_empty_clock() {
        let mut ages = AgeBounds::default();
        let batch: Vec<_> = (0..PACKETS).map(|_| packet(100)).collect();
        ages.observe(&batch, || Ok(108)).unwrap();
        ages.observe(&[packet(109)], || unreachable!()).unwrap();
        for _ in 1..IDLE_POLLS {
            ages.observe(&[], || unreachable!()).unwrap();
        }
        ages.observe(&[], || Ok(110)).unwrap();
        ages.observe(&[], || unreachable!()).unwrap();
        let mut expected = [0; 32];
        expected[3] = PACKETS;
        expected[1] = 1;
        assert_eq!(
            (ages.packets_by_bound, ages.maximum_us, ages.groups),
            (expected, 9, 2)
        );
        ages.log(1, PACKETS + 1).unwrap();
    }

    #[test]
    fn rejects_inconsistent_clock_and_incomplete_counts() {
        let mut ages = AgeBounds::default();
        ages.observe(&[packet(2)], || unreachable!()).unwrap();
        assert!(ages.measure(|| Ok(1)).is_err());
        assert!(ages.measure(|| anyhow::bail!("read failed")).is_err());
        ages.measure(|| Ok(5)).unwrap();
        ages.observe(&[packet(3)], || unreachable!()).unwrap();
        assert!(ages.measure(|| Ok(4)).is_err());
        assert!(ages.log(0, 2).is_err());
    }
}

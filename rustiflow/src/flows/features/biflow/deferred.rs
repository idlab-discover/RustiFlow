//! Defer only measurements that need a gap, length and direction. A packet
//! can still terminate or expire its flow immediately. The fixed-size batch
//! is local to one flow, so no queue, sort or timer is needed. A live age
//! measurement covers recording the sample, including any fold it triggers.
//! Up to 15 samples per tuple may still await arithmetic until a later
//! packet, snapshot, expiration or shutdown. No timestamp is rounded.
use super::{Layout, PacketFeatures, Summaries};
use std::borrow::Cow;

const BATCH: usize = 16;
const GAP_BITS: u32 = 20;
const GAP_MASK: u32 = (1 << GAP_BITS) - 1;
const LENGTH_MASK: u32 = (1 << (31 - GAP_BITS)) - 1;
const FORWARD: u32 = 1 << 31;

#[derive(Clone, Default)]
pub(in crate::flows) struct Measurements {
    folded: Option<Box<Summaries>>,
    batch: Batch,
    count: u32,
}

#[derive(Clone, Default)]
struct Batch {
    samples: [u32; BATCH],
    layout: Layout,
    len: u8,
}

impl Batch {
    fn fold_into(&self, start: i64, out: &mut Summaries) {
        let [fwd, bwd] = out.iat.last;
        let mut age = fwd.max(bwd);
        let mut packet = PacketFeatures {
            header_length: self.layout.header,
            ..Default::default()
        };
        for &sample in &self.samples[..usize::from(self.len)] {
            let gap = sample & GAP_MASK;
            age += gap;
            packet.timestamp_us = start + i64::from(age);
            packet.length = ((sample >> GAP_BITS) & LENGTH_MASK) as u16;
            packet.data_length = packet.length - self.layout.offset;
            out.observe(&packet, sample & FORWARD != 0, age, gap);
        }
    }
}

impl Measurements {
    pub(in crate::flows) fn count(&self) -> u32 {
        self.count
    }

    pub(in crate::flows) fn accepts(&self, packet: &PacketFeatures) -> bool {
        self.batch.layout.accepts(packet, self.count == 0)
    }

    pub(in crate::flows) fn observe(
        &mut self,
        packet: &PacketFeatures,
        fwd: bool,
        age: u32,
        gap: u32,
    ) {
        if self.count == 0 {
            self.batch.layout = Layout::from_packet(packet);
        }
        self.count += 1;
        let length = u32::from(packet.length);
        if length > LENGTH_MASK || gap > GAP_MASK {
            // Keep the full u16 length and exact timestamp for jumbo frames.
            self.flush(packet.timestamp_us - i64::from(age))
                .observe(packet, fwd, age, gap);
            return;
        }
        self.batch.samples[usize::from(self.batch.len)] =
            gap | (length << GAP_BITS) | (u32::from(fwd) << 31);
        self.batch.len += 1;
        if usize::from(self.batch.len) == BATCH {
            self.flush(packet.timestamp_us - i64::from(age));
        }
    }

    fn flush(&mut self, start: i64) -> &mut Summaries {
        let out = self.folded.get_or_insert_default();
        self.batch.fold_into(start, out);
        self.batch.len = 0;
        out
    }

    /// The caller can inspect an active flow multiple times. Fold the tail
    /// into a private copy without modifying or recounting live samples.
    pub(in crate::flows) fn snapshot(&self, start: i64) -> Cow<'_, Summaries> {
        if let Some(out) = self.folded.as_deref().filter(|_| self.batch.len == 0) {
            return Cow::Borrowed(out);
        }
        let mut out = self.folded.as_deref().cloned().unwrap_or_default();
        self.batch.fold_into(start, &mut out);
        Cow::Owned(out)
    }

    #[cfg(test)]
    pub(in crate::flows) fn seed_count_limit(&mut self, start: i64) {
        self.flush(start).iat.counts = [u32::MAX, 0];
        self.count = u32::MAX;
    }
}

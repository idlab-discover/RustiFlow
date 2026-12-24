//! Age covers recording each sample. Up to 15 await arithmetic until a fold or export.
use super::{samples, Layout, PacketFeatures, Summaries};
use std::borrow::Cow;

const BATCH: usize = 16;
#[derive(Clone, Default)]
pub(in crate::flows) struct Measurements {
    #[cfg(not(feature = "gpu-fold"))]
    folded: Option<Box<Summaries>>,
    #[cfg(feature = "gpu-fold")]
    pub(in crate::flows) folded: super::gpu::Storage<Box<Summaries>>,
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
    fn pending(&self) -> &[u32] {
        &self.samples[..usize::from(self.len)]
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
        let Some(sample) = samples::pack(packet.length, gap, fwd) else {
            self.flush(packet.timestamp_us - i64::from(age))
                .observe(packet, fwd, age, gap);
            return;
        };
        self.batch.samples[usize::from(self.batch.len)] = sample;
        self.batch.len += 1;
        if usize::from(self.batch.len) == BATCH {
            #[cfg(feature = "gpu-fold")]
            if self
                .folded
                .submit(self.batch.layout, &self.batch.samples, None)
            {
                self.batch.len = 0;
                return;
            }
            self.flush(packet.timestamp_us - i64::from(age));
        }
    }

    fn flush(&mut self, start: i64) -> &mut Summaries {
        #[cfg(not(feature = "gpu-fold"))]
        let out = self.folded.get_or_insert_default();
        #[cfg(feature = "gpu-fold")]
        let out = self.folded.cpu(start);
        samples::fold(self.batch.pending(), self.batch.layout, start, out);
        self.batch.len = 0;
        out
    }

    pub(in crate::flows) fn snapshot(&self, start: i64) -> Cow<'_, Summaries> {
        #[cfg(feature = "gpu-fold")]
        return self
            .folded
            .snapshot(self.batch.pending(), self.batch.layout, start);
        #[cfg(not(feature = "gpu-fold"))]
        samples::snapshot(
            self.batch.pending(),
            self.batch.layout,
            start,
            self.folded.as_deref(),
        )
    }

    #[cfg(test)]
    pub(in crate::flows) fn seed_count_limit(&mut self, start: i64) {
        self.flush(start).iat.counts = [u32::MAX, 0];
        self.count = u32::MAX;
    }
}

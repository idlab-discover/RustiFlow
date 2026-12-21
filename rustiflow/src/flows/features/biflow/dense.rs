//! The cold summary already belongs to the flow. Keep eight pending
//! samples inline and apply the ninth directly from its packet descriptor.
use super::{samples, Layout, PacketFeatures, Summaries};
use std::borrow::Cow;

#[derive(Clone, Default)]
pub(in crate::flows) struct Measurements {
    samples: [u32; 8],
    count: u32,
    // Store these together so the pending length fits beside the header.
    offset: u16,
    header: u8,
    len: u8,
}

impl Measurements {
    pub(in crate::flows) fn count(&self) -> u32 {
        self.count
    }

    fn layout(&self) -> Layout {
        Layout {
            header: self.header,
            offset: self.offset,
        }
    }
    fn pending(&self) -> &[u32] {
        &self.samples[..usize::from(self.len)]
    }

    pub(in crate::flows) fn accepts(&self, packet: &PacketFeatures) -> bool {
        self.layout().accepts(packet, self.count == 0)
    }

    pub(in crate::flows) fn observe(
        &mut self,
        packet: &PacketFeatures,
        fwd: bool,
        age: u32,
        gap: u32,
        out: &mut Summaries,
    ) {
        if self.count == 0 {
            let layout = Layout::from_packet(packet);
            self.header = layout.header;
            self.offset = layout.offset;
        }
        self.count += 1;
        if let Some(slot) = self.samples.get_mut(usize::from(self.len)) {
            if let Some(sample) = samples::pack(packet.length, gap, fwd) {
                *slot = sample;
                self.len += 1;
                return;
            }
        }
        // A jumbo also takes this path. The current packet keeps its full
        // length and follows every older sample in arrival order.
        self.flush(packet.timestamp_us - i64::from(age), out);
        out.observe(packet, fwd, age, gap);
    }

    fn flush(&mut self, start: i64, out: &mut Summaries) {
        samples::fold(self.pending(), self.layout(), start, out);
        self.len = 0;
    }

    pub(in crate::flows) fn snapshot<'a>(
        &self,
        start: i64,
        out: &'a Summaries,
    ) -> Cow<'a, Summaries> {
        samples::snapshot(self.pending(), self.layout(), start, Some(out))
    }

    #[cfg(test)]
    pub(in crate::flows) fn seed_count_limit(&mut self, start: i64, out: &mut Summaries) {
        self.flush(start, out);
        out.iat.counts = [u32::MAX, 0];
        self.count = u32::MAX;
    }
}

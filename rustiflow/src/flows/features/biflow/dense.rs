//! The cold summary already belongs to the flow. Keep eight pending
//! samples inline and apply the ninth directly from its packet descriptor.
use super::{samples, Layout, PacketFeatures, Summaries};
#[cfg(feature = "variable-biflow")]
use crate::flows::features::tcp_prefix::TcpPrefix;
use std::borrow::Cow;

// Five original u32 descriptors plus five u16 windows fit the existing
// eight words. The sixth packet is folded directly with the pending five.
#[cfg(feature = "variable-biflow")]
const WINDOW_TAIL: usize = 5;

#[cfg(feature = "gpu-fold")]
type Storage = super::gpu::Storage<Summaries>;
#[cfg(not(feature = "gpu-fold"))]
type Storage = Summaries;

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

    /// Recover the two prefix counts once, before the first window change.
    /// Pending samples remain in place and may still form a full device fold.
    #[cfg(feature = "variable-biflow")]
    pub(in crate::flows) fn direction_counts(&self, out: &Storage) -> [u32; 2] {
        let pending = u32::from(self.len);
        #[cfg(feature = "gpu-fold")]
        let [a, b] = out.direction_counts(self.count - pending);
        #[cfg(not(feature = "gpu-fold"))]
        let [a, b] = out.iat.counts;
        let fwd = samples::forwards(self.pending());
        [a + fwd, b + (pending - fwd)]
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
        if cfg!(feature = "variable-biflow") && packet.protocol == common::ip_protocol::TCP {
            return packet.length >= packet.data_length;
        }
        self.layout().accepts(packet, self.count == 0)
    }

    #[cfg(feature = "variable-biflow")]
    pub(in crate::flows) fn replay_windows(&self, mut observe: impl FnMut(u16, bool)) {
        for (i, &packed) in self.pending().iter().enumerate() {
            let pair = self.samples[WINDOW_TAIL + i / 2];
            observe((pair >> ((i % 2) * 16)) as u16, packed >> 31 != 0);
        }
    }

    pub(in crate::flows) fn observe(
        &mut self,
        packet: &PacketFeatures,
        fwd: bool,
        age: u32,
        gap: u32,
        out: &mut Storage,
        #[cfg(feature = "variable-biflow")] mut windows: Option<&mut TcpPrefix>,
    ) {
        let first = self.count == 0;
        #[cfg(feature = "variable-biflow")]
        let changed = !first && !self.layout().accepts(packet, false);
        #[cfg(feature = "variable-biflow")]
        if changed {
            // Complete the previous layout's tail before reusing its
            // descriptor. Any device prefix is materialized just once.
            if let Some(tcp) = windows.as_deref_mut() {
                self.replay_windows(|value, d| tcp.update_windows(value, d));
            }
            let prior = self.flush(packet.timestamp_us - i64::from(age), out);
            prior.lengths.vary(prior.iat.counts);
        }
        #[cfg(not(feature = "variable-biflow"))]
        let changed = false;
        if first || changed {
            let layout = Layout::from_packet(packet);
            self.header = layout.header;
            self.offset = layout.offset;
        }
        self.count += 1;
        let capacity = self.samples.len();
        #[cfg(feature = "variable-biflow")]
        let capacity = if windows.is_some() {
            WINDOW_TAIL
        } else {
            capacity
        };
        let i = usize::from(self.len);
        if i < capacity {
            if let Some(sample) = samples::pack(packet.length, gap, fwd) {
                self.samples[i] = sample;
                #[cfg(feature = "variable-biflow")]
                if windows.is_some() {
                    let slot = &mut self.samples[WINDOW_TAIL + i / 2];
                    let value = u32::from(packet.window_size);
                    if i.is_multiple_of(2) {
                        *slot = value;
                    } else {
                        *slot |= value << 16;
                    }
                }
                self.len += 1;
                return;
            }
        }
        #[cfg(feature = "variable-biflow")]
        if let Some(tcp) = windows {
            self.replay_windows(|value, d| tcp.update_windows(value, d));
            tcp.update_windows(packet.window_size, fwd);
        }
        #[cfg(feature = "gpu-fold")]
        if usize::from(self.len) == self.samples.len() {
            if let Some(sample) = samples::pack(packet.length, gap, fwd) {
                if out.submit(self.layout(), &self.samples, Some(sample)) {
                    self.len = 0;
                    return;
                }
            }
        }
        // A jumbo also takes this path. The current packet keeps its full
        // length and follows every older sample in arrival order.
        let out = self.flush(packet.timestamp_us - i64::from(age), out);
        out.observe(packet, fwd, age, gap);
    }

    pub(in crate::flows) fn flush<'a>(
        &mut self,
        start: i64,
        out: &'a mut Storage,
    ) -> &'a mut Summaries {
        #[cfg(feature = "gpu-fold")]
        let out = out.cpu(start);
        samples::fold(self.pending(), self.layout(), start, out);
        self.len = 0;
        out
    }

    pub(in crate::flows) fn snapshot<'a>(
        &self,
        start: i64,
        out: &'a Storage,
    ) -> Cow<'a, Summaries> {
        #[cfg(feature = "gpu-fold")]
        return out.snapshot(self.pending(), self.layout(), start);
        #[cfg(not(feature = "gpu-fold"))]
        samples::snapshot(self.pending(), self.layout(), start, Some(out))
    }

    #[cfg(test)]
    pub(in crate::flows) fn seed_count_limit(&mut self, start: i64, out: &mut Storage) {
        let out = self.flush(start, out);
        out.iat.counts = [u32::MAX, 0];
        self.count = u32::MAX;
    }
}

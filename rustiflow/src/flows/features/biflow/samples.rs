//! Lossless deferred measurements shared by both storage layouts.
use super::{Layout, PacketFeatures, Summaries};
use std::borrow::Cow;

const GAP_BITS: u32 = 20;
const GAP_MASK: u32 = (1 << GAP_BITS) - 1;
const LENGTH_MASK: u32 = (1 << (31 - GAP_BITS)) - 1;
const FORWARD: u32 = 1 << 31;

pub(super) fn pack(length: u16, gap: u32, fwd: bool) -> Option<u32> {
    let length = u32::from(length);
    (length <= LENGTH_MASK && gap <= GAP_MASK)
        .then_some(gap | (length << GAP_BITS) | (u32::from(fwd) << 31))
}

#[cfg(feature = "variable-biflow")]
pub(super) fn forwards(packed: &[u32]) -> u32 {
    packed.iter().map(|sample| sample >> 31).sum()
}

pub(super) fn fold(samples: &[u32], layout: Layout, start: i64, out: &mut Summaries) {
    let [fwd, bwd] = out.iat.last;
    let mut age = fwd.max(bwd);
    let mut packet = PacketFeatures {
        header_length: layout.header,
        ..Default::default()
    };
    for &sample in samples {
        let gap = sample & GAP_MASK;
        age += gap;
        packet.timestamp_us = start + i64::from(age);
        packet.length = ((sample >> GAP_BITS) & LENGTH_MASK) as u16;
        packet.data_length = packet.length - layout.offset;
        out.observe(&packet, sample & FORWARD != 0, age, gap);
    }
}

/// A snapshot folds pending observations into a private copy. Repeated
/// reads of the same active flow must not change its pending measurements.
pub(super) fn snapshot<'a>(
    samples: &[u32],
    layout: Layout,
    start: i64,
    prior: Option<&'a Summaries>,
) -> Cow<'a, Summaries> {
    if let Some(out) = prior.filter(|_| samples.is_empty()) {
        return Cow::Borrowed(out);
    }
    let mut out = prior.cloned().unwrap_or_default();
    fold(samples, layout, start, &mut out);
    Cow::Owned(out)
}

//! Keep timing and bulk folding when header lengths or payload offsets
//! cease to be constant. Only the affected measurements are expanded.
use super::{HeaderLengthStats, Lengths, PacketFeatures, PacketLengthStats, PayloadLengthStats};
use crate::flows::features::util::FlowFeature;

#[derive(Clone)]
struct Fields {
    packets: PacketLengthStats,
    headers: HeaderLengthStats,
    payload: PayloadLengthStats,
}

#[derive(Clone)]
enum Mode {
    Fixed(Lengths),
    Variable(Box<Fields>),
}

#[derive(Clone)]
pub(in crate::flows) struct Adaptive(Mode);

impl Default for Adaptive {
    fn default() -> Self {
        Self::from(Lengths::default())
    }
}

impl From<Lengths> for Adaptive {
    fn from(fixed: Lengths) -> Self {
        Self(Mode::Fixed(fixed))
    }
}

impl Adaptive {
    pub(super) fn vary(&mut self, counts: [u32; 2]) {
        if let Mode::Fixed(fixed) = &self.0 {
            let mut fields = Box::new(Fields {
                packets: PacketLengthStats::new(),
                headers: HeaderLengthStats::new(),
                payload: PayloadLengthStats::new(),
            });
            fixed.restore(
                counts,
                &mut fields.packets,
                &mut fields.headers,
                &mut fields.payload,
            );
            self.0 = Mode::Variable(fields);
        }
    }

    pub(super) fn observe(&mut self, packet: &PacketFeatures, d: usize, counts: [u32; 2]) {
        match &mut self.0 {
            Mode::Fixed(fixed) => fixed.observe(packet, d, counts),
            Mode::Variable(fields) => {
                let fwd = d == 0;
                fields.packets.update(packet, fwd, packet.timestamp_us);
                fields.headers.update(packet, fwd, packet.timestamp_us);
                fields.payload.update(packet, fwd, packet.timestamp_us);
            }
        }
    }

    pub(in crate::flows) fn restore(
        &self,
        counts: [u32; 2],
        packets: &mut PacketLengthStats,
        headers: &mut HeaderLengthStats,
        payload: &mut PayloadLengthStats,
    ) {
        match &self.0 {
            Mode::Fixed(fixed) => fixed.restore(counts, packets, headers, payload),
            Mode::Variable(fields) => {
                packets.clone_from(&fields.packets);
                headers.clone_from(&fields.headers);
                payload.clone_from(&fields.payload);
            }
        }
    }
}

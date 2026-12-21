//! Keep the full table key plus ordinary flow state on two cache lines.
//! Only contiguous payload ACKs that cannot change lifecycle or quality
//! state update the cached TCP observations. Every potential transition uses BasicFlow.
use super::{
    ip_protocol, offsets, record_from, BasicFlow, CompactFlow, Flow, FlowExpireCause, Measurements,
    PacketFeatures, RustiFlow, Summaries, TcpPrefix,
};
use crate::{flows::basic_flow::Expiry, packet_features::ACK_FLAG};

#[derive(Clone)]
#[repr(C, align(64))]
struct Cold {
    summaries: Summaries,
    tcp: TcpPrefix,
    basic: BasicFlow,
}

#[derive(Clone)]
#[repr(C)]
pub(crate) struct Live {
    first: i64,
    cold: Box<Cold>,
    age: u32,
    end: [u32; 2],
    highest: [u32; 2],
    window: u16,
    // Low two bits indicate eligible directions. Bits 2 and 3 indicate
    // pending ACK-high changes to apply before a transition or snapshot.
    mask: u8,
    tcp: bool,
    samples: Measurements,
}

impl Live {
    pub(super) fn new(basic: BasicFlow) -> Self {
        Self {
            first: basic.first_timestamp_us,
            tcp: basic.protocol == ip_protocol::TCP,
            cold: Box::new(Cold {
                summaries: Summaries::default(),
                tcp: TcpPrefix::default(),
                basic,
            }),
            age: 0,
            end: [0; 2],
            highest: [0; 2],
            window: 0,
            mask: 0,
            samples: Measurements::default(),
        }
    }

    fn last(&self) -> i64 {
        self.first + i64::from(self.age)
    }

    pub(super) fn observe(&mut self, packet: &PacketFeatures, fwd: bool) -> Option<bool> {
        let protocol = if self.tcp {
            ip_protocol::TCP
        } else {
            ip_protocol::UDP
        };
        let (age, gap) = offsets(packet, protocol, self.first, self.last(), &self.samples)?;
        let done = if self.tcp {
            let d = usize::from(!fwd);
            let dir = 1 << d;
            if self.mask & dir != 0
                && packet.flags == ACK_FLAG
                && packet.data_length != 0
                && packet.window_size == self.window
                && self.end[d] == packet.sequence_number
                && BasicFlow::advance_cached(packet.sequence_number_ack, self.highest[d])
            {
                self.end[d] = packet
                    .sequence_number
                    .wrapping_add(u32::from(packet.data_length));
                self.highest[d] = packet.sequence_number_ack;
                self.mask |= dir << 2;
                false
            } else {
                self.observe_control(packet, fwd)?
            }
        } else {
            false
        };
        self.age = age;
        self.samples
            .observe(packet, fwd, age, gap, &mut self.cold.summaries);
        Some(done)
    }

    #[inline(never)]
    fn observe_control(&mut self, packet: &PacketFeatures, fwd: bool) -> Option<bool> {
        let last = self.last();
        let cold = &mut *self.cold;
        cold.basic.last_timestamp_us = last;
        cold.basic.restore_acks(self.highest, self.mask >> 2);
        cold.tcp.restore_ends(self.end);
        if !cold.tcp.observe(packet, fwd, last) {
            return None;
        }
        let done = cold.basic.update_flow(packet, fwd);
        let (end, window, eligible) = cold.tcp.data_cache();
        self.end = end;
        self.window = window;
        self.mask = eligible & cold.basic.cache_acks(&mut self.highest);
        Some(done)
    }

    pub(super) fn record(&self) -> RustiFlow {
        let mut basic = self.cold.basic.clone();
        basic.last_timestamp_us = self.last();
        basic.restore_acks(self.highest, self.mask >> 2);
        let tcp = self.cold.tcp.snapshot().with_ends(self.end);
        let samples = self.samples.snapshot(self.first, &self.cold.summaries);
        record_from(basic, tcp, &samples)
    }

    #[cfg(test)]
    pub(super) fn seed_count_limit(&mut self) {
        self.samples
            .seed_count_limit(self.first, &mut self.cold.summaries);
    }
}

impl CompactFlow {
    pub(in crate::flows) fn expiry(&self) -> Expiry {
        match self {
            Self::Active(live) => Expiry {
                first_timestamp_us: live.first,
                last_timestamp_us: live.last(),
                flow_expire_cause: FlowExpireCause::None,
            },
            Self::Expanded(full) => full.basic_flow.expiry(),
        }
    }
}

#[cfg(all(test, target_pointer_width = "64"))]
#[test]
fn dense_state_sizes() {
    use std::mem::size_of;
    assert_eq!((size_of::<CompactFlow>(), size_of::<Cold>()), (80, 448));
}

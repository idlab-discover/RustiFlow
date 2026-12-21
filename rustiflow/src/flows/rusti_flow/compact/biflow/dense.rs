//! Keep the full table key plus ordinary flow state on two cache lines.
//! Only contiguous payload ACKs that cannot change lifecycle or quality
//! state update the cached TCP observations. Every potential transition uses BasicFlow.
use super::{
    ip_protocol, offsets, record_from, BasicFlow, CompactFlow, Flow, FlowExpireCause, Measurements,
    PacketFeatures, RustiFlow, Summaries, TcpPrefix,
};
#[cfg(feature = "variable-biflow")]
use crate::flows::features::tcp_prefix::DEFER_WINDOWS;
use crate::{flows::basic_flow::Expiry, packet_features::ACK_FLAG};

#[derive(Clone)]
#[repr(C, align(64))]
struct Cold {
    #[cfg(feature = "gpu-fold")]
    summaries: crate::gpu::Storage<Summaries>,
    #[cfg(not(feature = "gpu-fold"))]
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
                summaries: Default::default(),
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
        #[cfg(feature = "variable-biflow")]
        let was_fixed = self.window != 0;
        let done = if self.tcp {
            let d = usize::from(!fwd);
            let dir = 1 << d;
            let (next, wraps) = packet
                .sequence_number
                .overflowing_add(u32::from(packet.data_length));
            if self.mask & dir != 0
                && packet.flags == ACK_FLAG
                && packet.data_length != 0
                && (packet.window_size == self.window
                    || (cfg!(feature = "variable-biflow") && self.window == 0))
                && packet.window_size != 0
                && self.end[d] == packet.sequence_number
                && (!cfg!(feature = "sparse-biflow") || !wraps)
                && BasicFlow::advance_cached(packet.sequence_number_ack, self.highest[d])
            {
                #[cfg(feature = "variable-biflow")]
                if !DEFER_WINDOWS && self.window == 0 {
                    self.cold.tcp.update_windows(packet.window_size, fwd);
                }
                self.end[d] = next;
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
        #[cfg(feature = "variable-biflow")]
        let windows = if DEFER_WINDOWS && self.tcp && self.window == 0 {
            if was_fixed {
                // The initial constant includes the pending directions.
                // Flush only timing and lengths before reusing those bytes.
                self.samples.flush(self.first, &mut self.cold.summaries);
            }
            Some(&mut self.cold.tcp)
        } else {
            None
        };
        self.samples.observe(
            packet,
            fwd,
            age,
            gap,
            &mut self.cold.summaries,
            #[cfg(feature = "variable-biflow")]
            windows,
        );
        Some(done)
    }

    #[inline(never)]
    fn observe_control(&mut self, packet: &PacketFeatures, fwd: bool) -> Option<bool> {
        let last = self.last();
        let cold = &mut *self.cold;
        cold.basic.last_timestamp_us = last;
        cold.basic.restore_acks(self.highest, self.mask >> 2);
        if !cold.tcp.observe(
            packet,
            fwd,
            last,
            &mut self.end,
            #[cfg(feature = "variable-biflow")]
            || self.samples.direction_counts(&cold.summaries),
        ) {
            return None;
        }
        let done = cold.basic.update_flow(packet, fwd);
        let (window, eligible) = cold.tcp.data_cache();
        self.window = window;
        self.mask = eligible & cold.basic.cache_acks(&mut self.highest);
        Some(done)
    }

    // Keep the terminal flag hot without touching the cold block on
    // ordinary updates. Cached TCP observations use only bits 0 through 3.
    #[cfg(feature = "gpu-fold")]
    const CLOSED: u8 = 1 << 7;

    #[cfg(feature = "gpu-fold")]
    pub(super) fn finish_async(&mut self, ts: i64, cause: Option<FlowExpireCause>) -> bool {
        if !self.cold.summaries.finish(ts) {
            return false;
        }
        self.mask |= Self::CLOSED;
        if let Some(cause) = cause {
            self.cold.basic.close_flow(ts, cause);
        }
        true
    }

    #[cfg(feature = "gpu-fold")]
    pub(super) fn is_closed(&self) -> bool {
        self.mask & Self::CLOSED != 0
    }

    pub(super) fn record(&self) -> RustiFlow {
        let mut basic = self.cold.basic.clone();
        basic.last_timestamp_us = self.last();
        basic.restore_acks(self.highest, self.mask >> 2);
        let tcp = self.cold.tcp.snapshot(self.end);
        let samples = self.samples.snapshot(self.first, &self.cold.summaries);
        let record = record_from(
            basic,
            tcp,
            &samples,
            #[cfg(feature = "gpu-fold")]
            self.cold.summaries.closed_at(),
        );
        #[cfg(feature = "variable-biflow")]
        if DEFER_WINDOWS && self.tcp && self.window == 0 {
            let mut record = record;
            self.samples
                .replay_windows(|value, forward| record.window_size_stats.observe(value, forward));
            return record;
        }
        record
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
                #[cfg(not(feature = "gpu-fold"))]
                flow_expire_cause: FlowExpireCause::None,
                #[cfg(feature = "gpu-fold")]
                flow_expire_cause: if live.is_closed() {
                    live.cold.basic.flow_expire_cause
                } else {
                    FlowExpireCause::None
                },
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

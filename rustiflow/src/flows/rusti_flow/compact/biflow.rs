//! Track an ordered two-way TCP or UDP stream alongside its flow key.
//! Restore the general form before the first unsupported packet.
//! Serialization uses the ordinary RustiFlow schema.
use super::{
    ip_protocol, uninterrupted, ActiveIdleStats, BasicFlow, Flow, FlowExpireCause, PacketFeatures,
    RustiFlow,
};
use crate::flows::features::{biflow::Measurements, tcp_prefix::TcpPrefix};
use std::borrow::Cow;

// The table hit reads the leading fields of BasicFlow, including its
// timestamps. Put the key material and lifecycle tail at the far end.
#[derive(Clone)]
#[repr(C)]
pub(crate) struct Live {
    samples: Measurements,
    tcp: TcpPrefix,
    basic: BasicFlow,
}

impl Live {
    /// Return the ordinary termination result, or None to apply this
    /// packet once on the expanded flow. No measurement may change if
    /// the packet would break a compact representation invariant.
    fn observe(&mut self, packet: &PacketFeatures, fwd: bool) -> Option<bool> {
        let age = u32::try_from(
            packet
                .timestamp_us
                .saturating_sub(self.basic.first_timestamp_us),
        )
        .ok()?;
        let last = self.basic.last_timestamp_us;
        let gap = packet.timestamp_us.saturating_sub(last);
        let total = self.samples.count();
        if packet.protocol != self.basic.protocol
            || packet.length == 0
            || !uninterrupted(gap, total == 0)
            || total == u32::MAX
            || !self.samples.accepts(packet)
        {
            return None;
        }
        // This is the last check. On success it records the TCP segment.
        if packet.protocol == ip_protocol::TCP && !self.tcp.observe(packet, fwd, last) {
            return None;
        }
        let done = self.basic.update_flow(packet, fwd);
        self.samples.observe(packet, fwd, age, gap as u32);
        Some(done)
    }

    fn record(&self) -> RustiFlow {
        let mut out = RustiFlow::from_basic(self.basic.clone());
        let samples = self.samples.snapshot(self.basic.first_timestamp_us);
        let counts = samples.iat.counts;
        if counts == [0, 0] {
            return out;
        }
        out.iat_stats = samples.iat.summary(self.basic.first_timestamp_us);
        samples.lengths.restore(
            counts,
            &mut out.packet_len_stats,
            &mut out.header_len_stats,
            &mut out.payload_len_stats,
        );
        if let Some(stats) = samples.completed_bulks.as_deref() {
            out.bulk_stats = stats.clone();
        }
        out.bulk_stats.current = samples.current.clone();
        out.active_idle_stats = ActiveIdleStats::uninterrupted(
            self.basic.first_timestamp_us,
            self.basic.last_timestamp_us,
        );
        out.subflow_stats.subflow_count = 1;
        if self.basic.protocol == ip_protocol::TCP {
            self.tcp.restore(
                counts,
                &out.payload_len_stats,
                &mut out.tcp_flags_stats,
                &mut out.tcp_quality_stats,
                &mut out.window_size_stats,
                &mut out.retransmission_stats,
            );
        }
        out
    }
}

// Keep the active representation in the table and box expanded flows.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub(crate) enum CompactFlow {
    Active(Live),
    Expanded(Box<RustiFlow>),
}

impl CompactFlow {
    pub(super) fn basic(&self) -> &BasicFlow {
        match self {
            Self::Active(live) => &live.basic,
            Self::Expanded(flow) => &flow.basic_flow,
        }
    }

    fn expand(&mut self) -> &mut RustiFlow {
        if let Self::Active(live) = self {
            *self = Self::Expanded(Box::new(live.record()));
        }
        let Self::Expanded(flow) = self else {
            unreachable!()
        };
        flow
    }

    pub(super) fn from_basic(basic: BasicFlow) -> Self {
        if matches!(basic.protocol, ip_protocol::TCP | ip_protocol::UDP) {
            Self::Active(Live {
                samples: Measurements::default(),
                tcp: TcpPrefix::default(),
                basic,
            })
        } else {
            Self::Expanded(Box::new(RustiFlow::from_basic(basic)))
        }
    }

    pub(super) fn observe(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        if let Self::Active(live) = self {
            if let Some(done) = live.observe(packet, fwd) {
                if done {
                    let full = self.expand();
                    full.close_features(packet.timestamp_us, full.basic_flow.flow_expire_cause);
                }
                return done;
            }
        }
        self.expand().update_flow(packet, fwd)
    }

    pub(super) fn close(&mut self, timestamp_us: i64, cause: FlowExpireCause) {
        self.expand().close_flow(timestamp_us, cause);
    }

    pub(super) fn record(&self) -> Cow<'_, RustiFlow> {
        match self {
            Self::Active(live) => Cow::Owned(live.record()),
            Self::Expanded(flow) => Cow::Borrowed(flow),
        }
    }
}

#[cfg(test)]
mod tests;

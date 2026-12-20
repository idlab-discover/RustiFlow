//! Keep the live measurements of a two-way ordered TCP or UDP stream
//! inline with its flow key. Restore the general form before the first
//! unsupported packet. Serialization uses the ordinary RustiFlow schema.
use super::{
    ip_protocol, uninterrupted, ActiveIdleStats, BasicFlow, Flow, FlowExpireCause, PacketFeatures,
    RustiFlow,
};
use crate::flows::features::{
    biflow::{Lengths, RelativeTimes},
    bulk_stats::{BulkState, BulkStats},
    tcp_prefix::TcpPrefix,
};
use std::borrow::Cow;

// The table hit reads the leading fields of BasicFlow, including its
// timestamps. Put the key material and lifecycle tail at the far end.
#[derive(Clone)]
#[repr(C)]
pub(crate) struct Live {
    summaries: Option<Box<BulkStats>>,
    iat: RelativeTimes,
    current: Option<BulkState>,
    lengths: Lengths,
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
        let counts = self.iat.counts;
        let total = counts[0] + counts[1];
        if packet.protocol != self.basic.protocol
            || packet.length == 0
            || !uninterrupted(gap, total == 0)
            || total == u32::MAX
            || !self.lengths.accepts(packet)
        {
            return None;
        }
        // This is the last check. On success it records the TCP segment.
        if packet.protocol == ip_protocol::TCP && !self.tcp.observe(packet, fwd, last) {
            return None;
        }
        let done = self.basic.update_flow(packet, fwd);
        let d = usize::from(!fwd);
        self.iat.observe(age, gap as u32, d);
        self.lengths.observe(packet, d, counts);
        if let Some(bulk) = BulkState::observe(&mut self.current, packet, fwd) {
            self.summaries
                .get_or_insert_with(|| Box::new(BulkStats::new()))
                .finalize_bulk(bulk);
        }
        Some(done)
    }

    fn record(&self) -> RustiFlow {
        let mut out = RustiFlow::from_basic(self.basic.clone());
        let counts = self.iat.counts;
        if counts == [0, 0] {
            return out;
        }
        out.iat_stats = self.iat.summary(self.basic.first_timestamp_us);
        self.lengths.restore(
            counts,
            &mut out.packet_len_stats,
            &mut out.header_len_stats,
            &mut out.payload_len_stats,
        );
        if let Some(stats) = self.summaries.as_deref() {
            out.bulk_stats = stats.clone();
        }
        out.bulk_stats.current = self.current.clone();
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

// Keep the common case in the table. Only expanded flows need a box.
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
                iat: RelativeTimes::default(),
                lengths: Lengths::default(),
                current: None,
                summaries: None,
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

//! Track an ordered two-way TCP or UDP stream alongside its flow key.
//! Restore the general form before the first unsupported packet.
//! Serialization uses the ordinary RustiFlow schema.
use super::{
    ip_protocol, uninterrupted, ActiveIdleStats, BasicFlow, Flow, FlowExpireCause, PacketFeatures,
    RustiFlow,
};
use crate::flows::features::{
    biflow::{Measurements, Summaries},
    tcp_prefix::{TcpPrefix, TcpSnapshot},
};
use std::borrow::Cow;

#[cfg(feature = "dense-biflow")]
mod dense;
#[cfg(feature = "dense-biflow")]
use dense::Live;

// The table hit reads the leading fields of BasicFlow, including its
// timestamps. Put the key material and lifecycle tail at the far end.
#[cfg(not(feature = "dense-biflow"))]
#[derive(Clone)]
#[repr(C)]
pub(crate) struct Live {
    samples: Measurements,
    tcp: TcpPrefix,
    basic: BasicFlow,
}

#[cfg(not(feature = "dense-biflow"))]
impl Live {
    fn new(basic: BasicFlow) -> Self {
        Self {
            samples: Measurements::default(),
            tcp: TcpPrefix::default(),
            basic,
        }
    }

    /// Return the ordinary termination result, or None to apply this
    /// packet once on the expanded flow. No measurement may change if
    /// the packet would break a compact representation invariant.
    fn observe(&mut self, packet: &PacketFeatures, fwd: bool) -> Option<bool> {
        let last = self.basic.last_timestamp_us;
        let (age, gap) = offsets(
            packet,
            self.basic.protocol,
            self.basic.first_timestamp_us,
            last,
            &self.samples,
        )?;
        // This is the last check. On success it records the TCP segment.
        if packet.protocol == ip_protocol::TCP && !self.tcp.observe(packet, fwd, last) {
            return None;
        }
        let done = self.basic.update_flow(packet, fwd);
        self.samples.observe(packet, fwd, age, gap);
        Some(done)
    }

    #[cfg(test)]
    fn seed_count_limit(&mut self) {
        self.samples.seed_count_limit(self.basic.first_timestamp_us);
    }

    #[cfg(feature = "gpu-fold")]
    fn finish_async(&mut self, ts: i64, cause: Option<FlowExpireCause>) -> bool {
        if !self.samples.folded.finish(ts) {
            return false;
        }
        if let Some(cause) = cause {
            self.basic.close_flow(ts, cause);
        }
        true
    }

    #[cfg(feature = "gpu-fold")]
    fn is_closed(&self) -> bool {
        self.samples.folded.closed_at().is_some()
    }

    fn record(&self) -> RustiFlow {
        let samples = self.samples.snapshot(self.basic.first_timestamp_us);
        #[cfg(feature = "deferred-biflow")]
        let samples = samples.as_ref();
        record_from(
            self.basic.clone(),
            self.tcp.snapshot(),
            samples,
            #[cfg(feature = "gpu-fold")]
            self.samples.folded.closed_at(),
        )
    }
}

/// Validate before changing the compact state. An unsupported packet will
/// be applied exactly once after expanding the previous observations.
fn offsets(
    packet: &PacketFeatures,
    protocol: u8,
    first: i64,
    last: i64,
    samples: &Measurements,
) -> Option<(u32, u32)> {
    let age = u32::try_from(packet.timestamp_us.saturating_sub(first)).ok()?;
    let gap = packet.timestamp_us.saturating_sub(last);
    let total = samples.count();
    if packet.protocol != protocol
        || packet.length == 0
        || !uninterrupted(gap, total == 0)
        || total == u32::MAX
        || !samples.accepts(packet)
    {
        return None;
    }
    Some((age, gap as u32))
}

// Keep reconstruction identical for both compact layouts.
fn record_from(
    basic: BasicFlow,
    tcp: TcpSnapshot<'_>,
    samples: &Summaries,
    #[cfg(feature = "gpu-fold")] closed_at: Option<i64>,
) -> RustiFlow {
    let mut out = RustiFlow::from_basic(basic);
    // Flow projection is infallible. A cancelled read invalidates the
    // command and its writers discard any in-progress projection.
    #[cfg(feature = "gpu-fold")]
    if crate::gpu::failed() {
        return out;
    }
    let counts = samples.iat.counts;
    if counts == [0, 0] {
        return out;
    }
    out.iat_stats = samples.iat.summary(out.basic_flow.first_timestamp_us);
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
        out.basic_flow.first_timestamp_us,
        out.basic_flow.last_timestamp_us,
    );
    out.subflow_stats.subflow_count = 1;
    if out.basic_flow.protocol == ip_protocol::TCP {
        tcp.restore(
            counts,
            &out.payload_len_stats,
            &mut out.tcp_flags_stats,
            &mut out.tcp_quality_stats,
            &mut out.window_size_stats,
            &mut out.retransmission_stats,
        );
    }
    #[cfg(feature = "gpu-fold")]
    if let Some(ts) = closed_at {
        out.close_features(ts, out.basic_flow.flow_expire_cause);
    }
    out
}

// Keep the active representation in the table and box expanded flows.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub(crate) enum CompactFlow {
    Active(Live),
    Expanded(Box<RustiFlow>),
}

impl CompactFlow {
    #[cfg(not(feature = "dense-biflow"))]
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
            Self::Active(Live::new(basic))
        } else {
            Self::Expanded(Box::new(RustiFlow::from_basic(basic)))
        }
    }

    pub(super) fn observe(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        if let Self::Active(live) = self {
            #[cfg(feature = "gpu-fold")]
            if live.is_closed() {
                return self.expand().update_flow(packet, fwd);
            }
            if let Some(done) = live.observe(packet, fwd) {
                if done {
                    #[cfg(feature = "gpu-fold")]
                    if live.finish_async(packet.timestamp_us, None) {
                        return true;
                    }
                    let full = self.expand();
                    full.close_features(packet.timestamp_us, full.basic_flow.flow_expire_cause);
                }
                return done;
            }
        }
        self.expand().update_flow(packet, fwd)
    }

    pub(super) fn close(&mut self, timestamp_us: i64, cause: FlowExpireCause) {
        #[cfg(feature = "gpu-fold")]
        if let Self::Active(live) = self {
            if live.finish_async(timestamp_us, Some(cause)) {
                return;
            }
        }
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

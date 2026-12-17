//! An uninterrupted forward UDP stream has one timing range, one open
//! bulk and one subflow. Keep one live copy of identical measurements.
//! Even after a reply, fixed sizes can share two directional counts.
use super::{
    ip_protocol, ActiveIdleStats, BasicFlow, Flow, FlowExpireCause, IpAddr, PacketFeatures, Record,
    RustiFlow,
};
use crate::flows::features::{
    active_idle_stats::ACTIVE_IDLE_TIMEOUT_US,
    bulk_stats::BULK_IDLE_US,
    compact_lengths::{ConstantLengths, ForwardLengths},
    subflow_stats::SUBFLOW_TIMEOUT,
    util::FeatureStats,
};

// Keep the measurements and the beginning of BasicFlow (timestamps and
// lifecycle state) adjacent to the flow table key. Identifiers come last.
#[derive(Clone)]
#[repr(C)]
pub(crate) struct ForwardStream {
    intervals: FeatureStats,
    lengths: ForwardLengths,
    basic: BasicFlow,
    closed_at: Option<i64>,
}

impl ForwardStream {
    fn observe(&mut self, packet: &PacketFeatures) -> bool {
        let previous = self.basic.last_timestamp_us;
        let gap = packet.timestamp_us.saturating_sub(previous);
        let limit = ACTIVE_IDLE_TIMEOUT_US
            .min(SUBFLOW_TIMEOUT)
            .min(BULK_IDLE_US);
        let count = self.lengths.count();
        // Keep the packet byte total exactly representable in f64 so it
        // also gives the u64 bulk size for all possible u16 samples.
        if packet.protocol != ip_protocol::UDP
            || packet.length == 0
            || !(0..=limit).contains(&gap)
            || (count == 0 && gap != 0)
            || count >= 1 << 37
        {
            return false;
        }
        self.basic.update_flow(packet, true);
        if count != 0 {
            self.intervals.add_value(gap as f64 / 1_000.0);
        }
        self.lengths.observe(packet, previous);
        true
    }

    fn expand(&self) -> RustiFlow {
        let mut flow = RustiFlow::from_basic(self.basic.clone());
        self.restore(&mut flow);
        if let Some(timestamp_us) = self.closed_at {
            flow.close_features(timestamp_us, self.basic.flow_expire_cause);
        }
        flow
    }

    fn restore(&self, flow: &mut RustiFlow) {
        let count = self.lengths.count();
        if count == 0 {
            return;
        }
        let first = self.basic.first_timestamp_us;
        let last = self.basic.last_timestamp_us;
        flow.iat_stats.timing.observe(first, true);
        flow.iat_stats.timing.observe(last, true);
        flow.iat_stats.iat = self.intervals.clone();
        flow.iat_stats.fwd_iat = self.intervals.clone();
        let lengths = self.lengths.summaries();
        flow.bulk_stats
            .start_forward(first, last, count, lengths.packets.get_total() as u64);
        flow.packet_len_stats.fwd_packet_len = lengths.packets;
        flow.payload_len_stats.payload_len = lengths.payload.clone();
        flow.payload_len_stats.fwd_payload_len = lengths.payload;
        flow.payload_len_stats.fwd_non_zero_payload_packets = lengths.nonempty;
        flow.header_len_stats = lengths.headers;
        flow.active_idle_stats = ActiveIdleStats::uninterrupted(first, last);
        flow.subflow_stats.subflow_count = 1;
    }
}

/// Keep the same TCP, timing, bulk and lifecycle implementations when a
/// stream is bidirectional. Only the length prefix can still be shared.
#[derive(Clone)]
#[repr(C)]
pub(crate) struct FullFlow {
    lengths: Option<ConstantLengths>,
    state: RustiFlow,
}

impl FullFlow {
    fn restore_lengths(&mut self) {
        if let Some(prefix) = self.lengths.take() {
            prefix.restore(
                &mut self.state.packet_len_stats,
                &mut self.state.header_len_stats,
                &mut self.state.payload_len_stats,
            );
        }
    }

    fn observe(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        if let Some(lengths) = &mut self.lengths {
            if lengths.observe(packet, fwd) {
                let terminated = self.state.update_without_lengths(packet, fwd);
                if terminated {
                    self.restore_lengths();
                }
                return terminated;
            }
            self.restore_lengths();
        }
        self.state.update_flow(packet, fwd)
    }

    fn record(&self) -> std::borrow::Cow<'_, RustiFlow> {
        if self.lengths.is_some() {
            let mut record = self.clone();
            record.restore_lengths();
            std::borrow::Cow::Owned(record.state)
        } else {
            std::borrow::Cow::Borrowed(&self.state)
        }
    }
}

// Storing the common case inline avoids an allocation and an extra
// pointer chase on every packet. A full record is several times larger.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub(crate) enum CompactFlow {
    Stream(ForwardStream),
    Full(Box<FullFlow>),
}

impl CompactFlow {
    fn basic(&self) -> &BasicFlow {
        match self {
            Self::Stream(stream) => &stream.basic,
            Self::Full(flow) => &flow.state.basic_flow,
        }
    }

    fn expand(&mut self) -> &mut FullFlow {
        if let Self::Stream(stream) = self {
            *self = Self::Full(Box::new(FullFlow {
                lengths: stream.lengths.constant(),
                state: stream.expand(),
            }));
        }
        let Self::Full(flow) = self else {
            unreachable!()
        };
        flow
    }
}

impl Flow for CompactFlow {
    fn new(
        flow_id: impl Into<Option<String>>,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        protocol: u8,
        timestamp_us: i64,
    ) -> Self {
        let basic = BasicFlow::new(flow_id, src, sport, dst, dport, protocol, timestamp_us);
        if protocol == ip_protocol::UDP {
            Self::Stream(ForwardStream {
                intervals: FeatureStats::new(),
                lengths: ForwardLengths::new(),
                basic,
                closed_at: None,
            })
        } else {
            Self::Full(Box::new(FullFlow {
                lengths: Some(ConstantLengths::default()),
                state: RustiFlow::from_basic(basic),
            }))
        }
    }

    fn update_flow(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        if let Self::Stream(stream) = self {
            if fwd && stream.closed_at.is_none() && stream.observe(packet) {
                return false;
            }
        }
        self.expand().observe(packet, fwd)
    }

    fn close_flow(&mut self, timestamp_us: i64, cause: FlowExpireCause) {
        // Keep the terminal record compact across the encoder queue. The
        // writer can reconstruct and close its summaries on the stack.
        // A snapshot with cause None also needs its open bulk finalized.
        if let Self::Stream(stream) = self {
            if stream.closed_at.is_none() {
                stream.basic.close_flow(timestamp_us, cause);
                stream.closed_at = Some(timestamp_us);
                return;
            }
        }
        let full = self.expand();
        full.restore_lengths();
        full.state.close_flow(timestamp_us, cause);
    }

    fn write_fields(&self, output: &mut impl Record) {
        match self {
            Self::Stream(stream) => stream.expand().write_fields(output),
            Self::Full(flow) => flow.record().write_fields(output),
        }
    }

    fn write_clean_fields(&self, output: &mut impl Record) {
        match self {
            Self::Stream(stream) => stream.expand().write_clean_fields(output),
            Self::Full(flow) => flow.record().write_clean_fields(output),
        }
    }

    fn get_features() -> String {
        RustiFlow::get_features()
    }
    fn get_features_without_contamination() -> String {
        RustiFlow::get_features_without_contamination()
    }
    fn get_first_timestamp_us(&self) -> i64 {
        self.basic().first_timestamp_us
    }
    fn is_expired(&self, ts: i64, active: u64, idle: u64) -> (bool, FlowExpireCause) {
        self.basic().is_expired(ts, active, idle)
    }

    #[cfg(feature = "experiment-deadline-index")]
    fn expiration_deadline_us(&self, active: u64, idle: u64) -> Option<i64> {
        self.basic().expiration_deadline_us(active, idle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn flow<T: Flow>(protocol: u8) -> T {
        T::new(
            Some("custom id".to_owned()),
            Ipv4Addr::LOCALHOST.into(),
            42,
            Ipv4Addr::UNSPECIFIED.into(),
            53,
            protocol,
            1_000_000,
        )
    }

    fn assert_equivalent(reference: &RustiFlow, compact: &CompactFlow) {
        assert_eq!(compact.dump(), reference.dump());
        assert_eq!(
            compact.dump_without_contamination(),
            reference.dump_without_contamination()
        );
        let next = reference.basic_flow.last_timestamp_us + 3_000_001;
        for (active, idle) in [(0, 0), (12, 2), (60, 60)] {
            assert_eq!(
                compact.is_expired(next, active, idle),
                reference.is_expired(next, active, idle)
            );
            #[cfg(feature = "experiment-deadline-index")]
            assert_eq!(
                compact.expiration_deadline_us(active, idle),
                reference.expiration_deadline_us(active, idle)
            );
        }
    }

    #[test]
    fn continuous_udp_exports_and_transitions_are_exact() {
        for (boundary, gap, reverse, zero_len) in [
            (0, 0, true, false),
            (0, 1, false, false),
            (1, -3, false, false),
            (3, 0, true, false),
            (4, 17, true, false),
            (5, 1_000_001, false, false),
            (6, 5_000_001, false, false),
            (11, 0, false, true),
            (99, 0, false, false),
        ] {
            let mut reference = flow::<RustiFlow>(ip_protocol::UDP);
            let mut compact = flow::<CompactFlow>(ip_protocol::UDP);
            assert_equivalent(&reference, &compact);
            let mut t = 1_000_000;
            for i in 0..32 {
                t += if i == boundary {
                    gap
                } else {
                    [0, 1, 299, 1_000_000][i % 4]
                };
                let fwd = i < boundary || !reverse || (i - boundary) % 3 == 2;
                let packet = PacketFeatures {
                    protocol: ip_protocol::UDP,
                    timestamp_us: t,
                    length: if i == boundary && zero_len {
                        0
                    } else {
                        [64, 82, 9000, u16::MAX][i % 4]
                    },
                    header_length: if i < 8 { 8 } else { 12 },
                    data_length: [0, 1, 128, 0, 340, u16::MAX][i % 6],
                    ..PacketFeatures::default()
                };
                assert_eq!(
                    compact.update_flow(&packet, fwd),
                    reference.update_flow(&packet, fwd)
                );
                assert_eq!(matches!(compact, CompactFlow::Stream(_)), i < boundary);
                assert_equivalent(&reference, &compact);
                let mut snapshot = compact.clone();
                let mut expected = reference.clone();
                let cause = [
                    FlowExpireCause::None,
                    FlowExpireCause::IdleTimeout,
                    FlowExpireCause::ExporterShutdown,
                ][i % 3];
                snapshot.close_flow(t + 7, cause);
                expected.close_flow(t + 7, cause);
                assert_eq!(matches!(snapshot, CompactFlow::Stream(_)), i < boundary);
                assert_equivalent(&expected, &snapshot);
            }
        }
    }

    #[test]
    fn compact_close_is_visible_before_projection_and_repeatable() {
        for count in [0, 1, 4, 17] {
            let mut reference = flow::<RustiFlow>(ip_protocol::UDP);
            let mut compact = flow::<CompactFlow>(ip_protocol::UDP);
            for i in 0..count {
                let packet = PacketFeatures {
                    protocol: ip_protocol::UDP,
                    timestamp_us: 1_000_000 + i,
                    length: 64,
                    header_length: 8,
                    data_length: 36,
                    ..PacketFeatures::default()
                };
                reference.update_flow(&packet, true);
                compact.update_flow(&packet, true);
            }
            reference.close_flow(5_000_000, FlowExpireCause::ActiveTimeout);
            compact.close_flow(5_000_000, FlowExpireCause::ActiveTimeout);
            assert!(matches!(compact, CompactFlow::Stream(_)));
            assert_eq!(
                compact.is_expired(5_000_000, 99, 99),
                (true, FlowExpireCause::ActiveTimeout)
            );
            assert_equivalent(&reference, &compact);
            assert_equivalent(&reference, &compact.clone());
            reference.close_flow(6_000_000, FlowExpireCause::ExporterShutdown);
            compact.close_flow(6_000_000, FlowExpireCause::ExporterShutdown);
            assert_equivalent(&reference, &compact);
        }
    }

    #[test]
    fn bidirectional_prefix_preserves_each_direction_and_the_first_changed_packet() {
        for protocol in [ip_protocol::UDP, ip_protocol::TCP] {
            let initial = (20, 380, 420);
            for changed in [initial, (24, 380, 420), (20, 0, 420), (20, 380, 1420)] {
                let mut reference = flow::<RustiFlow>(protocol);
                let mut compact = flow::<CompactFlow>(protocol);
                for i in 0..28 {
                    let fwd = i % 4 != 2;
                    let (header_length, data_length, length) =
                        if i == 18 { changed } else { initial };
                    let packet = PacketFeatures {
                        protocol,
                        timestamp_us: 1_000_000 + i * 1234,
                        length,
                        data_length,
                        header_length,
                        sequence_number: i as u32 * 380,
                        flags: if protocol == ip_protocol::TCP { 16 } else { 0 },
                        ..PacketFeatures::default()
                    };
                    assert_eq!(
                        compact.update_flow(&packet, fwd),
                        reference.update_flow(&packet, fwd)
                    );
                    if i >= 2 {
                        let CompactFlow::Full(full) = &compact else {
                            panic!("bidirectional flow must track both directions");
                        };
                        assert_eq!(full.lengths.is_some(), i < 18 || changed == initial);
                    }
                    assert_equivalent(&reference, &compact);
                    let (mut a, mut b) = (reference.clone(), compact.clone());
                    a.close_flow(packet.timestamp_us + 3, FlowExpireCause::None);
                    b.close_flow(packet.timestamp_us + 3, FlowExpireCause::None);
                    assert_equivalent(&a, &b);
                }
            }
        }
    }

    #[test]
    fn other_protocols_retain_full_state_and_schema() {
        assert_eq!(CompactFlow::get_features(), RustiFlow::get_features());
        assert_eq!(
            CompactFlow::get_features_without_contamination(),
            RustiFlow::get_features_without_contamination()
        );
        for protocol in [ip_protocol::TCP, ip_protocol::ICMP, ip_protocol::ICMPV6] {
            let mut reference = flow::<RustiFlow>(protocol);
            let mut compact = flow::<CompactFlow>(protocol);
            assert!(matches!(compact, CompactFlow::Full(_)));
            for (i, flags) in [2, 18, 16, 24, 20].into_iter().enumerate() {
                let packet = PacketFeatures {
                    protocol,
                    timestamp_us: 1_000_000 + i as i64,
                    flags,
                    icmp_type: Some(8),
                    length: 60,
                    ..PacketFeatures::default()
                };
                let fwd = i % 2 == 0;
                assert_eq!(
                    compact.update_flow(&packet, fwd),
                    reference.update_flow(&packet, fwd)
                );
                assert_equivalent(&reference, &compact);
            }
        }
    }
}

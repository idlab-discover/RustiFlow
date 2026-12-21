//! Both compact layouts expose the same RustiFlow schema and expiration rules.
//! Each layout owns its packet transitions and when to materialize a full record.
#[cfg(feature = "compact-biflow")]
mod biflow;
#[cfg(feature = "compact-biflow")]
pub(crate) use biflow::CompactFlow;
#[cfg(not(feature = "compact-biflow"))]
mod forward;
#[cfg(not(feature = "compact-biflow"))]
pub(crate) use forward::CompactFlow;

use super::{
    ip_protocol, ActiveIdleStats, BasicFlow, Flow, FlowExpireCause, IpAddr, PacketFeatures, Record,
    RustiFlow,
};
use crate::flows::features::{
    active_idle_stats::ACTIVE_IDLE_TIMEOUT_US, bulk_stats::BULK_IDLE_US,
    subflow_stats::SUBFLOW_TIMEOUT,
};

// A single uninterrupted period must satisfy all three measurements.
fn uninterrupted(gap: i64, first: bool) -> bool {
    let limit = ACTIVE_IDLE_TIMEOUT_US
        .min(SUBFLOW_TIMEOUT)
        .min(BULK_IDLE_US);
    (0..=limit).contains(&gap) && (!first || gap == 0)
}

#[cfg(not(feature = "dense-biflow"))]
impl CompactFlow {
    fn expiry(&self) -> crate::flows::basic_flow::Expiry {
        self.basic().expiry()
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
        Self::from_basic(basic)
    }

    fn update_flow(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        self.observe(packet, fwd)
    }

    fn close_flow(&mut self, timestamp_us: i64, cause: FlowExpireCause) {
        self.close(timestamp_us, cause);
    }

    fn write_fields(&self, output: &mut impl Record) {
        self.record().write_fields(output);
    }

    fn write_clean_fields(&self, output: &mut impl Record) {
        self.record().write_clean_fields(output);
    }

    fn get_features() -> String {
        RustiFlow::get_features()
    }

    fn get_features_without_contamination() -> String {
        RustiFlow::get_features_without_contamination()
    }

    fn get_first_timestamp_us(&self) -> i64 {
        self.expiry().first_timestamp_us
    }

    fn is_expired(&self, ts: i64, active: u64, idle: u64) -> (bool, FlowExpireCause) {
        self.expiry().is_expired(ts, active, idle)
    }

    #[cfg(feature = "experiment-deadline-index")]
    fn expiration_deadline_us(&self, active: u64, idle: u64) -> Option<i64> {
        self.expiry().expiration_deadline_us(active, idle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    pub(super) fn flow<T: Flow>(protocol: u8) -> T {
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

    pub(super) fn assert_equivalent(reference: &RustiFlow, compact: &CompactFlow) {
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
    fn both_schemas_match_rustiflow() {
        assert_eq!(CompactFlow::get_features(), RustiFlow::get_features());
        assert_eq!(
            CompactFlow::get_features_without_contamination(),
            RustiFlow::get_features_without_contamination()
        );
    }

    #[test]
    fn a_snapshot_does_not_change_live_measurements() {
        for protocol in [ip_protocol::UDP, ip_protocol::TCP, ip_protocol::ICMP] {
            let mut reference = flow::<RustiFlow>(protocol);
            let mut compact = flow::<CompactFlow>(protocol);
            assert_equivalent(&reference, &compact);
            let mut seq = [0u32, u32::MAX - 4];
            for i in 0..96 {
                let fwd = i % 17 >= 7;
                let d = usize::from(!fwd);
                let mut p = PacketFeatures {
                    protocol,
                    header_length: 20,
                    length: 140,
                    data_length: 100,
                    window_size: 8192,
                    timestamp_us: 1_000_000 + i * 31,
                    sequence_number: seq[d],
                    flags: crate::packet_features::ACK_FLAG,
                    ..Default::default()
                };
                if i % 7 == 3 || i % 7 == 4 {
                    p.data_length = 0;
                    p.length = 40;
                }
                if i == 79 {
                    p.timestamp_us -= 57;
                }
                seq[d] = seq[d].wrapping_add(p.data_length.into());
                assert_eq!(reference.update_flow(&p, fwd), compact.update_flow(&p, fwd));
                assert_equivalent(&reference, &compact);
                let mut a = reference.clone();
                let mut b = compact.clone();
                a.close_flow(p.timestamp_us, FlowExpireCause::None);
                b.close_flow(p.timestamp_us, FlowExpireCause::None);
                assert_equivalent(&a, &b);
            }
        }
    }
}

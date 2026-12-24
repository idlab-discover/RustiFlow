use crate::flows::row::{fields, Record};
use std::net::IpAddr;

use crate::packet_features::PacketFeatures;

use super::{
    basic_flow::BasicFlow,
    features::{icmp_stats::IcmpStats, util::FlowFeature},
    flow::Flow,
    util::FlowExpireCause,
};

/// Example exporter pairing ICMP measurements with `BasicFlow` lifecycle.
#[derive(Clone)]
pub struct CustomFlow {
    pub basic_flow: BasicFlow,
    pub icmp_stats: IcmpStats,
}

impl Flow for CustomFlow {
    fn new(
        flow_id: impl Into<Option<String>>,
        ipv4_source: IpAddr,
        port_source: u16,
        ipv4_destination: IpAddr,
        port_destination: u16,
        protocol: u8,
        timestamp_us: i64,
    ) -> Self {
        CustomFlow {
            basic_flow: BasicFlow::new(
                flow_id,
                ipv4_source,
                port_source,
                ipv4_destination,
                port_destination,
                protocol,
                timestamp_us,
            ),
            icmp_stats: IcmpStats::new(),
        }
    }

    fn update_flow(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        let last_timestamp_us = self.basic_flow.last_timestamp_us;
        let is_terminated = self.basic_flow.update_flow(packet, fwd);

        self.icmp_stats.update(packet, fwd, last_timestamp_us);

        is_terminated
    }

    fn close_flow(&mut self, timestamp_us: i64, cause: FlowExpireCause) {
        self.basic_flow.close_flow(timestamp_us, cause);

        self.icmp_stats.close(timestamp_us, cause);
    }

    fn write_fields(&self, output: &mut impl Record) {
        self.basic_flow.write_flow_id(output);
        fields!(
            output,
            self.icmp_stats.get_type(),
            self.icmp_stats.get_code(),
            self.icmp_stats.echo_request_count,
            self.icmp_stats.echo_reply_count,
            self.icmp_stats.error_count,
            self.icmp_stats.destination_unreachable_count
        );
    }

    fn get_features() -> String {
        "flow_id,icmp_type,icmp_code,icmp_echo_request_count,icmp_echo_reply_count,icmp_error_count,icmp_destination_unreachable_count".to_string()
    }

    fn write_clean_fields(&self, output: &mut impl Record) {
        fields!(
            output,
            self.icmp_stats.get_type(),
            self.icmp_stats.get_code(),
            self.icmp_stats.echo_request_count,
            self.icmp_stats.echo_reply_count,
            self.icmp_stats.error_count,
            self.icmp_stats.destination_unreachable_count
        );
    }

    fn get_features_without_contamination() -> String {
        "icmp_type,icmp_code,icmp_echo_request_count,icmp_echo_reply_count,icmp_error_count,icmp_destination_unreachable_count".to_string()
    }

    fn get_first_timestamp_us(&self) -> i64 {
        self.basic_flow.first_timestamp_us
    }

    fn is_expired(
        &self,
        timestamp_us: i64,
        active_timeout: u64,
        idle_timeout: u64,
    ) -> (bool, FlowExpireCause) {
        self.basic_flow
            .is_expired(timestamp_us, active_timeout, idle_timeout)
    }

    #[cfg(feature = "experiment-deadline-index")]
    fn expiration_deadline_us(&self, active_timeout: u64, idle_timeout: u64) -> Option<i64> {
        self.basic_flow
            .expiration_deadline_us(active_timeout, idle_timeout)
    }
}

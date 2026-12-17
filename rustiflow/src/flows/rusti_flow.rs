#[cfg(feature = "compact-biflow")]
pub(crate) mod biflow;
#[cfg(feature = "compact-biflow")]
pub(crate) use biflow as compact;
#[cfg(all(feature = "compact-flow", not(feature = "compact-biflow")))]
pub(crate) mod compact;

use crate::flows::row::Record;
use common::ip_protocol;
use std::net::IpAddr;

use crate::{
    flows::{
        features::util::{safe_div, safe_div_int, safe_per_second_rate},
        util::iana_port_mapping,
    },
    packet_features::PacketFeatures,
};

use super::{
    basic_flow::BasicFlow,
    features::{
        active_idle_stats::ActiveIdleStats, bulk_stats::BulkStats, header_stats::HeaderLengthStats,
        iat_stats::IATStats, icmp_stats::IcmpStats, packet_stats::PacketLengthStats,
        payload_stats::PayloadLengthStats, retransmission_stats::RetransmissionStats,
        subflow_stats::SubflowStats, tcp_flag_stats::TcpFlagStats,
        tcp_quality_stats::TcpQualityStats, timing_stats::TimingStats, util::FlowFeature,
        window_size_stats::WindowSizeStats,
    },
    flow::Flow,
    util::FlowExpireCause,
};

/// Represents a Rusti Flow, a super-set of features from CICFlowMeter, CIDDS, NFStream and more.
// Keep the measurements updated on every packet contiguous. The bulk and
// active/idle summaries at the far end change only at period boundaries.
#[repr(C)]
#[derive(Clone)]
pub struct RustiFlow {
    pub basic_flow: BasicFlow,
    pub packet_len_stats: PacketLengthStats,
    pub header_len_stats: HeaderLengthStats,
    pub payload_len_stats: PayloadLengthStats,
    pub iat_stats: IATStats,
    pub subflow_stats: SubflowStats,
    pub window_size_stats: WindowSizeStats,
    pub tcp_flags_stats: TcpFlagStats,
    pub tcp_quality_stats: TcpQualityStats,
    pub retransmission_stats: RetransmissionStats,
    pub icmp_stats: IcmpStats,
    pub active_idle_stats: ActiveIdleStats,
    pub bulk_stats: BulkStats,
}

impl RustiFlow {
    fn from_basic(basic_flow: BasicFlow) -> Self {
        let timestamp_us = basic_flow.first_timestamp_us;
        Self {
            basic_flow,
            packet_len_stats: PacketLengthStats::new(),
            iat_stats: IATStats::new(),
            tcp_flags_stats: TcpFlagStats::new(),
            header_len_stats: HeaderLengthStats::new(),
            payload_len_stats: PayloadLengthStats::new(),
            bulk_stats: BulkStats::new(),
            subflow_stats: SubflowStats::new(),
            active_idle_stats: ActiveIdleStats::new(timestamp_us),
            icmp_stats: IcmpStats::new(),
            retransmission_stats: RetransmissionStats::new(),
            tcp_quality_stats: TcpQualityStats::new(),
            window_size_stats: WindowSizeStats::new(),
        }
    }

    fn update_without_lengths(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        let last_timestamp_us = self.basic_flow.last_timestamp_us;
        let is_terminated = self.basic_flow.update_flow(packet, fwd);

        self.iat_stats.update(packet, fwd, last_timestamp_us);
        self.bulk_stats.update(packet, fwd, last_timestamp_us);
        self.subflow_stats.update(packet, fwd, last_timestamp_us);
        self.active_idle_stats
            .update(packet, fwd, last_timestamp_us);
        // Protocol is part of the flow key. Non-TCP packets carry no TCP
        // state, and an empty window summary exports the same zeros.
        if packet.protocol == ip_protocol::TCP {
            self.tcp_flags_stats.update(packet, fwd, last_timestamp_us);
            self.retransmission_stats
                .update(packet, fwd, last_timestamp_us);
            self.tcp_quality_stats
                .update(packet, fwd, last_timestamp_us);
            self.window_size_stats
                .update(packet, fwd, last_timestamp_us);
        } else {
            self.icmp_stats.update(packet, fwd, last_timestamp_us);
        }
        if is_terminated {
            self.close_features(packet.timestamp_us, self.basic_flow.flow_expire_cause);
        }
        is_terminated
    }

    fn close_features(&mut self, timestamp_us: i64, cause: FlowExpireCause) {
        self.packet_len_stats.close(timestamp_us, cause);
        self.iat_stats.close(timestamp_us, cause);
        self.tcp_flags_stats.close(timestamp_us, cause);
        self.header_len_stats.close(timestamp_us, cause);
        self.payload_len_stats.close(timestamp_us, cause);
        self.bulk_stats.close(timestamp_us, cause);
        self.subflow_stats.close(timestamp_us, cause);
        self.active_idle_stats.close(timestamp_us, cause);
        self.icmp_stats.close(timestamp_us, cause);
        self.retransmission_stats.close(timestamp_us, cause);
        self.tcp_quality_stats.close(timestamp_us, cause);
        self.window_size_stats.close(timestamp_us, cause);
    }
}

impl Flow for RustiFlow {
    fn new(
        flow_id: impl Into<Option<String>>,
        ipv4_source: IpAddr,
        port_source: u16,
        ipv4_destination: IpAddr,
        port_destination: u16,
        protocol: u8,
        timestamp_us: i64,
    ) -> Self {
        Self::from_basic(BasicFlow::new(
            flow_id,
            ipv4_source,
            port_source,
            ipv4_destination,
            port_destination,
            protocol,
            timestamp_us,
        ))
    }

    fn update_flow(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        let last = self.basic_flow.last_timestamp_us;
        self.packet_len_stats.update(packet, fwd, last);
        self.header_len_stats.update(packet, fwd, last);
        self.payload_len_stats.update(packet, fwd, last);
        self.update_without_lengths(packet, fwd)
    }

    fn close_flow(&mut self, timestamp_us: i64, cause: FlowExpireCause) {
        self.basic_flow.close_flow(timestamp_us, cause);
        self.close_features(timestamp_us, cause);
    }

    fn write_fields(&self, output: &mut impl Record) {
        let duration_us = self.basic_flow.get_flow_duration_usec();
        self.basic_flow.write_flow_id(output);
        output.field(self.basic_flow.ip_source);
        output.field(self.basic_flow.port_source);
        output.field(self.basic_flow.ip_destination);
        output.field(self.basic_flow.port_destination);
        output.field(self.basic_flow.protocol);
        output.field(self.basic_flow.get_ip_version());
        output.field(self.basic_flow.get_source_ip_scope().as_str());
        output.field(self.basic_flow.get_destination_ip_scope().as_str());
        output.field(self.basic_flow.get_path_locality().as_str());
        output.field(self.basic_flow.get_first_timestamp());
        output.field(self.basic_flow.get_last_timestamp());
        output.field(duration_us);
        output.field(self.basic_flow.flow_expire_cause.as_str());
        output.field(u8::from(self.basic_flow.tcp_handshake_completed));
        output.field(u8::from(self.basic_flow.tcp_reset_before_handshake));
        output.field(u8::from(self.basic_flow.tcp_reset_after_handshake));
        output.field(self.basic_flow.tcp_close_style.as_str());
        self.iat_stats.timing.write_fields(output);
        self.iat_stats.write_fields(output);
        self.packet_len_stats.write_fields(output);
        self.header_len_stats.write_fields(output);
        self.payload_len_stats.write_fields(output);
        self.bulk_stats.write_fields(output);
        self.subflow_stats.write_fields(output);
        self.active_idle_stats.write_fields(output);
        self.icmp_stats.write_fields(output);
        self.retransmission_stats.write_fields(output);
        self.tcp_quality_stats.write_fields(output);
        self.window_size_stats.write_fields(output);
        self.tcp_flags_stats.write_fields(output);
        output.field(safe_per_second_rate(
            self.payload_len_stats.payload_len.get_total(),
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.payload_len.get_count() as f64,
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.fwd_payload_len.get_total(),
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.fwd_payload_len.get_count() as f64,
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.bwd_payload_len.get_total(),
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.bwd_payload_len.get_count() as f64,
            duration_us as f64,
        ));
        output.field(safe_div_int(
            self.payload_len_stats.fwd_payload_len.get_count(),
            self.subflow_stats.subflow_count,
        ));
        output.field(safe_div(
            self.payload_len_stats.fwd_payload_len.get_total(),
            self.subflow_stats.subflow_count as f64,
        ));
        output.field(safe_div_int(
            self.payload_len_stats.bwd_payload_len.get_count(),
            self.subflow_stats.subflow_count,
        ));
        output.field(safe_div(
            self.payload_len_stats.bwd_payload_len.get_total(),
            self.subflow_stats.subflow_count as f64,
        ));
        output.field(safe_div_int(
            self.payload_len_stats.bwd_payload_len.get_count(),
            self.payload_len_stats.fwd_payload_len.get_count(),
        ));
    }

    fn get_features() -> String {
        vec![
            "flow_id".to_string(),
            "source_ip".to_string(),
            "source_port".to_string(),
            "destination_ip".to_string(),
            "destination_port".to_string(),
            "protocol".to_string(),
            "ip_version".to_string(),
            "source_ip_scope".to_string(),
            "destination_ip_scope".to_string(),
            "path_locality".to_string(),
            "timestamp_first".to_string(),
            "timestamp_last".to_string(),
            "flow_duration_us".to_string(),
            "flow_expire_cause".to_string(),
            "tcp_handshake_completed".to_string(),
            "tcp_reset_before_handshake".to_string(),
            "tcp_reset_after_handshake".to_string(),
            "tcp_close_style".to_string(),
            TimingStats::headers(),
            IATStats::headers(),
            PacketLengthStats::headers(),
            HeaderLengthStats::headers(),
            PayloadLengthStats::headers(),
            BulkStats::headers(),
            SubflowStats::headers(),
            ActiveIdleStats::headers(),
            IcmpStats::headers(),
            RetransmissionStats::headers(),
            TcpQualityStats::headers(),
            WindowSizeStats::headers(),
            TcpFlagStats::headers(),
            "flow_bytes_s".to_string(),
            "flow_packets_s".to_string(),
            "fwd_bytes_s".to_string(),
            "fwd_packets_s".to_string(),
            "bwd_bytes_s".to_string(),
            "bwd_packets_s".to_string(),
            "fwd_subflow_packets_mean".to_string(),
            "fwd_subflow_bytes_mean".to_string(),
            "bwd_subflow_packets_mean".to_string(),
            "bwd_subflow_bytes_mean".to_string(),
            "up_down_ratio".to_string(),
        ]
        .join(",")
    }

    fn write_clean_fields(&self, output: &mut impl Record) {
        let duration_us = self.basic_flow.get_flow_duration_usec();
        output.field(iana_port_mapping(self.basic_flow.port_source));
        output.field(iana_port_mapping(self.basic_flow.port_destination));
        output.field(self.basic_flow.protocol);
        output.field(self.basic_flow.get_ip_version());
        output.field(self.basic_flow.get_source_ip_scope().as_str());
        output.field(self.basic_flow.get_destination_ip_scope().as_str());
        output.field(self.basic_flow.get_path_locality().as_str());
        output.field(duration_us);
        output.field(self.basic_flow.flow_expire_cause.as_str());
        output.field(u8::from(self.basic_flow.tcp_handshake_completed));
        output.field(u8::from(self.basic_flow.tcp_reset_before_handshake));
        output.field(u8::from(self.basic_flow.tcp_reset_after_handshake));
        output.field(self.basic_flow.tcp_close_style.as_str());
        output.field(self.iat_stats.timing.get_fwd_duration());
        output.field(self.iat_stats.timing.get_bwd_duration());
        self.iat_stats.write_fields(output);
        self.packet_len_stats.write_fields(output);
        self.header_len_stats.write_fields(output);
        self.payload_len_stats.write_fields(output);
        self.bulk_stats.write_fields(output);
        self.subflow_stats.write_fields(output);
        self.active_idle_stats.write_fields(output);
        self.icmp_stats.write_fields(output);
        self.retransmission_stats.write_fields(output);
        self.tcp_quality_stats.write_fields(output);
        self.window_size_stats.write_fields(output);
        self.tcp_flags_stats.write_fields(output);
        output.field(safe_per_second_rate(
            self.payload_len_stats.payload_len.get_total(),
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.payload_len.get_count() as f64,
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.fwd_payload_len.get_total(),
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.fwd_payload_len.get_count() as f64,
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.bwd_payload_len.get_total(),
            duration_us as f64,
        ));
        output.field(safe_per_second_rate(
            self.payload_len_stats.bwd_payload_len.get_count() as f64,
            duration_us as f64,
        ));
        output.field(safe_div_int(
            self.payload_len_stats.fwd_payload_len.get_count(),
            self.subflow_stats.subflow_count,
        ));
        output.field(safe_div(
            self.payload_len_stats.fwd_payload_len.get_total(),
            self.subflow_stats.subflow_count as f64,
        ));
        output.field(safe_div_int(
            self.payload_len_stats.bwd_payload_len.get_count(),
            self.subflow_stats.subflow_count,
        ));
        output.field(safe_div(
            self.payload_len_stats.bwd_payload_len.get_total(),
            self.subflow_stats.subflow_count as f64,
        ));
        output.field(safe_div_int(
            self.payload_len_stats.bwd_payload_len.get_count(),
            self.payload_len_stats.fwd_payload_len.get_count(),
        ));
    }

    fn get_features_without_contamination() -> String {
        vec![
            "source_port_iana".to_string(),
            "destination_port_iana".to_string(),
            "protocol".to_string(),
            "ip_version".to_string(),
            "source_ip_scope".to_string(),
            "destination_ip_scope".to_string(),
            "path_locality".to_string(),
            "flow_duration_us".to_string(),
            "flow_expire_cause".to_string(),
            "tcp_handshake_completed".to_string(),
            "tcp_reset_before_handshake".to_string(),
            "tcp_reset_after_handshake".to_string(),
            "tcp_close_style".to_string(),
            "fwd_duration_ms".to_string(),
            "bwd_duration_ms".to_string(),
            IATStats::headers(),
            PacketLengthStats::headers(),
            HeaderLengthStats::headers(),
            PayloadLengthStats::headers(),
            BulkStats::headers(),
            SubflowStats::headers(),
            ActiveIdleStats::headers(),
            IcmpStats::headers(),
            RetransmissionStats::headers(),
            TcpQualityStats::headers(),
            WindowSizeStats::headers(),
            TcpFlagStats::headers(),
            "flow_bytes_s".to_string(),
            "flow_packets_s".to_string(),
            "fwd_bytes_s".to_string(),
            "fwd_packets_s".to_string(),
            "bwd_bytes_s".to_string(),
            "bwd_packets_s".to_string(),
            "fwd_subflow_packets_mean".to_string(),
            "fwd_subflow_bytes_mean".to_string(),
            "bwd_subflow_packets_mean".to_string(),
            "bwd_subflow_bytes_mean".to_string(),
            "up_down_ratio".to_string(),
        ]
        .join(",")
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

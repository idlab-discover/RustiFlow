#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::{
        flows::{
            basic_flow::{BasicFlow, TcpCloseStyle},
            flow::Flow,
            util::FlowExpireCause,
        },
        packet_features::{PacketFeatures, ACK_FLAG, FIN_FLAG, RST_FLAG, SYN_FLAG},
    };

    fn build_packet(
        source_ip: IpAddr,
        source_port: u16,
        destination_ip: IpAddr,
        destination_port: u16,
        timestamp_us: i64,
    ) -> PacketFeatures {
        PacketFeatures {
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            protocol: 6,
            timestamp_us,
            ..Default::default()
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn handshake_state_fits_the_existing_flow_and_packet_layouts() {
        let flow_bytes = if cfg!(all(
            feature = "deferred-biflow",
            not(feature = "dense-biflow")
        )) {
            72
        } else {
            120
        };
        assert_eq!(
            (size_of::<BasicFlow>(), size_of::<PacketFeatures>()),
            (flow_bytes, 88)
        );
    }

    #[test]
    fn generated_flow_ids_use_the_forward_tuple_and_preserve_explicit_labels() {
        let client = "2001:db8::2".parse().unwrap();
        let server = "2001:db8::1".parse().unwrap();
        let make = |label| BasicFlow::new(label, client, 8080, server, 443, 6, 0);
        let generated = make(None);
        for (flow, expected) in [
            (&generated, "2001:db8::2:8080-2001:db8::1:443-6"),
            (&make(Some("label".to_owned())), "label"),
            (&make(Some(String::new())), ""),
        ] {
            assert_eq!(flow.dump().split(',').next(), Some(expected));
            assert_eq!(
                flow.dump_without_contamination(),
                generated.dump_without_contamination()
            );
        }
    }

    #[test]
    fn snapshots_keep_independent_original_endpoints() {
        let client = "2001:db8::2".parse().unwrap();
        let server = "2001:db8::1".parse().unwrap();
        let original = BasicFlow::new(None, client, 8080, server, 443, 6, 0);
        let mut snapshot = original.clone();
        snapshot.port_source = 8081;
        assert_eq!(
            (original.flow_key(), snapshot.flow_key()),
            (
                crate::flow_key::FlowKey::new(client, 8080, server, 443, 6),
                crate::flow_key::FlowKey::new(client, 8081, server, 443, 6)
            )
        );
        assert_eq!(
            original.dump_without_contamination(),
            snapshot.dump_without_contamination()
        );
    }

    #[test]
    fn older_timestamps_do_not_expire_a_flow() {
        let mut flow = BasicFlow::new(
            "time-order".to_string(),
            "10.0.0.1".parse().unwrap(),
            40000,
            "10.0.0.2".parse().unwrap(),
            443,
            6,
            5_000_000,
        );
        flow.last_timestamp_us = 10_000_000;
        for timestamp in [i64::MIN, 0, 5_000_000, 9_000_000, 10_000_000] {
            assert_eq!(
                flow.is_expired(timestamp, 120, 60),
                (false, FlowExpireCause::None)
            );
        }
        assert_eq!(
            flow.is_expired(70_000_000, 120, 60),
            (false, FlowExpireCause::None)
        );
        assert_eq!(
            flow.is_expired(71_000_000, 120, 60),
            (true, FlowExpireCause::IdleTimeout)
        );
        assert_eq!(
            flow.is_expired(126_000_000, 120, 600),
            (true, FlowExpireCause::ActiveTimeout)
        );
    }

    #[cfg(feature = "experiment-deadline-index")]
    #[test]
    fn expiry_deadline_matches_saturating_elapsed_time() {
        let mut flow = BasicFlow::new(
            "extreme-time".to_string(),
            "10.0.0.1".parse().unwrap(),
            40_000,
            "10.0.0.2".parse().unwrap(),
            443,
            6,
            i64::MIN,
        );
        flow.last_timestamp_us = i64::MAX - 999_999;

        let deadline = i64::MIN + 1_000_000;
        assert_eq!(flow.expiration_deadline_us(0, 0), Some(deadline));
        assert!(!flow.is_expired(deadline - 1, 0, 0).0);
        assert_eq!(
            flow.is_expired(deadline, 0, 0),
            (true, FlowExpireCause::ActiveTimeout)
        );

        let unreachable = (i64::MAX / 1_000_000) as u64;
        assert_eq!(flow.expiration_deadline_us(unreachable, 0), None);
        assert!(!flow.is_expired(i64::MAX, unreachable, 0).0);
        assert_eq!(flow.expiration_deadline_us(u64::MAX, u64::MAX), None);
    }

    #[test]
    fn tcp_fin_handshake_terminates_flow() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut flow = BasicFlow::new(
            "flow-2".to_string(),
            ip_source,
            50000,
            ip_destination,
            80,
            6,
            1_000_000,
        );

        let mut fin_fwd = build_packet(ip_source, 50000, ip_destination, 80, 1_000_100);
        fin_fwd.flags = FIN_FLAG;
        fin_fwd.sequence_number = 100;
        assert!(!flow.update_flow(&fin_fwd, true));

        let mut ack_bwd = build_packet(ip_destination, 80, ip_source, 50000, 1_000_200);
        ack_bwd.flags = ACK_FLAG;
        ack_bwd.sequence_number_ack = 101;
        assert!(!flow.update_flow(&ack_bwd, false));

        let mut fin_bwd = build_packet(ip_destination, 80, ip_source, 50000, 1_000_300);
        fin_bwd.flags = FIN_FLAG;
        fin_bwd.sequence_number = 200;
        assert!(!flow.update_flow(&fin_bwd, false));

        let mut ack_fwd = build_packet(ip_source, 50000, ip_destination, 80, 1_000_400);
        ack_fwd.flags = ACK_FLAG;
        ack_fwd.sequence_number_ack = 201;
        assert!(flow.update_flow(&ack_fwd, true));
        assert_eq!(flow.flow_expire_cause, FlowExpireCause::TcpTermination);
        assert_eq!(flow.tcp_close_style, TcpCloseStyle::FourWayFin);
    }

    #[test]
    fn tcp_handshake_completion_is_tracked() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut flow = BasicFlow::new(
            "flow-3".to_string(),
            ip_source,
            50001,
            ip_destination,
            443,
            6,
            1_000_000,
        );

        let mut syn = build_packet(ip_source, 50001, ip_destination, 443, 1_000_100);
        syn.flags = SYN_FLAG;
        assert!(!flow.update_flow(&syn, true));
        assert!(!flow.tcp_handshake_completed);

        let mut syn_ack = build_packet(ip_destination, 443, ip_source, 50001, 1_000_200);
        syn_ack.flags = SYN_FLAG | ACK_FLAG;
        syn_ack.sequence_number = 700;
        syn_ack.sequence_number_ack = 1;
        assert!(!flow.update_flow(&syn_ack, false));
        assert!(!flow.tcp_handshake_completed);

        let mut ack = build_packet(ip_source, 50001, ip_destination, 443, 1_000_300);
        ack.flags = ACK_FLAG;
        ack.sequence_number_ack = 701;
        assert!(!flow.update_flow(&ack, true));

        assert!(flow.tcp_handshake_completed);
        assert!(!flow.tcp_reset_before_handshake);
        assert!(!flow.tcp_reset_after_handshake);
    }

    #[test]
    fn tcp_reset_before_handshake_is_classified() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut flow = BasicFlow::new(
            "flow-4".to_string(),
            ip_source,
            50002,
            ip_destination,
            22,
            6,
            1_000_000,
        );

        let mut syn = build_packet(ip_source, 50002, ip_destination, 22, 1_000_100);
        syn.flags = SYN_FLAG;
        assert!(!flow.update_flow(&syn, true));

        let mut rst = build_packet(ip_destination, 22, ip_source, 50002, 1_000_200);
        rst.flags = RST_FLAG;
        assert!(flow.update_flow(&rst, false));

        assert_eq!(flow.flow_expire_cause, FlowExpireCause::TcpReset);
        assert!(!flow.tcp_handshake_completed);
        assert!(flow.tcp_reset_before_handshake);
        assert!(!flow.tcp_reset_after_handshake);
        assert_eq!(flow.tcp_close_style, TcpCloseStyle::Reset);
    }

    #[test]
    fn tcp_reset_after_handshake_is_classified() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut flow = BasicFlow::new(
            "flow-5".to_string(),
            ip_source,
            50003,
            ip_destination,
            22,
            6,
            1_000_000,
        );

        let mut syn = build_packet(ip_source, 50003, ip_destination, 22, 1_000_100);
        syn.flags = SYN_FLAG;
        assert!(!flow.update_flow(&syn, true));

        let mut syn_ack = build_packet(ip_destination, 22, ip_source, 50003, 1_000_200);
        syn_ack.flags = SYN_FLAG | ACK_FLAG;
        syn_ack.sequence_number = 900;
        syn_ack.sequence_number_ack = 1;
        assert!(!flow.update_flow(&syn_ack, false));

        let mut ack = build_packet(ip_source, 50003, ip_destination, 22, 1_000_300);
        ack.flags = ACK_FLAG;
        ack.sequence_number_ack = 901;
        assert!(!flow.update_flow(&ack, true));

        let mut rst = build_packet(ip_destination, 22, ip_source, 50003, 1_000_400);
        rst.flags = RST_FLAG;
        assert!(flow.update_flow(&rst, false));

        assert_eq!(flow.flow_expire_cause, FlowExpireCause::TcpReset);
        assert!(flow.tcp_handshake_completed);
        assert!(!flow.tcp_reset_before_handshake);
        assert!(flow.tcp_reset_after_handshake);
        assert_eq!(flow.tcp_close_style, TcpCloseStyle::Reset);
    }

    #[test]
    fn ack_only_packet_does_not_complete_tcp_handshake() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));
        let mut flow = BasicFlow::new(
            "flow-6".to_string(),
            ip_source,
            50010,
            ip_destination,
            443,
            6,
            1_000_000,
        );

        let mut ack = build_packet(ip_source, 50010, ip_destination, 443, 1_000_100);
        ack.flags = ACK_FLAG;
        ack.sequence_number_ack = 42;
        assert!(!flow.update_flow(&ack, true));

        assert!(!flow.tcp_handshake_completed);
        assert_eq!(flow.flow_expire_cause, FlowExpireCause::None);
    }

    #[test]
    fn syn_ack_without_initial_syn_does_not_complete_handshake() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2));
        let mut flow = BasicFlow::new(
            "flow-7".to_string(),
            ip_source,
            50011,
            ip_destination,
            443,
            6,
            1_000_000,
        );

        let mut syn_ack = build_packet(ip_destination, 443, ip_source, 50011, 1_000_100);
        syn_ack.flags = SYN_FLAG | ACK_FLAG;
        syn_ack.sequence_number = 1000;
        assert!(!flow.update_flow(&syn_ack, false));

        let mut ack = build_packet(ip_source, 50011, ip_destination, 443, 1_000_200);
        ack.flags = ACK_FLAG;
        ack.sequence_number_ack = 1001;
        assert!(!flow.update_flow(&ack, true));

        assert!(!flow.tcp_handshake_completed);
        assert_eq!(flow.flow_expire_cause, FlowExpireCause::None);
    }

    #[test]
    fn fin_with_payload_uses_payload_sequence_space_for_termination() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 2));
        let mut flow = BasicFlow::new(
            "flow-8".to_string(),
            ip_source,
            50012,
            ip_destination,
            80,
            6,
            1_000_000,
        );

        let mut fin_fwd = build_packet(ip_source, 50012, ip_destination, 80, 1_000_100);
        fin_fwd.flags = FIN_FLAG;
        fin_fwd.sequence_number = 100;
        fin_fwd.data_length = 20;
        assert!(!flow.update_flow(&fin_fwd, true));

        let mut ack_bwd = build_packet(ip_destination, 80, ip_source, 50012, 1_000_200);
        ack_bwd.flags = ACK_FLAG;
        ack_bwd.sequence_number_ack = 121;
        assert!(!flow.update_flow(&ack_bwd, false));

        let mut fin_bwd = build_packet(ip_destination, 80, ip_source, 50012, 1_000_300);
        fin_bwd.flags = FIN_FLAG;
        fin_bwd.sequence_number = 200;
        assert!(!flow.update_flow(&fin_bwd, false));

        let mut ack_fwd = build_packet(ip_source, 50012, ip_destination, 80, 1_000_400);
        ack_fwd.flags = ACK_FLAG;
        ack_fwd.sequence_number_ack = 201;
        assert!(flow.update_flow(&ack_fwd, true));

        assert_eq!(flow.flow_expire_cause, FlowExpireCause::TcpTermination);
    }

    #[test]
    fn non_tcp_flows_ignore_rst_classification() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 4, 2));
        let mut flow = BasicFlow::new(
            "flow-9".to_string(),
            ip_source,
            53000,
            ip_destination,
            53,
            17,
            1_000_000,
        );

        let mut packet = build_packet(ip_source, 53000, ip_destination, 53, 1_000_100);
        packet.protocol = 17;
        packet.flags = RST_FLAG;
        assert!(!flow.update_flow(&packet, true));

        assert_eq!(flow.flow_expire_cause, FlowExpireCause::None);
        assert!(!flow.tcp_handshake_completed);
        assert!(!flow.tcp_reset_before_handshake);
        assert!(!flow.tcp_reset_after_handshake);
        flow.close_flow(2_000_000, FlowExpireCause::IdleTimeout);
        assert_eq!(flow.tcp_close_style, TcpCloseStyle::NotApplicable);
    }

    #[test]
    fn three_segment_tcp_close_terminates_after_final_ack() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 5, 2));
        let mut flow = BasicFlow::new(
            "flow-10".to_string(),
            ip_source,
            50013,
            ip_destination,
            443,
            6,
            1_000_000,
        );

        let mut syn = build_packet(ip_source, 50013, ip_destination, 443, 1_000_100);
        syn.flags = SYN_FLAG;
        assert!(!flow.update_flow(&syn, true));

        let mut syn_ack = build_packet(ip_destination, 443, ip_source, 50013, 1_000_200);
        syn_ack.flags = SYN_FLAG | ACK_FLAG;
        syn_ack.sequence_number = 700;
        syn_ack.sequence_number_ack = 1;
        assert!(!flow.update_flow(&syn_ack, false));

        let mut ack = build_packet(ip_source, 50013, ip_destination, 443, 1_000_300);
        ack.flags = ACK_FLAG;
        ack.sequence_number_ack = 701;
        assert!(!flow.update_flow(&ack, true));
        assert!(flow.tcp_handshake_completed);

        let mut fin_fwd = build_packet(ip_source, 50013, ip_destination, 443, 1_000_400);
        fin_fwd.flags = FIN_FLAG;
        fin_fwd.sequence_number = 100;
        assert!(!flow.update_flow(&fin_fwd, true));

        let mut fin_ack_bwd = build_packet(ip_destination, 443, ip_source, 50013, 1_000_500);
        fin_ack_bwd.flags = FIN_FLAG | ACK_FLAG;
        fin_ack_bwd.sequence_number = 701;
        fin_ack_bwd.sequence_number_ack = 101;
        assert!(!flow.update_flow(&fin_ack_bwd, false));

        let mut final_ack = build_packet(ip_source, 50013, ip_destination, 443, 1_000_600);
        final_ack.flags = ACK_FLAG;
        final_ack.sequence_number_ack = 702;
        assert!(flow.update_flow(&final_ack, true));

        assert_eq!(flow.flow_expire_cause, FlowExpireCause::TcpTermination);
        assert!(flow.tcp_handshake_completed);
        assert_eq!(flow.tcp_close_style, TcpCloseStyle::FourWayFin);
    }

    #[test]
    fn half_close_style_is_preserved_when_timeout_happens_after_single_fin() {
        let ip_source = IpAddr::V4(Ipv4Addr::new(10, 0, 6, 1));
        let ip_destination = IpAddr::V4(Ipv4Addr::new(10, 0, 6, 2));
        let mut flow = BasicFlow::new(
            "flow-11".to_string(),
            ip_source,
            50014,
            ip_destination,
            443,
            6,
            1_000_000,
        );

        let mut fin_fwd = build_packet(ip_source, 50014, ip_destination, 443, 1_000_100);
        fin_fwd.flags = FIN_FLAG;
        fin_fwd.sequence_number = 100;
        assert!(!flow.update_flow(&fin_fwd, true));

        flow.close_flow(2_000_000, FlowExpireCause::IdleTimeout);

        assert_eq!(flow.flow_expire_cause, FlowExpireCause::IdleTimeout);
        assert_eq!(flow.tcp_close_style, TcpCloseStyle::HalfClose);
    }
}

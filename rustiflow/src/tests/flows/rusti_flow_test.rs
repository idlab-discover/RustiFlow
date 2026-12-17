#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::{
        flows::{
            basic_flow::TcpCloseStyle,
            flow::Flow,
            rusti_flow::RustiFlow,
            util::{IpScope, PathLocality},
        },
        packet_features::{PacketFeatures, ACK_FLAG, SYN_FLAG},
    };

    fn setup_rusti_flow() -> RustiFlow {
        setup_rusti_flow_with_endpoints(
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)),
        )
    }

    fn setup_rusti_flow_with_endpoints(source_ip: IpAddr, destination_ip: IpAddr) -> RustiFlow {
        RustiFlow::new(
            "rusti-flow".to_string(),
            source_ip,
            44444,
            destination_ip,
            443,
            6,
            1_000_000,
        )
    }

    fn count_csv_fields(row: &str) -> usize {
        row.split(',').count()
    }

    fn packet(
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
            window_size: 4096,
            ..Default::default()
        }
    }

    #[test]
    fn non_tcp_flows_export_zero_windows_and_keep_icmp_measurements() {
        use common::ip_protocol;

        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for protocol in [ip_protocol::UDP, ip_protocol::ICMP] {
            let mut flow = RustiFlow::new("test".to_owned(), ip, 0, ip, 0, protocol, 0);
            let is_icmp = protocol == ip_protocol::ICMP;
            for forward in [true, false] {
                let packet = PacketFeatures {
                    protocol,
                    icmp_type: is_icmp.then_some(if forward { 8 } else { 0 }),
                    icmp_code: is_icmp.then_some(0),
                    ..Default::default()
                };
                flow.update_flow(&packet, forward);
            }
            assert_eq!(
                (
                    flow.icmp_stats.echo_request_count,
                    flow.icmp_stats.echo_reply_count
                ),
                (i64::from(is_icmp), i64::from(is_icmp))
            );
            for (headers, row) in [
                (RustiFlow::get_features(), flow.dump()),
                (
                    RustiFlow::get_features_without_contamination(),
                    flow.dump_without_contamination(),
                ),
            ] {
                let windows: Vec<_> = headers
                    .split(',')
                    .zip(row.split(','))
                    .filter_map(|(name, value)| name.contains("window_size").then_some(value))
                    .collect();
                assert_eq!(windows, ["0"; 17]);
            }
        }
    }

    #[test]
    fn cic_keeps_the_first_window_and_smallest_header_in_each_direction() {
        use crate::flows::cic_flow::CicFlow;

        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut flow = CicFlow::new("cic".to_owned(), ip, 1234, ip, 80, 6, 0);
        for (forward, header_length, window_size) in
            [(true, 32, 0), (false, 24, 1024), (true, 20, 4096)]
        {
            let packet = PacketFeatures {
                protocol: 6,
                header_length,
                window_size,
                ..Default::default()
            };
            flow.update_flow(&packet, forward);
        }
        for (headers, row) in [
            (CicFlow::get_features(), flow.dump()),
            (
                CicFlow::get_features_without_contamination(),
                flow.dump_without_contamination(),
            ),
        ] {
            let fields: std::collections::HashMap<_, _> =
                headers.split(',').zip(row.split(',')).collect();
            let names = [
                "Fwd Header Length",
                "Bwd Header Length",
                "FWD Init Win Bytes",
                "Bwd Init Win Bytes",
                "Fwd Seg Size Min",
                "Bwd Seg Size Min",
            ];
            assert_eq!(
                names.map(|name| fields[name]),
                ["52", "24", "0", "1024", "20", "24"]
            );
        }
    }

    #[test]
    fn bulk_rates_match_in_both_exporters_and_serialization_paths() {
        use crate::flows::{cic_flow::CicFlow, util::FlowExpireCause};

        fn check<F: Flow>(rate_names: [&str; 2]) {
            let mut flow = F::new(
                "bulk".to_string(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                1234,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                80,
                17,
                1_000_000,
            );
            for (forward, base) in [(true, 1_000_000), (false, 2_000_000)] {
                for delta in [0, 1, 2, 5] {
                    let packet = PacketFeatures {
                        timestamp_us: base + delta,
                        protocol: 17,
                        length: 100,
                        ..Default::default()
                    };
                    flow.update_flow(&packet, forward);
                }
            }
            flow.close_flow(2_000_005, FlowExpireCause::ExporterShutdown);
            for (headers, dump, clean) in [
                (F::get_features(), flow.dump(), false),
                (
                    F::get_features_without_contamination(),
                    flow.dump_without_contamination(),
                    true,
                ),
            ] {
                let mut appended = String::new();
                if clean {
                    flow.write_clean_fields(&mut crate::flows::row::CsvRow::new(&mut appended));
                } else {
                    flow.write_fields(&mut crate::flows::row::CsvRow::new(&mut appended));
                }
                assert_eq!(appended, dump);
                let values: std::collections::HashMap<_, _> =
                    headers.split(',').zip(dump.split(',')).collect();
                for name in rate_names {
                    let rate = values[name].parse::<f64>().unwrap();
                    assert!((rate - 80_000_000.0).abs() < 1e-6);
                }
            }
        }
        check::<RustiFlow>(["fwd_bulk_rate_s", "bwd_bulk_rate_s"]);
        check::<CicFlow>(["Fwd Bulk Rate Avg", "Bwd Bulk Rate Avg"]);
    }

    #[tokio::test]
    async fn tcp_teardown_exports_the_last_active_period_and_open_bulk() {
        use crate::{
            flow_table::FlowTable,
            flows::cic_flow::CicFlow,
            packet_features::{FIN_FLAG, RST_FLAG},
        };
        use tokio::sync::mpsc;

        async fn check<F: Flow>(fields: [&str; 2]) {
            let (sender, mut receiver) = mpsc::channel(4);
            let mut table = FlowTable::<F>::new(60, 60, None, sender, 1);
            let client = Ipv4Addr::LOCALHOST.into();
            let server = Ipv4Addr::UNSPECIFIED.into();
            // The reset is the fourth packet in a 400-byte forward bulk.
            // Reuse the tuple immediately for a graceful close.
            for (us, forward, flags, seq, ack) in [
                (0, true, ACK_FLAG, 1, 1),
                (1_000, true, ACK_FLAG, 1, 1),
                (2_000, true, ACK_FLAG, 1, 1),
                (4_000, true, RST_FLAG, 1, 1),
                (5_000, true, FIN_FLAG, 100, 0),
                (7_000, false, FIN_FLAG | ACK_FLAG, 500, 101),
                (9_000, true, ACK_FLAG, 101, 501),
            ] {
                let mut packet = if forward {
                    packet(client, 1234, server, 443, 1_000_000 + us)
                } else {
                    packet(server, 443, client, 1234, 1_000_000 + us)
                };
                packet.length = 100;
                packet.flags = flags;
                packet.sequence_number = seq;
                packet.sequence_number_ack = ack;
                table.process_packet(&packet).await;
            }
            for expected in [[4.0, 100_000.0], [4.0, 0.0]] {
                let flow = receiver.try_recv().unwrap();
                for (headers, row) in [
                    (F::get_features(), flow.dump()),
                    (
                        F::get_features_without_contamination(),
                        flow.dump_without_contamination(),
                    ),
                ] {
                    let values: std::collections::HashMap<_, _> =
                        headers.split(',').zip(row.split(',')).collect();
                    assert_eq!(
                        fields.map(|key| values[key].parse::<f64>().unwrap()),
                        expected
                    );
                }
            }
            assert!(receiver.is_empty());
        }
        check::<RustiFlow>(["active_total", "fwd_bulk_rate_s"]).await;
        check::<CicFlow>(["Active Mean", "Fwd Bulk Rate Avg"]).await;
        #[cfg(feature = "compact-flow")]
        check::<crate::flows::rusti_flow::compact::CompactFlow>([
            "active_total",
            "fwd_bulk_rate_s",
        ])
        .await;
    }

    #[test]
    fn dump_matches_feature_headers() {
        let flow = setup_rusti_flow();

        assert_eq!(count_csv_fields(&RustiFlow::get_features()), 203);
        assert_eq!(
            count_csv_fields(&flow.dump()),
            count_csv_fields(&RustiFlow::get_features())
        );
        assert_eq!(
            count_csv_fields(&flow.dump_without_contamination()),
            count_csv_fields(&RustiFlow::get_features_without_contamination())
        );
    }

    #[test]
    fn rusti_flow_classifies_ip_scope_and_path_locality_across_endpoint_types() {
        let cases = [
            (
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                4,
                IpScope::Private,
                IpScope::Private,
                PathLocality::Private,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                4,
                IpScope::Shared,
                IpScope::Global,
                PathLocality::Mixed,
            ),
            (
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                4,
                IpScope::Loopback,
                IpScope::Loopback,
                PathLocality::Loopback,
            ),
            (
                IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)),
                4,
                IpScope::LinkLocal,
                IpScope::LinkLocal,
                PathLocality::LinkLocal,
            ),
            (
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                6,
                IpScope::Loopback,
                IpScope::Loopback,
                PathLocality::Loopback,
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
                6,
                IpScope::Private,
                IpScope::Private,
                PathLocality::Private,
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)),
                6,
                IpScope::LinkLocal,
                IpScope::LinkLocal,
                PathLocality::LinkLocal,
            ),
            (
                IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 8888)),
                6,
                IpScope::Multicast,
                IpScope::Global,
                PathLocality::Multicast,
            ),
        ];

        for (
            source_ip,
            destination_ip,
            ip_version,
            source_scope,
            destination_scope,
            path_locality,
        ) in cases
        {
            let flow = setup_rusti_flow_with_endpoints(source_ip, destination_ip);

            assert_eq!(
                (
                    flow.basic_flow.get_ip_version(),
                    flow.basic_flow.get_source_ip_scope(),
                    flow.basic_flow.get_destination_ip_scope(),
                    flow.basic_flow.get_path_locality(),
                ),
                (ip_version, source_scope, destination_scope, path_locality)
            );
        }
    }

    #[test]
    fn rusti_flow_exports_endpoint_scope_and_path_locality_in_both_schemas() {
        let flow = setup_rusti_flow_with_endpoints(
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        );

        let full_fields: Vec<_> = flow.dump().split(',').map(str::to_string).collect();
        let clean_fields: Vec<_> = flow
            .dump_without_contamination()
            .split(',')
            .map(str::to_string)
            .collect();

        assert_eq!(
            &full_fields[..10],
            &[
                "rusti-flow".to_string(),
                "100.64.0.1".to_string(),
                "44444".to_string(),
                "8.8.8.8".to_string(),
                "443".to_string(),
                "6".to_string(),
                "4".to_string(),
                "shared".to_string(),
                "global".to_string(),
                "mixed".to_string(),
            ]
        );
        assert_eq!(
            &clean_fields[..7],
            &[
                "registered".to_string(),
                "well-known".to_string(),
                "6".to_string(),
                "4".to_string(),
                "shared".to_string(),
                "global".to_string(),
                "mixed".to_string(),
            ]
        );
    }

    #[test]
    fn rusti_flow_updates_lifecycle_timing_and_retransmission_features_together() {
        let source_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
        let destination_ip = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2));
        let mut flow = setup_rusti_flow();

        let mut syn = packet(source_ip, 44444, destination_ip, 443, 1_000_100);
        syn.flags = SYN_FLAG;
        assert!(!flow.update_flow(&syn, true));

        let mut syn_ack = packet(destination_ip, 443, source_ip, 44444, 1_000_200);
        syn_ack.flags = SYN_FLAG | ACK_FLAG;
        syn_ack.sequence_number = 700;
        assert!(!flow.update_flow(&syn_ack, false));

        let mut ack = packet(source_ip, 44444, destination_ip, 443, 1_000_300);
        ack.flags = ACK_FLAG;
        ack.sequence_number_ack = 701;
        assert!(!flow.update_flow(&ack, true));

        let mut data = packet(source_ip, 44444, destination_ip, 443, 1_001_000);
        data.flags = ACK_FLAG;
        data.sequence_number = 100;
        data.sequence_number_ack = 701;
        data.data_length = 100;
        assert!(!flow.update_flow(&data, true));

        let mut ack_bwd = packet(destination_ip, 443, source_ip, 44444, 1_001_500);
        ack_bwd.flags = ACK_FLAG;
        ack_bwd.sequence_number = 701;
        ack_bwd.sequence_number_ack = 200;
        assert!(!flow.update_flow(&ack_bwd, false));

        let mut duplicate_ack_bwd = packet(destination_ip, 443, source_ip, 44444, 1_001_650);
        duplicate_ack_bwd.flags = ACK_FLAG;
        duplicate_ack_bwd.sequence_number = 702;
        duplicate_ack_bwd.sequence_number_ack = 200;
        assert!(!flow.update_flow(&duplicate_ack_bwd, false));

        let mut zero_window_bwd = packet(destination_ip, 443, source_ip, 44444, 1_001_700);
        zero_window_bwd.flags = ACK_FLAG;
        zero_window_bwd.sequence_number = 703;
        zero_window_bwd.sequence_number_ack = 200;
        zero_window_bwd.window_size = 0;
        assert!(!flow.update_flow(&zero_window_bwd, false));

        let mut overlap = packet(source_ip, 44444, destination_ip, 443, 1_001_800);
        overlap.flags = ACK_FLAG;
        overlap.sequence_number = 150;
        overlap.sequence_number_ack = 701;
        overlap.data_length = 100;
        assert!(!flow.update_flow(&overlap, true));

        assert!(flow.basic_flow.tcp_handshake_completed);
        assert_eq!(flow.basic_flow.tcp_close_style, TcpCloseStyle::None);
        assert_eq!(flow.retransmission_stats.fwd_retransmission_count, 1);
        assert_eq!(flow.retransmission_stats.bwd_retransmission_count, 0);
        assert_eq!(flow.tcp_quality_stats.fwd_duplicate_ack_count, 0);
        assert_eq!(flow.tcp_quality_stats.bwd_duplicate_ack_count, 1);
        assert_eq!(flow.tcp_quality_stats.fwd_zero_window_count, 0);
        assert_eq!(flow.tcp_quality_stats.bwd_zero_window_count, 1);
        assert_eq!(flow.iat_stats.iat.get_count(), 7);
        assert_eq!(flow.iat_stats.fwd_iat.get_count(), 3);
        assert_eq!(flow.iat_stats.bwd_iat.get_count(), 3);
        assert_eq!(flow.subflow_stats.subflow_count, 1);
        assert!((flow.iat_stats.timing.get_fwd_duration() - 1.7).abs() < f64::EPSILON);
        assert!((flow.iat_stats.timing.get_bwd_duration() - 1.5).abs() < f64::EPSILON);
        assert_eq!(flow.payload_len_stats.fwd_non_zero_payload_packets, 2);
        assert_eq!(flow.payload_len_stats.bwd_non_zero_payload_packets, 0);
    }
}

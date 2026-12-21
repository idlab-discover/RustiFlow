#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        num::NonZeroU64,
    };

    #[cfg(target_os = "linux")]
    use common::{EbpfEventIpv4, EbpfEventIpv6};
    use tokio::sync::mpsc;

    use crate::{
        flow_table::FlowTable,
        flows::{
            basic_flow::{BasicFlow, TcpCloseStyle},
            cidds_flow::CiddsFlow,
            flow::Flow,
            rusti_flow::RustiFlow,
            util::FlowExpireCause,
        },
        packet_features::{PacketFeatures, FIN_FLAG, RST_FLAG, SYN_FLAG},
    };

    fn build_packet(timestamp_us: i64) -> PacketFeatures {
        PacketFeatures {
            source_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            destination_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            source_port: 12345,
            destination_port: 443,
            protocol: 6,
            timestamp_us,
            ..Default::default()
        }
    }

    #[cfg(target_os = "linux")]
    struct RealtimePacketIpv4Spec {
        source_ip: Ipv4Addr,
        source_port: u16,
        destination_ip: Ipv4Addr,
        destination_port: u16,
        timestamp_us: i64,
        flags: u8,
        sequence_number: u32,
        sequence_number_ack: u32,
        data_length: u16,
    }

    #[cfg(target_os = "linux")]
    fn build_realtime_packet(spec: RealtimePacketIpv4Spec) -> PacketFeatures {
        let realtime_offset_us = 1_000_000;
        let event = EbpfEventIpv4::new(
            (spec.timestamp_us - realtime_offset_us) as u64 * 1_000,
            spec.destination_ip.octets(),
            spec.source_ip.octets(),
            spec.destination_port,
            spec.source_port,
            spec.data_length,
            40 + spec.data_length,
            4096,
            spec.flags,
            6,
            20,
            spec.sequence_number,
            spec.sequence_number_ack,
            0,
            0,
            64,
        );
        PacketFeatures::from_ebpf_event_ipv4(&event, realtime_offset_us)
    }

    #[cfg(target_os = "linux")]
    struct RealtimePacketIpv6Spec {
        source_ip: Ipv6Addr,
        source_port: u16,
        destination_ip: Ipv6Addr,
        destination_port: u16,
        timestamp_us: i64,
        flags: u8,
        sequence_number: u32,
        sequence_number_ack: u32,
        data_length: u16,
    }

    #[cfg(target_os = "linux")]
    fn build_realtime_packet_ipv6(spec: RealtimePacketIpv6Spec) -> PacketFeatures {
        let realtime_offset_us = 1_000_000;
        let event = EbpfEventIpv6::new(
            (spec.timestamp_us - realtime_offset_us) as u64 * 1_000,
            spec.destination_ip.octets(),
            spec.source_ip.octets(),
            spec.destination_port,
            spec.source_port,
            spec.data_length,
            40 + spec.data_length,
            4096,
            spec.flags,
            6,
            20,
            spec.sequence_number,
            spec.sequence_number_ack,
            0,
            0,
            64,
        );
        PacketFeatures::from_ebpf_event_ipv6(&event, realtime_offset_us)
    }

    #[tokio::test]
    async fn exports_idle_timed_out_flow_with_idle_timeout_cause() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(4);
        let mut flow_table = FlowTable::new(3600, 1, None, tx, 60);

        flow_table.process_packet(&build_packet(1_000_000)).await;
        flow_table.export_expired_flows(3_000_000).await;

        let exported_flow = rx.recv().await.expect("expected an exported flow");

        assert_eq!(
            exported_flow.flow_expire_cause,
            FlowExpireCause::IdleTimeout
        );
        assert_eq!(
            exported_flow.flow_key().to_string(),
            "192.168.1.1:12345-192.168.1.2:443-6"
        );
    }

    #[tokio::test]
    async fn sweep_resumes_after_backpressure_and_retains_live_flows() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(1);
        let mut table = FlowTable::new(4, 1, None, tx, 60);
        for (port, time) in [(1, 0), (2, 2_000_000), (3, 3_000_001), (4, 3_000_000)] {
            table
                .process_packet(&PacketFeatures {
                    source_port: port,
                    ..build_packet(time)
                })
                .await;
        }

        // The channel cannot fit the whole sweep. Port 3 is one microsecond
        // short of the idle deadline and must still be present at shutdown.
        let export = async move {
            table.export_expired_flows(5_000_000).await;
            table.export_expired_flows(5_000_000).await;
            table.export_all_flows(5_000_000).await;
        };
        let collect = async {
            let mut rows = Vec::new();
            while let Some(flow) = rx.recv().await {
                rows.push((flow.port_source, flow.flow_expire_cause));
            }
            rows.sort_by_key(|row| row.0);
            rows
        };
        let ((), rows) = tokio::join!(export, collect);
        assert_eq!(
            rows,
            [
                (1, FlowExpireCause::ActiveTimeout),
                (2, FlowExpireCause::IdleTimeout),
                (3, FlowExpireCause::ExporterShutdown),
                (4, FlowExpireCause::IdleTimeout),
            ]
        );
    }

    #[tokio::test]
    async fn preserves_tcp_reset_cause_when_packet_terminates_flow() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(4);
        let mut flow_table = FlowTable::new(3600, 120, None, tx, 60);

        let mut syn = build_packet(1_000_000);
        syn.flags = SYN_FLAG;
        flow_table.process_packet(&syn).await;

        let mut rst = build_packet(1_100_000);
        rst.flags = RST_FLAG;
        flow_table.process_packet(&rst).await;

        let exported_flow = rx.recv().await.expect("expected exported reset flow");
        assert_eq!(exported_flow.flow_expire_cause, FlowExpireCause::TcpReset);
        assert!(!exported_flow.tcp_handshake_completed);
        assert!(exported_flow.tcp_reset_before_handshake);
    }

    #[tokio::test]
    async fn does_not_reexport_first_packet_terminated_flow() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(4);
        let mut flow_table = FlowTable::new(3600, 120, None, tx, 60);

        let mut rst = build_packet(1_000_000);
        rst.flags = RST_FLAG;
        flow_table.process_packet(&rst).await;

        let exported_flow = rx.recv().await.expect("expected first export");
        assert_eq!(exported_flow.flow_expire_cause, FlowExpireCause::TcpReset);

        flow_table.export_all_flows(2_000_000).await;

        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn direction_follows_the_initiator_for_either_key_orientation() {
        fn reply_to(packet: &PacketFeatures, timestamp_us: i64) -> PacketFeatures {
            PacketFeatures {
                source_ip: packet.destination_ip,
                destination_ip: packet.source_ip,
                source_port: packet.destination_port,
                destination_port: packet.source_port,
                protocol: packet.protocol,
                timestamp_us,
                ..Default::default()
            }
        }

        let canonical_initiator = build_packet(1_000_000);
        // The higher endpoint initiates, so its key is the reverse of the canonical key.
        let reversed_initiator = reply_to(&canonical_initiator, 1_000_000);

        for initiator in [canonical_initiator, reversed_initiator] {
            let (tx, mut rx) = mpsc::channel::<CiddsFlow>(4);
            let mut flow_table = FlowTable::new(3600, 120, None, tx, 60);

            flow_table.process_packet(&initiator).await;
            flow_table
                .process_packet(&reply_to(&initiator, 1_000_100))
                .await;
            flow_table
                .process_packet(&PacketFeatures {
                    timestamp_us: 1_000_200,
                    ..reply_to(&reply_to(&initiator, 0), 0)
                })
                .await;
            flow_table.export_all_flows(2_000_000).await;

            let exported_flow = rx.recv().await.expect("expected exported flow");
            assert_eq!(
                (
                    exported_flow.basic_flow.flow_key(),
                    exported_flow.packet_stats.fwd_packet_len.get_count(),
                    exported_flow.packet_stats.bwd_packet_len.get_count(),
                ),
                (initiator.flow_key_value(), 2, 1)
            );
            assert!(rx.try_recv().is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn realtime_batch_hits_keep_one_export_per_seeded_biflow() {
        let (tx, mut rx) = mpsc::channel::<RustiFlow>(256);
        let mut table = FlowTable::new(3600, 120, None, tx, 60);
        let mut replies = Vec::new();
        for port in 10000..10128 {
            let mut packet = PacketFeatures {
                protocol: 17,
                source_port: port,
                ..build_packet(1_000_000)
            };
            table.process_packet(&packet).await;
            std::mem::swap(&mut packet.source_ip, &mut packet.destination_ip);
            std::mem::swap(&mut packet.source_port, &mut packet.destination_port);
            packet.timestamp_us += 1;
            replies.push(packet);
        }
        let mut keys = crate::flow_table::BatchCanonicalizer::new(false);
        table.process_batch(&replies, &mut keys).await;
        assert!(rx.try_recv().is_err());
        table.export_all_flows(2_000_000).await;
        let mut counts = Vec::new();
        while let Ok(flow) = rx.try_recv() {
            counts.push((
                flow.packet_len_stats.fwd_packet_len.get_count(),
                flow.packet_len_stats.bwd_packet_len.get_count(),
            ));
        }
        assert_eq!(counts, vec![(1, 1); replies.len()]);
    }

    #[tokio::test]
    async fn equal_endpoint_packets_are_all_forward() {
        let (tx, mut rx) = mpsc::channel::<CiddsFlow>(4);
        let mut flow_table = FlowTable::new(3600, 120, None, tx, 60);
        let loopback = |time| PacketFeatures {
            destination_ip: build_packet(0).source_ip,
            destination_port: build_packet(0).source_port,
            ..build_packet(time)
        };

        flow_table.process_packet(&loopback(1_000_000)).await;
        flow_table
            .process_offline_batch(&[loopback(1_000_100), loopback(1_000_200)])
            .await;
        flow_table.export_all_flows(2_000_000).await;

        let exported_flow = rx.recv().await.expect("expected exported flow");
        assert_eq!(
            (
                exported_flow.packet_stats.fwd_packet_len.get_count(),
                exported_flow.packet_stats.bwd_packet_len.get_count(),
            ),
            (3, 0)
        );
    }

    #[tokio::test]
    async fn shutdown_exports_flows_in_first_packet_order() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(8);
        let mut flow_table = FlowTable::new(3600, 120, None, tx, 3600);
        let first_timestamps_us = [3_000_000, 1_000_000, 4_000_000, 2_000_000];
        for (port, timestamp_us) in (1000..).zip(first_timestamps_us) {
            flow_table
                .process_packet(&PacketFeatures {
                    source_port: port,
                    ..build_packet(timestamp_us)
                })
                .await;
        }

        flow_table.export_all_flows(5_000_000).await;

        let mut exported = Vec::new();
        while let Ok(flow) = rx.try_recv() {
            exported.push((flow.first_timestamp_us, flow.flow_expire_cause));
        }
        assert_eq!(
            exported,
            [1_000_000, 2_000_000, 3_000_000, 4_000_000]
                .map(|timestamp_us| (timestamp_us, FlowExpireCause::ExporterShutdown))
        );
    }

    #[tokio::test]
    async fn expired_flow_is_replaced_by_new_flow_for_the_same_key() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(4);
        let mut flow_table = FlowTable::new(3600, 1, None, tx, 60);

        let first_packet = build_packet(1_000_000);
        let replacement_packet = build_packet(3_000_000);

        flow_table.process_packet(&first_packet).await;
        flow_table.process_packet(&replacement_packet).await;
        flow_table.export_all_flows(4_000_000).await;

        let first_export = rx.recv().await.expect("expected expired flow export");
        let second_export = rx.recv().await.expect("expected replacement flow export");

        assert_eq!(first_export.flow_expire_cause, FlowExpireCause::IdleTimeout);
        assert_eq!(first_export.first_timestamp_us, 1_000_000);
        assert_eq!(first_export.last_timestamp_us, 1_000_000);

        assert_eq!(
            second_export.flow_expire_cause,
            FlowExpireCause::ExporterShutdown
        );
        assert_eq!(second_export.first_timestamp_us, 3_000_000);
        assert_eq!(second_export.last_timestamp_us, 3_000_000);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn repeated_tuple_resets_orientation_snapshot_grid_and_deadlines() {
        let (tx, mut rx) = mpsc::channel::<RustiFlow>(8);
        let mut table = FlowTable::new(2, 60, NonZeroU64::new(1), tx, 60);
        let a = build_packet(0);
        let reply = |time| PacketFeatures {
            source_ip: a.destination_ip,
            destination_ip: a.source_ip,
            source_port: a.destination_port,
            destination_port: a.source_port,
            ..build_packet(time)
        };
        let batch = [
            build_packet(0),
            // The replacement starts with the opposite endpoint.
            reply(3_100_000),
            build_packet(4_000_000),
            reply(4_100_000),
            // This replacement terminates on its first packet.
            PacketFeatures {
                flags: RST_FLAG,
                ..build_packet(6_100_000)
            },
            // A SYN-ACK as the first packet identifies the responder.
            PacketFeatures {
                flags: SYN_FLAG | crate::packet_features::ACK_FLAG,
                ..reply(6_200_000)
            },
        ];
        table.process_offline_batch(&batch).await;
        table.export_expired_flows(9_200_000).await;
        table.export_all_flows(10_000_000).await;
        let exports: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|flow| {
                (
                    flow.basic_flow.first_timestamp_us,
                    flow.basic_flow.port_source,
                    flow.packet_len_stats.fwd_packet_len.get_count(),
                    flow.packet_len_stats.bwd_packet_len.get_count(),
                    flow.basic_flow.flow_expire_cause,
                )
            })
            .collect();
        assert_eq!(
            exports,
            [
                (0, 12345, 1, 0, FlowExpireCause::ActiveTimeout),
                (3_100_000, 443, 2, 1, FlowExpireCause::None),
                (3_100_000, 443, 2, 1, FlowExpireCause::ActiveTimeout),
                (6_100_000, 12345, 1, 0, FlowExpireCause::TcpReset),
                (6_200_000, 12345, 0, 1, FlowExpireCause::ActiveTimeout),
            ]
        );
    }

    #[tokio::test]
    async fn late_packet_can_advance_the_active_deadline() {
        async fn check<T: Flow>(arrival: i64) {
            let (tx, mut rx) = mpsc::channel::<T>(2);
            let mut table = FlowTable::new(1, 60, None, tx, 60);
            let earlier = arrival - 20_000;
            let deadline = earlier + 2_000_000;
            for timestamp_us in [arrival, earlier] {
                let packet = PacketFeatures {
                    protocol: common::ip_protocol::UDP,
                    length: 64,
                    header_length: 8,
                    data_length: 36,
                    ..build_packet(timestamp_us)
                };
                table.process_packet_without_expiration_scan(&packet).await;
            }

            table.export_expired_flows(deadline - 1).await;
            assert!(rx.try_recv().is_err());
            table.export_expired_flows(deadline).await;
            let flow = rx
                .try_recv()
                .expect("flow due at the earlier active deadline");
            assert_eq!(
                (
                    flow.get_first_timestamp_us(),
                    flow.is_expired(deadline, u64::MAX, u64::MAX),
                ),
                (earlier, (true, FlowExpireCause::ActiveTimeout))
            );

            // Crossing the old bucket must not revisit a removed key.
            table.export_expired_flows(i64::MAX).await;
            assert!(rx.try_recv().is_err());
        }

        // First move from second 12 to 11. Then start with both deadlines
        // beyond i64::MAX and make just the active deadline reachable.
        for arrival in [10_010_000, i64::MAX - 1_990_000] {
            check::<BasicFlow>(arrival).await;
            check::<RustiFlow>(arrival).await;
            #[cfg(feature = "compact-flow")]
            check::<crate::flows::rusti_flow::compact::CompactFlow>(arrival).await;
        }
    }

    #[tokio::test]
    async fn sweep_rechecks_refreshed_flows_at_exact_deadlines() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(8);
        let mut table = FlowTable::new(5, 2, None, tx, 60);

        // Refresh one flow shortly before its initial idle deadline. A
        // reordered packet and sweep must preserve the last observed time.
        for timestamp_us in [250_000, 3_150_000] {
            table
                .process_packet_without_expiration_scan(&build_packet(timestamp_us))
                .await;
        }
        table.export_expired_flows(3_250_000).await;
        table
            .process_packet_without_expiration_scan(&build_packet(2_000_000))
            .await;
        table.export_expired_flows(2_500_000).await;
        table.export_expired_flows(6_149_999).await;
        assert!(rx.try_recv().is_err());

        table.export_expired_flows(6_150_000).await;
        let expired = rx.try_recv().unwrap();
        assert_eq!(
            (expired.last_timestamp_us, expired.flow_expire_cause),
            (3_150_000, FlowExpireCause::IdleTimeout)
        );

        // A quiet replacement is eligible for both timeouts after a jump.
        table
            .process_packet_without_expiration_scan(&build_packet(6_150_000))
            .await;
        table.export_expired_flows(25_000_000).await;
        assert_eq!(
            rx.try_recv().unwrap().flow_expire_cause,
            FlowExpireCause::ActiveTimeout
        );
        table.export_all_flows(25_000_000).await;
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn termination_and_replacement_allow_key_reuse_across_sweeps() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(8);
        let mut table = FlowTable::new(60, 1, None, tx, 60);
        table.process_packet(&build_packet(250_000)).await;
        table
            .process_packet(&PacketFeatures {
                flags: RST_FLAG,
                ..build_packet(1_000_000)
            })
            .await;
        table.process_packet(&build_packet(1_250_000)).await;
        table.export_expired_flows(2_250_000).await;
        table.process_packet(&build_packet(3_250_000)).await;
        table.export_expired_flows(3_250_000).await;
        table.export_expired_flows(5_250_000).await;
        table.export_all_flows(5_250_000).await;

        let exports: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|flow| (flow.first_timestamp_us, flow.flow_expire_cause))
            .collect();
        assert_eq!(
            exports,
            [
                (250_000, FlowExpireCause::TcpReset),
                (1_250_000, FlowExpireCause::IdleTimeout),
                (3_250_000, FlowExpireCause::IdleTimeout),
            ]
        );
    }

    fn early_export_every(seconds: u64) -> Option<NonZeroU64> {
        NonZeroU64::new(seconds)
    }

    #[tokio::test]
    async fn early_export_emits_one_snapshot_per_interval() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(8);
        let mut flow_table = FlowTable::new(3600, 120, early_export_every(2), tx, 60);

        // 1,000 packets, 10 ms apart, from 1 s to 10.99 s.
        for i in 0..1_000 {
            flow_table
                .process_packet(&build_packet(1_000_000 + i * 10_000))
                .await;
        }
        flow_table.export_all_flows(11_000_000).await;

        let mut exports = Vec::new();
        while let Ok(flow) = rx.try_recv() {
            exports.push((
                flow.first_timestamp_us,
                flow.last_timestamp_us,
                flow.flow_expire_cause,
            ));
        }
        assert_eq!(
            exports,
            vec![
                (1_000_000, 3_000_000, FlowExpireCause::None),
                (1_000_000, 5_000_000, FlowExpireCause::None),
                (1_000_000, 7_000_000, FlowExpireCause::None),
                (1_000_000, 9_000_000, FlowExpireCause::None),
                (1_000_000, 10_990_000, FlowExpireCause::ExporterShutdown),
            ]
        );
    }

    #[tokio::test]
    async fn early_export_only_fires_on_packets_and_skips_missed_boundaries() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(8);
        let mut flow_table = FlowTable::new(3600, 120, early_export_every(2), tx, 60);

        flow_table.process_packet(&build_packet(1_000_000)).await;
        flow_table.process_packet(&build_packet(1_500_000)).await;

        // The flow is quiet past the 3 s, 5 s and 7 s boundaries; expiration
        // sweeps must not produce snapshots for it.
        flow_table.export_expired_flows(7_500_000).await;
        assert!(rx.try_recv().is_err());

        // One snapshot for the missed boundaries, then the schedule resumes at 9 s.
        for timestamp_us in [8_200_000, 8_500_000, 9_000_000] {
            flow_table.process_packet(&build_packet(timestamp_us)).await;
        }

        let mut snapshots = Vec::new();
        while let Ok(flow) = rx.try_recv() {
            snapshots.push((flow.last_timestamp_us, flow.flow_expire_cause));
        }
        assert_eq!(
            snapshots,
            vec![
                (8_200_000, FlowExpireCause::None),
                (9_000_000, FlowExpireCause::None),
            ]
        );
    }

    #[tokio::test]
    async fn early_export_keeps_the_first_arrival_grid_after_a_late_packet() {
        let (tx, mut rx) = mpsc::channel::<BasicFlow>(8);
        let mut table = FlowTable::new(3600, 120, early_export_every(1), tx, 60);
        let packets = [
            7_000_000, 8_000_000, 6_500_000, 9_000_000, 9_500_000, 10_000_000, 13_999_999,
            14_000_000,
        ]
        .map(build_packet);
        table.process_offline_batch(&packets).await;
        table.export_all_flows(14_000_000).await;

        let mut rows = Vec::new();
        while let Ok(flow) = rx.try_recv() {
            rows.push((
                flow.first_timestamp_us,
                flow.last_timestamp_us,
                flow.flow_expire_cause,
            ));
        }
        assert_eq!(
            rows,
            [
                (7_000_000, 8_000_000, FlowExpireCause::None),
                (6_500_000, 9_000_000, FlowExpireCause::None),
                (6_500_000, 10_000_000, FlowExpireCause::None),
                (6_500_000, 13_999_999, FlowExpireCause::None),
                (6_500_000, 14_000_000, FlowExpireCause::None),
                (6_500_000, 14_000_000, FlowExpireCause::ExporterShutdown),
            ]
        );
    }

    #[tokio::test]
    async fn early_export_skips_unreachable_boundaries() {
        for interval in [1, u64::MAX - 1] {
            let (tx, mut rx) = mpsc::channel::<BasicFlow>(4);
            let mut table = FlowTable::new(u64::MAX, 120, early_export_every(interval), tx, 60);
            let packets = [i64::MAX - 999_999, i64::MAX].map(build_packet);
            table.process_offline_batch(&packets).await;
            table.export_all_flows(i64::MAX).await;
            let flow = rx.try_recv().unwrap();
            assert_eq!(flow.flow_expire_cause, FlowExpireCause::ExporterShutdown);
            assert!(rx.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn early_export_snapshot_is_closed_without_closing_the_live_flow() {
        let (tx, mut rx) = mpsc::channel::<RustiFlow>(4);
        let mut flow_table = FlowTable::new(3600, 120, early_export_every(1), tx, 60);

        let mut forward_fin = build_packet(1_500_000);
        forward_fin.flags = FIN_FLAG;

        flow_table.process_packet(&build_packet(1_000_000)).await;
        flow_table.process_packet(&forward_fin).await;
        flow_table.process_packet(&build_packet(2_000_000)).await;

        let snapshot = rx.recv().await.expect("expected early export");
        assert_eq!(snapshot.basic_flow.flow_expire_cause, FlowExpireCause::None);
        assert_eq!(
            snapshot.basic_flow.tcp_close_style,
            TcpCloseStyle::HalfClose
        );
        // The open active period is counted in the snapshot.
        let snapshot_active = &snapshot.active_idle_stats.active_stats;
        assert_eq!(
            (snapshot_active.get_count(), snapshot_active.get_max()),
            (1, 1_000.0)
        );

        flow_table.process_packet(&build_packet(2_500_000)).await;
        flow_table.export_all_flows(3_000_000).await;

        // Closing the snapshot did not close the live flow's active period.
        let final_export = rx.recv().await.expect("expected final export");
        assert_eq!(
            final_export.basic_flow.flow_expire_cause,
            FlowExpireCause::ExporterShutdown
        );
        let final_active = &final_export.active_idle_stats.active_stats;
        assert_eq!(
            (final_active.get_count(), final_active.get_max()),
            (1, 1_500.0)
        );
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn offline_runs_preserve_late_packets_resets_and_explicit_sweeps() {
        async fn rows(packets: &[PacketFeatures], batch: Option<usize>) -> Vec<String> {
            let (tx, mut rx) = mpsc::channel::<RustiFlow>(2 * packets.len());
            let mut table = FlowTable::new(60, 2, early_export_every(1), tx, 1);
            if let Some(size) = batch {
                for chunk in packets.chunks(size) {
                    table.process_offline_batch(chunk).await;
                }
            } else {
                for packet in packets {
                    table.process_packet_without_expiration_scan(packet).await;
                }
            }
            table.export_expired_flows(6_000_000).await;
            table.export_all_flows(6_000_000).await;
            let mut result = Vec::new();
            while let Ok(flow) = rx.try_recv() {
                result.push(flow.dump());
            }
            result.sort_unstable();
            result
        }

        let reverse = |time| {
            let mut packet = build_packet(time);
            std::mem::swap(&mut packet.source_ip, &mut packet.destination_ip);
            std::mem::swap(&mut packet.source_port, &mut packet.destination_port);
            packet
        };
        let packets = [
            build_packet(0),
            reverse(100),
            // A shard-local sweep here would split the first flow before
            // its late packet. Offline sweeps arrive as separate messages.
            PacketFeatures {
                source_port: 4444,
                ..build_packet(5_000_000)
            },
            PacketFeatures {
                source_port: 4444,
                ..build_packet(5_000_001)
            },
            build_packet(500_000),
            reverse(1_000_000),
            build_packet(1_100_000),
            PacketFeatures {
                flags: RST_FLAG,
                ..reverse(1_200_000)
            },
            reverse(1_300_000),
            build_packet(1_400_000),
            reverse(1_500_000),
        ];
        let expected = rows(&packets, None).await;
        // An early snapshot, a reset, an idle timeout and a shutdown.
        assert_eq!(expected.len(), 4);
        for size in 1..=packets.len() {
            assert_eq!(
                rows(&packets, Some(size)).await,
                expected,
                "batch size {size}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_and_realtime_early_exports_match() {
        let (offline_tx, mut offline_rx) = mpsc::channel::<BasicFlow>(4);
        let (realtime_tx, mut realtime_rx) = mpsc::channel::<BasicFlow>(4);
        let mut offline_table = FlowTable::new(3600, 120, early_export_every(1), offline_tx, 60);
        let mut realtime_table = FlowTable::new(3600, 120, early_export_every(1), realtime_tx, 60);

        for timestamp_us in [1_000_000, 2_000_000, 3_500_000] {
            offline_table
                .process_packet(&build_packet(timestamp_us))
                .await;
            realtime_table
                .process_packet(&build_realtime_packet(RealtimePacketIpv4Spec {
                    source_ip: Ipv4Addr::new(192, 168, 1, 1),
                    source_port: 12345,
                    destination_ip: Ipv4Addr::new(192, 168, 1, 2),
                    destination_port: 443,
                    timestamp_us,
                    flags: 0,
                    sequence_number: 0,
                    sequence_number_ack: 0,
                    data_length: 0,
                }))
                .await;
        }
        offline_table.export_all_flows(4_000_000).await;
        realtime_table.export_all_flows(4_000_000).await;

        let mut offline_exports = Vec::new();
        while let Ok(flow) = offline_rx.try_recv() {
            offline_exports.push(flow.dump());
        }
        let mut realtime_exports = Vec::new();
        while let Ok(flow) = realtime_rx.try_recv() {
            realtime_exports.push(flow.dump());
        }
        // Two snapshots (at 2 s and 3.5 s) and the final export.
        assert_eq!(offline_exports.len(), 3);
        assert_eq!(offline_exports, realtime_exports);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_and_realtime_bidirectional_exports_match() {
        let (offline_tx, mut offline_rx) = mpsc::channel::<RustiFlow>(4);
        let (realtime_tx, mut realtime_rx) = mpsc::channel::<RustiFlow>(4);
        let mut offline_table = FlowTable::new(3600, 120, None, offline_tx, 60);
        let mut realtime_table = FlowTable::new(3600, 120, None, realtime_tx, 60);

        let client_ip = Ipv4Addr::new(192, 168, 1, 1);
        let server_ip = Ipv4Addr::new(192, 168, 1, 2);

        let mut offline_syn = build_packet(1_000_000);
        offline_syn.flags = 0x02;
        offline_syn.length = 40;
        offline_syn.header_length = 20;
        offline_syn.window_size = 4096;
        offline_syn.sequence_number = 100;

        let offline_syn_ack = PacketFeatures {
            source_ip: IpAddr::V4(server_ip),
            destination_ip: IpAddr::V4(client_ip),
            source_port: 443,
            destination_port: 12345,
            protocol: 6,
            timestamp_us: 1_000_100,
            flags: 0x12,
            header_length: 20,
            length: 40,
            window_size: 4096,
            sequence_number: 200,
            sequence_number_ack: 101,
            ..Default::default()
        };

        let mut offline_ack = build_packet(1_000_200);
        offline_ack.flags = 0x10;
        offline_ack.length = 40;
        offline_ack.header_length = 20;
        offline_ack.window_size = 4096;
        offline_ack.sequence_number = 101;
        offline_ack.sequence_number_ack = 201;

        let mut offline_payload = build_packet(1_000_300);
        offline_payload.flags = 0x18;
        offline_payload.header_length = 20;
        offline_payload.data_length = 64;
        offline_payload.length = 104;
        offline_payload.window_size = 4096;
        offline_payload.sequence_number = 101;
        offline_payload.sequence_number_ack = 201;

        let realtime_syn = build_realtime_packet(RealtimePacketIpv4Spec {
            source_ip: client_ip,
            source_port: 12345,
            destination_ip: server_ip,
            destination_port: 443,
            timestamp_us: 1_000_000,
            flags: 0x02,
            sequence_number: 100,
            sequence_number_ack: 0,
            data_length: 0,
        });
        let realtime_syn_ack = build_realtime_packet(RealtimePacketIpv4Spec {
            source_ip: server_ip,
            source_port: 443,
            destination_ip: client_ip,
            destination_port: 12345,
            timestamp_us: 1_000_100,
            flags: 0x12,
            sequence_number: 200,
            sequence_number_ack: 101,
            data_length: 0,
        });
        let realtime_ack = build_realtime_packet(RealtimePacketIpv4Spec {
            source_ip: client_ip,
            source_port: 12345,
            destination_ip: server_ip,
            destination_port: 443,
            timestamp_us: 1_000_200,
            flags: 0x10,
            sequence_number: 101,
            sequence_number_ack: 201,
            data_length: 0,
        });
        let realtime_payload = build_realtime_packet(RealtimePacketIpv4Spec {
            source_ip: client_ip,
            source_port: 12345,
            destination_ip: server_ip,
            destination_port: 443,
            timestamp_us: 1_000_300,
            flags: 0x18,
            sequence_number: 101,
            sequence_number_ack: 201,
            data_length: 64,
        });

        for packet in [
            &offline_syn,
            &offline_syn_ack,
            &offline_ack,
            &offline_payload,
        ] {
            offline_table.process_packet(packet).await;
        }
        for packet in [
            &realtime_syn,
            &realtime_syn_ack,
            &realtime_ack,
            &realtime_payload,
        ] {
            realtime_table.process_packet(packet).await;
        }

        offline_table.export_all_flows(2_000_000).await;
        realtime_table.export_all_flows(2_000_000).await;

        let offline_export = offline_rx.recv().await.expect("expected offline export");
        let realtime_export = realtime_rx.recv().await.expect("expected realtime export");

        assert_eq!(offline_export.dump(), realtime_export.dump());
        assert_eq!(
            offline_export.dump_without_contamination(),
            realtime_export.dump_without_contamination()
        );
        assert!(offline_rx.try_recv().is_err());
        assert!(realtime_rx.try_recv().is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_and_realtime_idle_expiration_match() {
        let (offline_tx, mut offline_rx) = mpsc::channel::<BasicFlow>(4);
        let (realtime_tx, mut realtime_rx) = mpsc::channel::<BasicFlow>(4);
        let mut offline_table = FlowTable::new(3600, 1, None, offline_tx, 60);
        let mut realtime_table = FlowTable::new(3600, 1, None, realtime_tx, 60);

        let offline_packet = build_packet(1_000_000);
        let realtime_packet = build_realtime_packet(RealtimePacketIpv4Spec {
            source_ip: Ipv4Addr::new(192, 168, 1, 1),
            source_port: 12345,
            destination_ip: Ipv4Addr::new(192, 168, 1, 2),
            destination_port: 443,
            timestamp_us: 1_000_000,
            flags: 0,
            sequence_number: 0,
            sequence_number_ack: 0,
            data_length: 0,
        });

        offline_table.process_packet(&offline_packet).await;
        realtime_table.process_packet(&realtime_packet).await;

        offline_table.export_expired_flows(3_000_000).await;
        realtime_table.export_expired_flows(3_000_000).await;

        let offline_export = offline_rx.recv().await.expect("expected offline export");
        let realtime_export = realtime_rx.recv().await.expect("expected realtime export");

        assert_eq!(offline_export.dump(), realtime_export.dump());
        assert_eq!(
            offline_export.flow_expire_cause,
            FlowExpireCause::IdleTimeout
        );
        assert_eq!(
            realtime_export.flow_expire_cause,
            FlowExpireCause::IdleTimeout
        );
        assert!(offline_rx.try_recv().is_err());
        assert!(realtime_rx.try_recv().is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_and_realtime_ipv6_bidirectional_exports_match() {
        let (offline_tx, mut offline_rx) = mpsc::channel::<RustiFlow>(4);
        let (realtime_tx, mut realtime_rx) = mpsc::channel::<RustiFlow>(4);
        let mut offline_table = FlowTable::new(3600, 120, None, offline_tx, 60);
        let mut realtime_table = FlowTable::new(3600, 120, None, realtime_tx, 60);

        let client_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
        let server_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 2);

        let offline_syn = PacketFeatures {
            source_ip: IpAddr::V6(client_ip),
            destination_ip: IpAddr::V6(server_ip),
            source_port: 12345,
            destination_port: 443,
            protocol: 6,
            timestamp_us: 1_000_000,
            flags: 0x02,
            header_length: 20,
            length: 40,
            window_size: 4096,
            sequence_number: 100,
            ..Default::default()
        };

        let offline_syn_ack = PacketFeatures {
            source_ip: IpAddr::V6(server_ip),
            destination_ip: IpAddr::V6(client_ip),
            source_port: 443,
            destination_port: 12345,
            protocol: 6,
            timestamp_us: 1_000_100,
            flags: 0x12,
            header_length: 20,
            length: 40,
            window_size: 4096,
            sequence_number: 200,
            sequence_number_ack: 101,
            ..Default::default()
        };

        let offline_ack = PacketFeatures {
            source_ip: IpAddr::V6(client_ip),
            destination_ip: IpAddr::V6(server_ip),
            source_port: 12345,
            destination_port: 443,
            protocol: 6,
            timestamp_us: 1_000_200,
            flags: 0x10,
            header_length: 20,
            length: 40,
            window_size: 4096,
            sequence_number: 101,
            sequence_number_ack: 201,
            ..Default::default()
        };

        let offline_payload = PacketFeatures {
            source_ip: IpAddr::V6(client_ip),
            destination_ip: IpAddr::V6(server_ip),
            source_port: 12345,
            destination_port: 443,
            protocol: 6,
            timestamp_us: 1_000_300,
            flags: 0x18,
            header_length: 20,
            data_length: 64,
            length: 104,
            window_size: 4096,
            sequence_number: 101,
            sequence_number_ack: 201,
            ..Default::default()
        };

        let realtime_syn = build_realtime_packet_ipv6(RealtimePacketIpv6Spec {
            source_ip: client_ip,
            source_port: 12345,
            destination_ip: server_ip,
            destination_port: 443,
            timestamp_us: 1_000_000,
            flags: 0x02,
            sequence_number: 100,
            sequence_number_ack: 0,
            data_length: 0,
        });
        let realtime_syn_ack = build_realtime_packet_ipv6(RealtimePacketIpv6Spec {
            source_ip: server_ip,
            source_port: 443,
            destination_ip: client_ip,
            destination_port: 12345,
            timestamp_us: 1_000_100,
            flags: 0x12,
            sequence_number: 200,
            sequence_number_ack: 101,
            data_length: 0,
        });
        let realtime_ack = build_realtime_packet_ipv6(RealtimePacketIpv6Spec {
            source_ip: client_ip,
            source_port: 12345,
            destination_ip: server_ip,
            destination_port: 443,
            timestamp_us: 1_000_200,
            flags: 0x10,
            sequence_number: 101,
            sequence_number_ack: 201,
            data_length: 0,
        });
        let realtime_payload = build_realtime_packet_ipv6(RealtimePacketIpv6Spec {
            source_ip: client_ip,
            source_port: 12345,
            destination_ip: server_ip,
            destination_port: 443,
            timestamp_us: 1_000_300,
            flags: 0x18,
            sequence_number: 101,
            sequence_number_ack: 201,
            data_length: 64,
        });

        for packet in [
            &offline_syn,
            &offline_syn_ack,
            &offline_ack,
            &offline_payload,
        ] {
            offline_table.process_packet(packet).await;
        }
        for packet in [
            &realtime_syn,
            &realtime_syn_ack,
            &realtime_ack,
            &realtime_payload,
        ] {
            realtime_table.process_packet(packet).await;
        }

        offline_table.export_all_flows(2_000_000).await;
        realtime_table.export_all_flows(2_000_000).await;

        let offline_export = offline_rx.recv().await.expect("expected offline export");
        let realtime_export = realtime_rx.recv().await.expect("expected realtime export");

        assert_eq!(offline_export.dump(), realtime_export.dump());
        assert_eq!(
            offline_export.dump_without_contamination(),
            realtime_export.dump_without_contamination()
        );
        assert!(offline_rx.try_recv().is_err());
        assert!(realtime_rx.try_recv().is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_and_realtime_ipv6_idle_expiration_match() {
        let (offline_tx, mut offline_rx) = mpsc::channel::<BasicFlow>(4);
        let (realtime_tx, mut realtime_rx) = mpsc::channel::<BasicFlow>(4);
        let mut offline_table = FlowTable::new(3600, 1, None, offline_tx, 60);
        let mut realtime_table = FlowTable::new(3600, 1, None, realtime_tx, 60);

        let client_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 10);
        let server_ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 20);
        let offline_packet = PacketFeatures {
            source_ip: IpAddr::V6(client_ip),
            destination_ip: IpAddr::V6(server_ip),
            source_port: 12345,
            destination_port: 443,
            protocol: 6,
            timestamp_us: 1_000_000,
            ..Default::default()
        };
        let realtime_packet = build_realtime_packet_ipv6(RealtimePacketIpv6Spec {
            source_ip: client_ip,
            source_port: 12345,
            destination_ip: server_ip,
            destination_port: 443,
            timestamp_us: 1_000_000,
            flags: 0,
            sequence_number: 0,
            sequence_number_ack: 0,
            data_length: 0,
        });

        offline_table.process_packet(&offline_packet).await;
        realtime_table.process_packet(&realtime_packet).await;

        offline_table.export_expired_flows(3_000_000).await;
        realtime_table.export_expired_flows(3_000_000).await;

        let offline_export = offline_rx.recv().await.expect("expected offline export");
        let realtime_export = realtime_rx.recv().await.expect("expected realtime export");

        assert_eq!(offline_export.dump(), realtime_export.dump());
        assert_eq!(
            offline_export.flow_expire_cause,
            FlowExpireCause::IdleTimeout
        );
        assert_eq!(
            realtime_export.flow_expire_cause,
            FlowExpireCause::IdleTimeout
        );
        assert!(offline_rx.try_recv().is_err());
        assert!(realtime_rx.try_recv().is_err());
    }
    #[tokio::test]
    async fn idle_features_do_not_depend_on_sweep_time() {
        let mut rows = Vec::new();
        for (interval, sweep_us) in [(1, 130_000_000), (60, 180_000_000)] {
            let (tx, mut rx) = mpsc::channel(8);
            let mut table = FlowTable::<RustiFlow>::new(3600, 120, None, tx, interval);
            table.process_packet(&build_packet(0)).await;
            table.process_packet(&build_packet(1_000_000)).await;
            let mut trigger = build_packet(sweep_us);
            trigger.source_port += 1;
            table.process_packet(&trigger).await;
            let flow = rx.recv().await.unwrap();
            assert_eq!(
                flow.basic_flow.flow_expire_cause,
                FlowExpireCause::IdleTimeout
            );
            rows.push(flow.dump());
        }
        assert_eq!(rows[0], rows[1]);
    }
}

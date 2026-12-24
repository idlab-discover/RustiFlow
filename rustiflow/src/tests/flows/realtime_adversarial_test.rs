#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use common::{EbpfEventIpv4, EbpfEventIpv6};
    use tokio::sync::mpsc;

    use crate::{
        flow_table::FlowTable,
        flows::{basic_flow::TcpCloseStyle, rusti_flow::RustiFlow, util::FlowExpireCause},
        packet_features::{PacketFeatures, ACK_FLAG, FIN_FLAG, PSH_FLAG, RST_FLAG, SYN_FLAG},
    };

    const REALTIME_OFFSET_US: i64 = 1_700_000_000_000_000;
    const CLIENT_PORT: u16 = 40_000;
    const SERVER_PORT: u16 = 443;

    #[derive(Clone, Copy, Debug)]
    enum Family {
        Ipv4,
        Ipv6,
    }

    const FAMILIES: [Family; 2] = [Family::Ipv4, Family::Ipv6];

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Direction {
        ClientToServer,
        ServerToClient,
    }
    use Direction::{ClientToServer, ServerToClient};

    #[derive(Clone, Copy, Debug)]
    struct Segment {
        timestamp_us: i64,
        direction: Direction,
        flags: u8,
        sequence_number: u32,
        sequence_number_ack: u32,
        data_length: u16,
    }

    fn segment(
        timestamp_us: i64,
        direction: Direction,
        flags: u8,
        sequence_number: u32,
        sequence_number_ack: u32,
        data_length: u16,
    ) -> Segment {
        Segment {
            timestamp_us,
            direction,
            flags,
            sequence_number,
            sequence_number_ack,
            data_length,
        }
    }

    fn decode(family: Family, segment: &Segment) -> PacketFeatures {
        let (source_port, destination_port) = match segment.direction {
            ClientToServer => (CLIENT_PORT, SERVER_PORT),
            ServerToClient => (SERVER_PORT, CLIENT_PORT),
        };
        let timestamp_ns = ((segment.timestamp_us) as u64) * 1_000;
        match family {
            Family::Ipv4 => {
                let client = Ipv4Addr::new(10, 203, 0, 1);
                let server = Ipv4Addr::new(10, 203, 0, 2);
                let (source, destination) = match segment.direction {
                    ClientToServer => (client, server),
                    ServerToClient => (server, client),
                };
                let event = EbpfEventIpv4::new(
                    timestamp_ns,
                    destination.octets(),
                    source.octets(),
                    destination_port,
                    source_port,
                    segment.data_length,
                    40 + segment.data_length,
                    64_000,
                    segment.flags,
                    6,
                    20,
                    segment.sequence_number,
                    segment.sequence_number_ack,
                    0,
                    0,
                    64,
                );
                PacketFeatures::from_ebpf_event_ipv4(&event, REALTIME_OFFSET_US)
            }
            Family::Ipv6 => {
                let client = Ipv6Addr::new(0xfd42, 0x203, 0, 0, 0, 0, 0, 1);
                let server = Ipv6Addr::new(0xfd42, 0x203, 0, 0, 0, 0, 0, 2);
                let (source, destination) = match segment.direction {
                    ClientToServer => (client, server),
                    ServerToClient => (server, client),
                };
                let event = EbpfEventIpv6::new(
                    timestamp_ns,
                    destination.octets(),
                    source.octets(),
                    destination_port,
                    source_port,
                    segment.data_length,
                    60 + segment.data_length,
                    64_000,
                    segment.flags,
                    6,
                    20,
                    segment.sequence_number,
                    segment.sequence_number_ack,
                    0,
                    0,
                    64,
                );
                PacketFeatures::from_ebpf_event_ipv6(&event, REALTIME_OFFSET_US)
            }
        }
    }

    fn client_ip(family: Family) -> IpAddr {
        decode(family, &segment(0, ClientToServer, 0, 0, 0, 0)).source_ip
    }

    #[derive(Debug, PartialEq)]
    struct FlowSummary {
        source_ip: IpAddr,
        source_port: u16,
        packets: i64,
        fwd_packets: i64,
        duration_us: i64,
        handshake_completed: bool,
        expire_cause: FlowExpireCause,
        close_style: TcpCloseStyle,
    }

    fn summarize(flow: &RustiFlow) -> FlowSummary {
        FlowSummary {
            source_ip: flow.basic_flow.ip_source,
            source_port: flow.basic_flow.port_source,
            packets: flow.packet_len_stats.flow_count(),
            fwd_packets: flow.packet_len_stats.fwd_packet_len.get_count(),
            duration_us: flow.basic_flow.get_flow_duration_usec(),
            handshake_completed: flow.basic_flow.tcp_handshake_completed,
            expire_cause: flow.basic_flow.flow_expire_cause,
            close_style: flow.basic_flow.tcp_close_style,
        }
    }

    async fn run(family: Family, arrivals: &[Segment]) -> Vec<RustiFlow> {
        let (tx, mut rx) = mpsc::channel::<RustiFlow>(arrivals.len() + 1);
        let mut flow_table = FlowTable::new(3600, 120, None, tx, 60);
        let mut latest_us = i64::MIN;
        for arrival in arrivals {
            let packet = decode(family, arrival);
            latest_us = latest_us.max(packet.timestamp_us);
            flow_table.process_packet(&packet).await;
        }
        flow_table.export_all_flows(latest_us).await;
        drop(flow_table);

        let mut flows = Vec::new();
        while let Some(flow) = rx.recv().await {
            flows.push(flow);
        }
        flows
    }

    fn clean_connection(client_isn: u32, server_isn: u32) -> Vec<Segment> {
        let c = |offset: u32| client_isn.wrapping_add(offset);
        let s = |offset: u32| server_isn.wrapping_add(offset);
        vec![
            segment(0, ClientToServer, SYN_FLAG, c(0), 0, 0),
            segment(100, ServerToClient, SYN_FLAG | ACK_FLAG, s(0), c(1), 0),
            segment(200, ClientToServer, ACK_FLAG, c(1), s(1), 0),
            segment(300, ClientToServer, ACK_FLAG | PSH_FLAG, c(1), s(1), 100),
            segment(400, ServerToClient, ACK_FLAG | PSH_FLAG, s(1), c(101), 200),
            segment(500, ClientToServer, FIN_FLAG | ACK_FLAG, c(101), s(201), 0),
            segment(600, ServerToClient, ACK_FLAG, s(201), c(102), 0),
            segment(700, ServerToClient, FIN_FLAG | ACK_FLAG, s(201), c(102), 0),
            segment(800, ClientToServer, ACK_FLAG, c(102), s(202), 0),
        ]
    }

    #[tokio::test]
    async fn handshake_needs_a_peer_ack_within_the_syn_sequence_space() {
        for family in FAMILIES {
            for client in [0_u32, u32::MAX, u32::MAX - 8] {
                for (bytes, acknowledged) in [
                    (0, 0),
                    (0, 1),
                    (0, 2),
                    (8, 0),
                    (8, 1),
                    (8, 5),
                    (8, 9),
                    (8, 10),
                ] {
                    let mut packets = clean_connection(client, u32::MAX);
                    packets.truncate(3);
                    packets[0].data_length = bytes;
                    packets[1].sequence_number_ack = client.wrapping_add(acknowledged);
                    packets[2].sequence_number = client.wrapping_add(1 + u32::from(bytes));
                    let expected = (1..=1 + u32::from(bytes)).contains(&acknowledged);
                    for mut arrivals in direction_interleavings(&packets) {
                        arrivals.push(segment(300, ServerToClient, RST_FLAG, 0, 0, 0));
                        let flows = run(family, &arrivals).await;
                        assert_eq!(flows.len(), 1);
                        let basic = &flows[0].basic_flow;
                        assert_eq!(
                            (
                                basic.tcp_handshake_completed,
                                basic.tcp_reset_before_handshake,
                                basic.tcp_reset_after_handshake,
                            ),
                            (expected, !expected, expected),
                            "{arrivals:?}"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn retransmissions_preserve_syn_data_and_allow_a_corrected_syn_ack() {
        let mut packets = clean_connection(u32::MAX - 8, 300);
        packets.truncate(3);
        packets[0].data_length = 8;
        packets[1].sequence_number_ack = 0;
        packets[2].sequence_number = 0;
        let retry = Segment {
            timestamp_us: 50,
            data_length: 0,
            ..packets[0]
        };
        let stale = Segment {
            timestamp_us: 75,
            sequence_number_ack: u32::MAX - 8,
            ..packets[1]
        };
        let future = Segment {
            sequence_number_ack: 1,
            ..stale
        };
        for family in FAMILIES {
            for extra in [retry, stale, future] {
                let mut trace = packets.clone();
                trace.insert(1, extra);
                for order in direction_interleavings(&trace) {
                    let flows = run(family, &order).await;
                    assert_eq!(flows.len(), 1);
                    assert!(flows[0].basic_flow.tcp_handshake_completed, "{order:?}");
                }
            }
            for order in direction_interleavings(&[packets[0], stale, future, packets[2]]) {
                let flows = run(family, &order).await;
                assert_eq!(flows.len(), 1);
                assert!(!flows[0].basic_flow.tcp_handshake_completed, "{order:?}");
            }
        }
    }

    #[tokio::test]
    async fn reset_ack_cannot_complete_a_handshake_or_graceful_close() {
        for family in FAMILIES {
            for (count, established) in [(3, false), (9, true)] {
                let mut segments = clean_connection(100, 200);
                segments.truncate(count);
                segments[count - 1].flags |= RST_FLAG;
                let flows = run(family, &segments).await;
                assert_eq!(flows.len(), 1);
                let flow = &flows[0];
                let basic = &flow.basic_flow;
                assert_eq!(
                    (
                        flow.packet_len_stats.flow_count(),
                        basic.flow_expire_cause,
                        basic.tcp_close_style,
                        basic.tcp_handshake_completed,
                        basic.tcp_reset_before_handshake,
                        basic.tcp_reset_after_handshake,
                    ),
                    (
                        count as i64,
                        FlowExpireCause::TcpReset,
                        TcpCloseStyle::Reset,
                        established,
                        !established,
                        established,
                    )
                );
            }
        }
    }

    #[tokio::test]
    async fn repeated_keys_match_scalar_updates_across_exports_and_key_reuse() {
        use crate::{flow_table::BatchCanonicalizer, Flow};
        use std::num::NonZeroU64;

        async fn rows<T: Flow>(packets: &[PacketFeatures], batch: Option<usize>) -> Vec<String> {
            let (tx, mut rx) = mpsc::channel::<T>(packets.len() * 2);
            let mut table = FlowTable::new(12, 2, NonZeroU64::new(1), tx, 5);
            if let Some(size) = batch {
                let mut keys = BatchCanonicalizer::new(true);
                for chunk in packets.chunks(size) {
                    table.process_batch(chunk, &mut keys).await;
                }
            } else {
                for packet in packets {
                    table.process_packet(packet).await;
                }
            }
            table
                .export_all_flows(packets.last().unwrap().timestamp_us)
                .await;
            drop(table);
            let mut result = Vec::new();
            while let Some(flow) = rx.recv().await {
                result.push(flow.dump());
            }
            result
        }

        let mut packets = Vec::new();
        for (family, start) in [(Family::Ipv4, 0), (Family::Ipv6, 6_000_000)] {
            let mut segments = clean_connection(u32::MAX - 3, 10);
            segments.extend([
                segment(1_000, ClientToServer, ACK_FLAG, 1, 2, 1),
                segment(2_000, ServerToClient, ACK_FLAG, 2, 2, 0),
                segment(3_100_000, ServerToClient, ACK_FLAG, 5, 6, 1),
                segment(4_100_000, ClientToServer, ACK_FLAG, 6, 6, 1),
                segment(5_000_000, ServerToClient, ACK_FLAG, 6, 7, 0),
                segment(5_100_000, ClientToServer, RST_FLAG, 7, 7, 0),
                segment(5_200_000, ServerToClient, SYN_FLAG | ACK_FLAG, 1, 1, 0),
            ]);
            for mut arrival in segments {
                arrival.timestamp_us += start;
                packets.push(decode(family, &arrival));
            }
        }
        let expected = rows::<RustiFlow>(&packets, None).await;
        for size in 1..=packets.len() {
            assert_eq!(
                rows::<RustiFlow>(&packets, Some(size)).await,
                expected,
                "batch size {size}"
            );
            #[cfg(feature = "compact-flow")]
            assert_eq!(
                rows::<crate::flows::rusti_flow::compact::CompactFlow>(&packets, Some(size)).await,
                expected,
                "compact batch size {size}"
            );
        }
    }

    fn expected_clean_close(family: Family) -> FlowSummary {
        FlowSummary {
            source_ip: client_ip(family),
            source_port: CLIENT_PORT,
            packets: 9,
            fwd_packets: 5,
            duration_us: 800,
            handshake_completed: true,
            expire_cause: FlowExpireCause::TcpTermination,
            close_style: TcpCloseStyle::FourWayFin,
        }
    }

    fn summaries(flows: &[RustiFlow]) -> Vec<FlowSummary> {
        flows.iter().map(summarize).collect()
    }

    fn direction_interleavings(segments: &[Segment]) -> Vec<Vec<Segment>> {
        fn merge(
            client: &[Segment],
            server: &[Segment],
            prefix: &mut Vec<Segment>,
            output: &mut Vec<Vec<Segment>>,
        ) {
            if client.is_empty() && server.is_empty() {
                output.push(prefix.clone());
                return;
            }
            if let Some((first, rest)) = client.split_first() {
                prefix.push(*first);
                merge(rest, server, prefix, output);
                prefix.pop();
            }
            if let Some((first, rest)) = server.split_first() {
                prefix.push(*first);
                merge(client, rest, prefix, output);
                prefix.pop();
            }
        }
        let (client, server): (Vec<_>, Vec<_>) = segments
            .iter()
            .copied()
            .partition(|segment| segment.direction == ClientToServer);
        let mut output = Vec::new();
        merge(&client, &server, &mut Vec::new(), &mut output);
        output
    }

    // Wrap handshake ACKs, FIN and final ACK to zero.
    #[tokio::test]
    async fn all_direction_preserving_interleavings_close_cleanly() {
        for family in FAMILIES {
            for (client, server) in [
                (1000, 5000),
                (u32::MAX, u32::MAX),
                (u32::MAX - 101, u32::MAX - 201),
                (u32::MAX - 100, u32::MAX),
            ] {
                for arrivals in direction_interleavings(&clean_connection(client, server)) {
                    let flows = run(family, &arrivals).await;
                    assert_eq!(
                        summaries(&flows),
                        vec![expected_clean_close(family)],
                        "{family:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn simultaneous_fin_exchange_is_classified_independently_of_arrival_order() {
        for family in FAMILIES {
            let mut segments = clean_connection(1000, 5000);
            segments.truncate(5);
            segments.extend([
                segment(500, ClientToServer, FIN_FLAG | ACK_FLAG, 1101, 5201, 0),
                segment(600, ServerToClient, FIN_FLAG | ACK_FLAG, 5201, 1101, 0),
                segment(700, ClientToServer, ACK_FLAG, 1102, 5202, 0),
                segment(800, ServerToClient, ACK_FLAG, 5202, 1102, 0),
            ]);
            let mut expected = expected_clean_close(family);
            expected.close_style = TcpCloseStyle::SimultaneousFin;
            for arrivals in direction_interleavings(&segments) {
                assert_eq!(
                    summaries(&run(family, &arrivals).await),
                    vec![FlowSummary { ..expected }],
                    "{family:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn acknowledgment_numbers_without_ack_flags_do_not_close_a_flow() {
        for family in FAMILIES {
            let mut arrivals = clean_connection(1000, 5000);
            for segment in &mut arrivals[6..] {
                segment.flags &= !ACK_FLAG;
            }
            let mut expected = expected_clean_close(family);
            expected.expire_cause = FlowExpireCause::ExporterShutdown;
            expected.close_style = TcpCloseStyle::BidirectionalFin;
            assert_eq!(summaries(&run(family, &arrivals).await), vec![expected]);
        }
    }

    #[tokio::test]
    async fn retransmitted_fin_does_not_undo_its_acknowledgment() {
        for family in FAMILIES {
            let mut arrivals = clean_connection(1000, 5000);
            let retransmission = Segment {
                timestamp_us: 650,
                ..arrivals[5]
            };
            arrivals.insert(7, retransmission);
            let mut expected = expected_clean_close(family);
            expected.packets += 1;
            expected.fwd_packets += 1;
            assert_eq!(summaries(&run(family, &arrivals).await), vec![expected]);
        }
    }

    #[tokio::test]
    async fn one_direction_lagging_by_seconds_stays_one_flow() {
        for family in FAMILIES {
            let arrivals = [
                segment(0, ClientToServer, ACK_FLAG | PSH_FLAG, 1, 1, 100),
                segment(2_000_000, ClientToServer, ACK_FLAG | PSH_FLAG, 101, 1, 100),
                segment(500_000, ServerToClient, ACK_FLAG | PSH_FLAG, 1, 101, 100),
            ];
            let flows = run(family, &arrivals).await;
            assert_eq!(
                summaries(&flows),
                vec![FlowSummary {
                    source_ip: client_ip(family),
                    source_port: CLIENT_PORT,
                    packets: 3,
                    fwd_packets: 2,
                    duration_us: 2_000_000,
                    handshake_completed: false,
                    expire_cause: FlowExpireCause::ExporterShutdown,
                    close_style: TcpCloseStyle::None,
                }],
                "{family:?}"
            );
        }
    }

    #[tokio::test]
    async fn sub_second_lag_never_yields_negative_duration_or_iat() {
        for family in FAMILIES {
            let arrivals = [
                segment(0, ClientToServer, ACK_FLAG | PSH_FLAG, 1, 1, 100),
                segment(900_000, ClientToServer, ACK_FLAG | PSH_FLAG, 101, 1, 100),
                segment(400_000, ServerToClient, ACK_FLAG | PSH_FLAG, 1, 101, 100),
            ];
            let flows = run(family, &arrivals).await;
            assert_eq!(flows.len(), 1, "{family:?}");
            let flow = &flows[0];
            assert_eq!(
                (
                    flow.basic_flow.get_flow_duration_usec(),
                    flow.iat_stats.iat.get_min() >= 0.0,
                ),
                (900_000, true),
                "{family:?}"
            );
        }
    }

    #[tokio::test]
    async fn straggler_fin_after_teardown_is_preserved_in_a_separate_flow() {
        for family in FAMILIES {
            let mut arrivals = clean_connection(1000, 5000);
            arrivals.push(segment(
                900,
                ServerToClient,
                FIN_FLAG | ACK_FLAG,
                5201,
                1102,
                0,
            ));
            let flows = run(family, &arrivals).await;
            assert_eq!(
                summaries(&flows),
                vec![
                    expected_clean_close(family),
                    FlowSummary {
                        source_ip: decode(family, arrivals.last().unwrap()).source_ip,
                        source_port: SERVER_PORT,
                        packets: 1,
                        fwd_packets: 1,
                        duration_us: 0,
                        handshake_completed: false,
                        expire_cause: FlowExpireCause::ExporterShutdown,
                        close_style: TcpCloseStyle::HalfClose,
                    }
                ],
                "{family:?}"
            );
        }
    }

    #[tokio::test]
    async fn fin_ack_answer_to_a_fin_is_not_a_simultaneous_close() {
        for family in FAMILIES {
            let mut arrivals = clean_connection(1000, 5000);
            arrivals.remove(6);
            let flows = run(family, &arrivals).await;
            assert_eq!(
                flows
                    .iter()
                    .map(|flow| flow.basic_flow.tcp_close_style)
                    .collect::<Vec<_>>(),
                vec![TcpCloseStyle::FourWayFin],
                "{family:?}"
            );
        }
    }

    #[tokio::test]
    async fn sparse_sequence_history_preserves_recent_retransmissions() {
        for family in FAMILIES {
            let mut arrivals: Vec<_> = (0..40_000)
                .map(|index| {
                    segment(
                        i64::from(index),
                        ClientToServer,
                        ACK_FLAG | PSH_FLAG,
                        index * 200,
                        1,
                        100,
                    )
                })
                .collect();
            arrivals.push(segment(
                40_000,
                ClientToServer,
                ACK_FLAG | PSH_FLAG,
                39_999 * 200,
                1,
                100,
            ));
            let flows = run(family, &arrivals).await;
            assert_eq!(flows.len(), 1);
            assert_eq!(
                (
                    flows[0].packet_len_stats.flow_count(),
                    flows[0].retransmission_stats.fwd_retransmission_count
                ),
                (40_001, 1)
            );
        }
    }
}

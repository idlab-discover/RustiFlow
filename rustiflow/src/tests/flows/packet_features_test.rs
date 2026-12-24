#[cfg(test)]
mod tests {
    use common::ip_protocol;
    #[cfg(target_os = "linux")]
    use common::{EbpfEventIpv4, EbpfEventIpv6};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::{flow_key::ShardSelector, packet_features::PacketFeatures};

    fn build_packet(
        source_ip: IpAddr,
        source_port: u16,
        destination_ip: IpAddr,
        destination_port: u16,
    ) -> PacketFeatures {
        PacketFeatures {
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            protocol: 6,
            timestamp_us: 1_000_000,
            ..Default::default()
        }
    }

    #[test]
    fn biflow_key_is_direction_invariant() {
        let client_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10));
        let server_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 0, 20));

        let forward = build_packet(client_ip, 55000, server_ip, 443);
        let backward = build_packet(server_ip, 443, client_ip, 55000);

        assert_eq!(
            forward.flow_key_value().canonical(),
            backward.flow_key_value().canonical()
        );
        assert_eq!(
            backward.flow_key_value().to_string(),
            "192.168.0.20:443-192.168.0.10:55000-6"
        );
        assert_eq!(
            forward.flow_key_value().to_string(),
            "192.168.0.10:55000-192.168.0.20:443-6"
        );
    }

    #[test]
    fn formatted_flow_keys_match_standard_endpoint_display() {
        for octet in 0..=u8::MAX {
            let ip = Ipv4Addr::new(octet, 255 - octet, 0, 100);
            let mapped = ip.to_ipv6_mapped();
            let packet = build_packet(ip.into(), 0, mapped.into(), u16::MAX);
            let mut key = packet.flow_key_value();
            key.protocol = octet;
            assert_eq!(key.to_string(), format!("{ip}:0-{mapped}:65535-{octet}"));
            assert_eq!(
                key.reverse().to_string(),
                format!("{mapped}:65535-{ip}:0-{octet}")
            );
        }
    }

    #[test]
    fn both_directions_select_the_same_shard_even_when_addresses_match() {
        let addresses = [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::from_bits(u128::MAX)),
        ];
        for count in [1, 13] {
            let selector = ShardSelector::new(std::num::NonZeroUsize::new(count).unwrap());
            for src in addresses {
                for dst in addresses {
                    for (a, b) in [(0, 0), (0, u16::MAX), (443, 55_000)] {
                        let packet = build_packet(src, a, dst, b);
                        let reversed = build_packet(dst, b, src, a);
                        let shard = selector.shard_index(&packet);
                        assert!(shard < count);
                        assert_eq!(
                            shard,
                            selector.shard_index(&reversed),
                            "{}",
                            packet.flow_key_value()
                        );
                    }
                }
            }
        }
    }

    fn build_ipv6_packet(next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0_u8; 40 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = next_header;
        packet[7] = 64;
        packet[8..24]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[40..].copy_from_slice(payload);
        packet
    }

    fn build_ipv4_packet(protocol: u8, fragment_offset: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0_u8; 20 + payload.len()];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        packet[6..8].copy_from_slice(&(fragment_offset & 0x1fff).to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[192, 0, 2, 2]);
        packet[20..].copy_from_slice(payload);
        packet
    }

    #[cfg(target_os = "linux")]
    fn assert_packet_features_match(
        parsed_packet: &PacketFeatures,
        realtime_packet: &PacketFeatures,
        expected_timestamp_us: i64,
    ) {
        assert_eq!(realtime_packet.source_ip, parsed_packet.source_ip);
        assert_eq!(realtime_packet.destination_ip, parsed_packet.destination_ip);
        assert_eq!(realtime_packet.source_port, parsed_packet.source_port);
        assert_eq!(
            realtime_packet.destination_port,
            parsed_packet.destination_port
        );
        assert_eq!(realtime_packet.protocol, parsed_packet.protocol);
        assert_eq!(realtime_packet.timestamp_us, expected_timestamp_us);
        assert_eq!(realtime_packet.data_length, parsed_packet.data_length);
        assert_eq!(realtime_packet.header_length, parsed_packet.header_length);
        assert_eq!(realtime_packet.length, parsed_packet.length);
        assert_eq!(realtime_packet.window_size, parsed_packet.window_size);
        assert_eq!(
            realtime_packet.sequence_number,
            parsed_packet.sequence_number
        );
        assert_eq!(
            realtime_packet.sequence_number_ack,
            parsed_packet.sequence_number_ack
        );
        assert_eq!(realtime_packet.icmp_type, parsed_packet.icmp_type);
        assert_eq!(realtime_packet.icmp_code, parsed_packet.icmp_code);
        assert_eq!(realtime_packet.flags, parsed_packet.flags);
    }

    #[test]
    fn ipv6_hop_by_hop_extension_is_skipped_before_tcp_parse() {
        let mut payload = vec![0_u8; 8 + 20];
        payload[0] = ip_protocol::TCP;
        payload[1] = 0;
        payload[8..10].copy_from_slice(&12345_u16.to_be_bytes());
        payload[10..12].copy_from_slice(&443_u16.to_be_bytes());
        payload[20] = 0x50;
        payload[21] = 0x02;

        let bytes = build_ipv6_packet(ip_protocol::HOPOPT, &payload);
        let features = PacketFeatures::from_ipv6_packet(&bytes, 42, false).unwrap();

        assert_eq!(features.protocol, ip_protocol::TCP);
        assert_eq!(features.source_port, 12345);
        assert_eq!(features.destination_port, 443);
    }

    #[test]
    fn short_syn_uses_only_declared_tcp_data_for_the_ack_bound() {
        let mut payload = [0; 8 + 32 + 8];
        payload[0] = ip_protocol::TCP;
        payload[20] = 0x80;
        payload[21] = crate::packet_features::SYN_FLAG;
        let v4 = build_ipv4_packet(ip_protocol::TCP, 0, &payload[8..]);
        let v6 = build_ipv6_packet(ip_protocol::HOPOPT, &payload);
        for captured in [0, 3] {
            for packet in [
                PacketFeatures::from_ipv4_packet(&v4[..52 + captured], 0, false).unwrap(),
                PacketFeatures::from_ipv6_packet(&v6[..80 + captured], 0, false).unwrap(),
            ] {
                assert_eq!(
                    (packet.data_length, packet.uncaptured_syn_bytes),
                    (captured as u16, 8 - captured as u16)
                );
            }
        }
    }

    #[test]
    fn ipv6_fragment_extension_is_skipped_before_udp_parse() {
        let mut payload = vec![0_u8; 8 + 8];
        payload[0] = ip_protocol::UDP;
        payload[8..10].copy_from_slice(&5353_u16.to_be_bytes());
        payload[10..12].copy_from_slice(&53_u16.to_be_bytes());
        payload[12..14].copy_from_slice(&8_u16.to_be_bytes());

        let bytes = build_ipv6_packet(ip_protocol::IPV6_FRAG, &payload);
        let features = PacketFeatures::from_ipv6_packet(&bytes, 99, false).unwrap();

        assert_eq!(features.protocol, ip_protocol::UDP);
        assert_eq!(features.source_port, 5353);
        assert_eq!(features.destination_port, 53);
    }

    #[test]
    fn ipv6_length_uses_the_declared_payload_even_when_the_capture_is_short_or_padded() {
        let mut payload = vec![0_u8; 8 + 8 + 100];
        payload[0] = ip_protocol::UDP;
        payload[12..14].copy_from_slice(&108_u16.to_be_bytes());
        let mut bytes = build_ipv6_packet(ip_protocol::HOPOPT, &payload);
        bytes.extend([0xaa; 4]);
        for capture_payload in [false, true] {
            for (captured, data_length) in [(56, 0), (156, 100), (160, 100)] {
                let packet =
                    PacketFeatures::from_ipv6_packet(&bytes[..captured], 42, capture_payload)
                        .unwrap();
                assert_eq!(
                    (packet.length, packet.header_length, packet.data_length),
                    (156, 8, data_length)
                );
            }
        }
    }

    #[test]
    fn maximum_ipv6_payload_does_not_wrap_the_ip_length() {
        let mut payload = vec![0_u8; usize::from(u16::MAX)];
        payload[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
        let bytes = build_ipv6_packet(ip_protocol::UDP, &payload);
        let packet = PacketFeatures::from_ipv6_packet(&bytes, 42, false).unwrap();
        assert_eq!(
            (packet.length, packet.data_length),
            (u16::MAX, u16::MAX - 8)
        );
    }

    #[test]
    fn ipv6_non_first_fragment_is_rejected() {
        let mut payload = vec![0_u8; 8 + 8];
        payload[0] = ip_protocol::UDP;
        payload[2..4].copy_from_slice(&0x0008_u16.to_be_bytes());
        payload[8..10].copy_from_slice(&5353_u16.to_be_bytes());
        payload[10..12].copy_from_slice(&53_u16.to_be_bytes());
        payload[12..14].copy_from_slice(&8_u16.to_be_bytes());

        let bytes = build_ipv6_packet(ip_protocol::IPV6_FRAG, &payload);

        assert!(PacketFeatures::from_ipv6_packet(&bytes, 100, false).is_none());
    }

    #[test]
    fn truncated_ipv6_extension_header_is_rejected() {
        let bytes = build_ipv6_packet(ip_protocol::HOPOPT, &[ip_protocol::TCP]);

        assert!(PacketFeatures::from_ipv6_packet(&bytes, 7, false).is_none());
    }

    #[test]
    fn ipv6_auth_extension_is_skipped_before_tcp_parse() {
        let mut payload = vec![0_u8; 12 + 20];
        payload[0] = ip_protocol::TCP;
        payload[1] = 1;
        payload[12..14].copy_from_slice(&42424_u16.to_be_bytes());
        payload[14..16].copy_from_slice(&443_u16.to_be_bytes());
        payload[24] = 0x50;
        payload[25] = 0x10;

        let bytes = build_ipv6_packet(ip_protocol::AH, &payload);
        let features = PacketFeatures::from_ipv6_packet(&bytes, 123, false).unwrap();

        assert_eq!(features.protocol, ip_protocol::TCP);
        assert_eq!(features.source_port, 42424);
        assert_eq!(features.destination_port, 443);
    }

    #[test]
    fn ipv6_esp_extension_is_rejected() {
        let bytes = build_ipv6_packet(ip_protocol::ESP, &[0_u8; 16]);

        assert!(PacketFeatures::from_ipv6_packet(&bytes, 55, false).is_none());
    }

    #[test]
    fn ipv4_non_first_fragment_is_rejected() {
        let bytes = build_ipv4_packet(ip_protocol::UDP, 1, &[0_u8; 8]);

        assert!(PacketFeatures::from_ipv4_packet(&bytes, 88, false).is_none());
    }

    #[test]
    fn ipv4_first_fragment_still_parses_transport_header() {
        let mut payload = vec![0_u8; 8];
        payload[0..2].copy_from_slice(&5353_u16.to_be_bytes());
        payload[2..4].copy_from_slice(&53_u16.to_be_bytes());
        payload[4..6].copy_from_slice(&8_u16.to_be_bytes());

        let bytes = build_ipv4_packet(ip_protocol::UDP, 0, &payload);
        let features = PacketFeatures::from_ipv4_packet(&bytes, 89, false).unwrap();

        assert_eq!(features.protocol, ip_protocol::UDP);
        assert_eq!(features.source_port, 5353);
        assert_eq!(features.destination_port, 53);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv4_tcp_packet_and_ebpf_event_produce_matching_features() {
        let payload = b"rust";
        let mut tcp = vec![0_u8; 20 + payload.len()];
        tcp[0..2].copy_from_slice(&12345_u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&443_u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&0x0102_0304_u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&0x0506_0708_u32.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x1a;
        tcp[14..16].copy_from_slice(&4096_u16.to_be_bytes());
        tcp[20..].copy_from_slice(payload);

        let bytes = build_ipv4_packet(ip_protocol::TCP, 0, &tcp);
        let parsed_packet = PacketFeatures::from_ipv4_packet(&bytes, 1_234_567, false).unwrap();

        let realtime_offset_us = 1_000_000;
        let event = EbpfEventIpv4::new(
            (1_234_567 - realtime_offset_us) as u64 * 1_000,
            Ipv4Addr::new(192, 0, 2, 2).octets(),
            Ipv4Addr::new(192, 0, 2, 1).octets(),
            443,
            12345,
            payload.len() as u16,
            44,
            4096,
            0x1a,
            ip_protocol::TCP,
            20,
            0x0102_0304,
            0x0506_0708,
            0,
            0,
            64,
        );
        let realtime_packet = PacketFeatures::from_ebpf_event_ipv4(&event, realtime_offset_us);

        assert_packet_features_match(&parsed_packet, &realtime_packet, 1_234_567);
        use crate::flows::{
            features::{bulk_stats::BulkStats, util::FlowFeature},
            util::FlowExpireCause,
        };
        for forward in [true, false] {
            let mut offline = BulkStats::new();
            let mut realtime = BulkStats::new();
            let mut event = event;
            for delta in [0, 1, 2, 5] {
                let timestamp_us = 1_234_567 + delta;
                let parsed = PacketFeatures::from_ipv4_packet(&bytes, timestamp_us, false).unwrap();
                event.timestamp_ns = (timestamp_us - realtime_offset_us) as u64 * 1_000;
                let live = PacketFeatures::from_ebpf_event_ipv4(&event, realtime_offset_us);
                offline.update(&parsed, forward, timestamp_us);
                realtime.update(&live, forward, timestamp_us);
            }
            offline.close(1_234_572, FlowExpireCause::ExporterShutdown);
            realtime.close(1_234_572, FlowExpireCause::ExporterShutdown);
            assert_eq!(offline.dump(), realtime.dump());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn icmp_echo_packets_and_ebpf_events_produce_matching_features() {
        let icmp = |icmp_type: u8| [icmp_type, 0, 0, 0, 0x12, 0x34, 0, 1, b'p', b'i', b'n', b'g'];
        let realtime_offset_us = 1_000_000;
        let timestamp_ns = 500_000_000;

        let bytes = build_ipv4_packet(ip_protocol::ICMP, 0, &icmp(8));
        let parsed_packet = PacketFeatures::from_ipv4_packet(&bytes, 1_500_000, false).unwrap();
        let event = EbpfEventIpv4::new(
            timestamp_ns,
            [192, 0, 2, 2],
            [192, 0, 2, 1],
            0,
            0,
            4,
            32,
            0,
            0,
            ip_protocol::ICMP,
            8,
            0,
            0,
            8,
            0,
            64,
        );
        let realtime_packet = PacketFeatures::from_ebpf_event_ipv4(&event, realtime_offset_us);
        assert_packet_features_match(&parsed_packet, &realtime_packet, 1_500_000);
        assert_eq!(
            (parsed_packet.header_length, parsed_packet.data_length),
            (8, 4)
        );

        let bytes = build_ipv6_packet(ip_protocol::ICMPV6, &icmp(128));
        let parsed_packet = PacketFeatures::from_ipv6_packet(&bytes, 1_500_000, false).unwrap();
        let event = EbpfEventIpv6::new(
            timestamp_ns,
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets(),
            0,
            0,
            4,
            52,
            0,
            0,
            ip_protocol::ICMPV6,
            8,
            0,
            0,
            128,
            0,
            64,
        );
        let realtime_packet = PacketFeatures::from_ebpf_event_ipv6(&event, realtime_offset_us);
        assert_packet_features_match(&parsed_packet, &realtime_packet, 1_500_000);
    }

    #[test]
    fn truncated_icmp_header_is_rejected() {
        let bytes = build_ipv4_packet(ip_protocol::ICMP, 0, &[8, 0, 0, 0, 0, 0, 0]);

        assert!(PacketFeatures::from_ipv4_packet(&bytes, 1, false).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ipv6_udp_packet_and_ebpf_event_produce_matching_features() {
        let payload = b"flow";
        let mut udp = vec![0_u8; 8 + payload.len()];
        udp[0..2].copy_from_slice(&5353_u16.to_be_bytes());
        udp[2..4].copy_from_slice(&53_u16.to_be_bytes());
        udp[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp[8..].copy_from_slice(payload);

        let bytes = build_ipv6_packet(ip_protocol::UDP, &udp);
        let parsed_packet = PacketFeatures::from_ipv6_packet(&bytes, 2_345_678, false).unwrap();

        let realtime_offset_us = 2_000_000;
        let event = EbpfEventIpv6::new(
            (2_345_678 - realtime_offset_us) as u64 * 1_000,
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets(),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets(),
            53,
            5353,
            payload.len() as u16,
            52,
            0,
            0,
            ip_protocol::UDP,
            8,
            0,
            0,
            0,
            0,
            64,
        );
        let realtime_packet = PacketFeatures::from_ebpf_event_ipv6(&event, realtime_offset_us);

        assert_packet_features_match(&parsed_packet, &realtime_packet, 2_345_678);
        let mut frame = vec![0_u8; 12];
        frame.extend(0x86dd_u16.to_be_bytes());
        frame.extend(&bytes);
        frame.extend([0xaa; 4]);
        let padded = crate::pcap::decode_frame(&frame, 2_345_678, false).unwrap();
        assert_packet_features_match(&padded, &realtime_packet, 2_345_678);
        use crate::flows::{
            features::{bulk_stats::BulkStats, util::FlowFeature},
            util::FlowExpireCause,
        };
        for forward in [true, false] {
            let mut offline = BulkStats::new();
            let mut realtime = BulkStats::new();
            let mut event = event;
            for delta in [0, 1, 2, 5] {
                let timestamp_us = 2_345_678 + delta;
                let parsed = PacketFeatures::from_ipv6_packet(&bytes, timestamp_us, false).unwrap();
                event.timestamp_ns = (timestamp_us - realtime_offset_us) as u64 * 1_000;
                let live = PacketFeatures::from_ebpf_event_ipv6(&event, realtime_offset_us);
                offline.update(&parsed, forward, timestamp_us);
                realtime.update(&live, forward, timestamp_us);
            }
            offline.close(2_345_683, FlowExpireCause::ExporterShutdown);
            realtime.close(2_345_683, FlowExpireCause::ExporterShutdown);
            assert_eq!(offline.dump(), realtime.dump());
        }
    }
}

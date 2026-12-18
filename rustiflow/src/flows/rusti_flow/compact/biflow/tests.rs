use super::super::tests::{assert_equivalent, flow};
use super::*;

#[test]
fn exact_timestamps_near_relative_range_end() {
    for proto in [ip_protocol::UDP, ip_protocol::TCP] {
        for switch in [0, 1, 7, 4295, 4296, 4300] {
            let mut reference = flow::<RustiFlow>(proto);
            let mut compact = flow::<CompactFlow>(proto);
            let since = 1_000_000;
            let mut elapsed = 0;
            let mut seq = [u32::MAX - 1000, 201];
            for i in 0..=4303 {
                let fwd = i < switch || (i % 2 == 0 && i != switch);
                let d = usize::from(!fwd);
                let data = if i < 4297 { 100 } else { 117 };
                let p = PacketFeatures {
                    protocol: proto,
                    timestamp_us: since + elapsed,
                    length: 140,
                    data_length: data,
                    header_length: if proto == ip_protocol::TCP { 20 } else { 8 },
                    flags: if proto == ip_protocol::UDP {
                        0
                    } else {
                        crate::packet_features::ACK_FLAG
                    },
                    sequence_number: seq[d],
                    sequence_number_ack: seq[1 - d],
                    window_size: 8192,
                    ..Default::default()
                };
                seq[d] = seq[d].wrapping_add(data.into());
                assert_eq!(compact.update_flow(&p, fwd), reference.update_flow(&p, fwd));
                // Offset u32::MAX is exact. A further microsecond must
                // leave the compact layout, even if the next time regresses.
                assert_eq!(matches!(compact, CompactFlow::Active(_)), i <= 4295);
                if !(9..=4288).contains(&i) {
                    assert_equivalent(&reference, &compact);
                }
                elapsed += match i {
                    4294 => 967_295,
                    4295 => 1,
                    4296 => -3,
                    _ => 1_000_000,
                };
            }
            reference.close_flow(since + elapsed, FlowExpireCause::ActiveTimeout);
            compact.close_flow(since + elapsed, FlowExpireCause::ActiveTimeout);
            assert_equivalent(&reference, &compact);
        }
    }
}

#[test]
fn window_changes_and_sequence_gaps_restore_the_ack_prefix() {
    use crate::packet_features::ACK_FLAG;
    for change in 0..7 {
        for length in [1, 3, 4, 80, 170_000] {
            let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
            let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
            let mut sequences = [u32::MAX - 1000, 0];
            for i in 0..(length + 8) {
                let fwd = i % 11 < 5;
                let d = usize::from(!fwd);
                let mut packet = PacketFeatures {
                    protocol: ip_protocol::TCP,
                    flags: ACK_FLAG,
                    data_length: 65_000,
                    length: 65_040,
                    header_length: 20,
                    window_size: 8192,
                    timestamp_us: 1_000_000 + i * 17,
                    sequence_number: sequences[d],
                    sequence_number_ack: sequences[d ^ 1],
                    ..Default::default()
                };
                if i >= length && i <= length + 1 {
                    match change {
                        0 => packet.window_size = 0,
                        1 => packet.sequence_number = packet.sequence_number.wrapping_add(65_535),
                        2 => packet.sequence_number = packet.sequence_number.wrapping_sub(65_535),
                        3 => {
                            packet.data_length = 0;
                            packet.length = 40;
                        }
                        4 => packet.window_size = 16_384,
                        5 => packet.flags |= crate::packet_features::PSH_FLAG,
                        6 => {
                            packet.data_length = 236;
                            packet.length = 276;
                        }
                        _ => unreachable!(),
                    }
                }
                sequences[d] = sequences[d].wrapping_add(u32::from(packet.data_length));
                assert_eq!(
                    compact.update_flow(&packet, fwd),
                    reference.update_flow(&packet, fwd)
                );
                let expand = matches!(change, 0..=2 | 4) && i >= length;
                assert_eq!(matches!(compact, CompactFlow::Expanded(_)), expand);
                if i >= length - 1 {
                    assert_equivalent(&reference, &compact);
                }
            }
            reference.close_flow(12_000_000, FlowExpireCause::ExporterShutdown);
            compact.close_flow(12_000_000, FlowExpireCause::ExporterShutdown);
            assert_equivalent(&reference, &compact);
        }
    }
}

#[test]
fn activity_survives_controls_interleaved_with_tcp_data() {
    use crate::packet_features::{ACK_FLAG, FIN_FLAG, PSH_FLAG, RST_FLAG, SYN_FLAG};
    for scenario in 0..16 {
        let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
        let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
        let mut seq = [u32::MAX - 4096, 0u32];
        for i in 0..514 {
            let fwd = match i {
                0 | 2 => true,
                1 => false,
                _ => i % 5 < 3,
            };
            let d = usize::from(!fwd);
            let mut packet = PacketFeatures {
                protocol: ip_protocol::TCP,
                flags: ACK_FLAG,
                sequence_number: seq[d],
                sequence_number_ack: seq[1 - d],
                timestamp_us: 1_000_000 + i * 1248,
                header_length: 20,
                window_size: 8192,
                ..Default::default()
            };
            packet.flags = match i {
                0 => SYN_FLAG,
                1 => SYN_FLAG | ACK_FLAG,
                513 => RST_FLAG,
                _ if i % 29 == 0 => PSH_FLAG | ACK_FLAG,
                _ => ACK_FLAG,
            };
            if i >= 3 && i % 33 > 5 {
                packet.data_length = match i % 5 {
                    0 => 644,
                    1 => 64,
                    2 => 1224,
                    3 => 318,
                    _ => 526,
                };
            }
            if i >= 250 {
                if scenario & 1 != 0 {
                    packet.header_length = 32;
                }
                if scenario & 2 != 0 && i == 253 {
                    packet.window_size = 0;
                }
                if scenario & 4 != 0 && i == 250 {
                    packet.sequence_number = packet.sequence_number.wrapping_add(17);
                }
                if scenario & 8 != 0 && i == 255 {
                    packet.flags |= FIN_FLAG;
                }
            }
            packet.length = packet.data_length + u16::from(packet.header_length) + 20;
            seq[d] = seq[d].wrapping_add(
                u32::from(packet.data_length)
                    + u32::from(packet.has_flag(SYN_FLAG))
                    + u32::from(packet.has_flag(FIN_FLAG)),
            );
            let done = reference.update_flow(&packet, fwd);
            assert_eq!(compact.update_flow(&packet, fwd), done);
            assert_equivalent(&reference, &compact);
            if done {
                break;
            }
        }
    }
}

#[test]
fn the_boundary_packet_reaches_the_restored_measurements_once() {
    // Start with a qualifying bulk. A change in one condition is enough
    // to leave the inline layout without losing the open bulk or its IATs.
    let udp = || PacketFeatures {
        protocol: ip_protocol::UDP,
        length: 142,
        data_length: 114,
        header_length: 8,
        timestamp_us: 1_000_004,
        ..Default::default()
    };
    for packet in [
        PacketFeatures {
            timestamp_us: 999_999,
            ..udp()
        },
        PacketFeatures {
            timestamp_us: 2_000_004,
            ..udp()
        },
        PacketFeatures {
            timestamp_us: 6_000_004,
            ..udp()
        },
        PacketFeatures {
            length: 0,
            data_length: 0,
            ..udp()
        },
        PacketFeatures {
            data_length: 94,
            ..udp()
        },
        PacketFeatures {
            header_length: 16,
            ..udp()
        },
    ] {
        let mut reference = flow::<RustiFlow>(ip_protocol::UDP);
        let mut compact = flow::<CompactFlow>(ip_protocol::UDP);
        for i in 0..4 {
            let packet = PacketFeatures {
                timestamp_us: 1_000_000 + i,
                ..udp()
            };
            assert!(!reference.update_flow(&packet, true));
            assert!(!compact.update_flow(&packet, true));
        }
        assert!(matches!(compact, CompactFlow::Active(_)));
        assert!(!reference.update_flow(&packet, false));
        assert!(!compact.update_flow(&packet, false));
        assert!(matches!(compact, CompactFlow::Expanded(_)));
        assert_equivalent(&reference, &compact);
        reference.close_flow(7_000_000, FlowExpireCause::IdleTimeout);
        compact.close_flow(7_000_000, FlowExpireCause::IdleTimeout);
        assert_equivalent(&reference, &compact);
    }
}

#[test]
fn count_limit_replays_the_first_excess_packet_exactly_once() {
    let mut compact = flow::<CompactFlow>(ip_protocol::UDP);
    let mut p = PacketFeatures {
        protocol: ip_protocol::UDP,
        length: 342,
        data_length: 314,
        header_length: 8,
        timestamp_us: 1_000_000,
        ..Default::default()
    };
    compact.update_flow(&p, true);
    let CompactFlow::Active(live) = &mut compact else {
        panic!()
    };
    // A constant one-way length run with zero interarrival intervals.
    live.iat.counts = [u32::MAX, 0];
    let mut reference = live.record();
    p.length = 1180;
    p.data_length = 1152;
    p.timestamp_us += 1;
    reference.update_flow(&p, false);
    compact.update_flow(&p, false);
    assert!(matches!(compact, CompactFlow::Expanded(_)));
    assert_eq!(reference.packet_len_stats.flow_count(), 1i64 << 32);
    assert_equivalent(&reference, &compact);
}

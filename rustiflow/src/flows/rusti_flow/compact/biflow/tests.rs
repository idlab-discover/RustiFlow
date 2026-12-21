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
                let expand = i >= length
                    && ((matches!(change, 0 | 4) && !cfg!(feature = "variable-biflow"))
                        || (matches!(change, 1 | 2) && !cfg!(feature = "sparse-biflow")));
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
    live.seed_count_limit();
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

#[test]
fn closing_or_expanding_at_each_batch_position_preserves_every_field() {
    use crate::packet_features::{ACK_FLAG, RST_FLAG};

    // Exercise both sides of the 11-bit length limit and multiple full
    // batches before changing the layout, ending TCP, or closing a snapshot.
    for protocol in [ip_protocol::UDP, ip_protocol::TCP] {
        let mut reference = flow::<RustiFlow>(protocol);
        let mut compact = flow::<CompactFlow>(protocol);
        let mut timestamp_us = 1_000_000;
        let mut sequence = [u32::MAX - 60, 120];
        for i in 0..96 {
            let fwd = i % 13 < 7;
            let d = usize::from(!fwd);
            let length = match i {
                13 | 60 => 2048,
                14 | 62 => u16::MAX,
                15 | 63 => 2047,
                _ => [40, 100, 800, 42, 2047][i % 5],
            };
            let mut packet = PacketFeatures {
                protocol,
                timestamp_us,
                flags: ACK_FLAG,
                sequence_number: sequence[d],
                sequence_number_ack: sequence[1 - d],
                header_length: 20,
                length,
                data_length: length - 40,
                window_size: 8192,
                ..Default::default()
            };
            sequence[d] = sequence[d].wrapping_add(packet.data_length.into());
            timestamp_us += [0, 1, 23, 1_000_000, 43_112][i % 5];

            assert!(!reference.update_flow(&packet, fwd));
            assert!(!compact.update_flow(&packet, fwd));
            assert!(matches!(compact, CompactFlow::Active(_)));
            assert_equivalent(&reference, &compact);
            let mut a = reference.clone();
            let mut b = compact.clone();
            a.close_flow(timestamp_us, FlowExpireCause::ExporterShutdown);
            b.close_flow(timestamp_us, FlowExpireCause::ExporterShutdown);
            assert_equivalent(&a, &b);

            // The late or terminal packet must run exactly once after
            // restoring all the older measurements in this direction.
            packet.timestamp_us = timestamp_us;
            packet.sequence_number = sequence[d];
            if protocol == ip_protocol::TCP {
                packet.flags |= RST_FLAG;
            } else {
                packet.header_length += 4;
            }
            let mut a = reference.clone();
            let mut b = compact.clone();
            assert_eq!(a.update_flow(&packet, fwd), b.update_flow(&packet, fwd));
            assert!(matches!(b, CompactFlow::Expanded(_)));
            assert_equivalent(&a, &b);
        }
    }
}

#[cfg(feature = "dense-biflow")]
#[test]
fn ack_cache_handles_regression_late_syn_and_clearance_before_fin() {
    use crate::packet_features::{ACK_FLAG, FIN_FLAG, PSH_FLAG, RST_FLAG, SYN_FLAG};
    for scenario in 0..16 {
        let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
        let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
        let mut sequence = [u32::MAX - 301, u32::MAX - 92];
        for i in 0..65 {
            let fwd = i % 2 == 0;
            let d = usize::from(!fwd);
            let mut p = PacketFeatures {
                protocol: ip_protocol::TCP,
                timestamp_us: 1_000_000 + i * 30,
                flags: ACK_FLAG,
                header_length: 20,
                data_length: 83,
                window_size: 8192,
                sequence_number: sequence[d],
                sequence_number_ack: sequence[1 - d].wrapping_add(300),
                ..Default::default()
            };
            match i {
                12 if scenario & 1 != 0 => {
                    p.sequence_number_ack = sequence[1 - d].wrapping_sub(1_000)
                }
                14 if scenario & 2 != 0 => p.flags = SYN_FLAG,
                15 if scenario & 2 != 0 => p.flags = SYN_FLAG | ACK_FLAG,
                17..=22 if scenario & 4 != 0 => p.data_length = 0,
                33 if scenario & 8 != 0 => p.flags = PSH_FLAG | ACK_FLAG,
                60 | 61 => p.flags = FIN_FLAG,
                64 => p.flags = RST_FLAG,
                _ => {}
            }
            p.length = p.data_length + 40;
            sequence[d] = sequence[d].wrapping_add(
                u32::from(p.data_length)
                    + u32::from(p.has_flag(SYN_FLAG))
                    + u32::from(p.has_flag(FIN_FLAG)),
            );
            let done = reference.update_flow(&p, fwd);
            assert_eq!(compact.update_flow(&p, fwd), done);
            assert_equivalent(&reference, &compact);
            if done {
                break;
            }
            assert!(matches!(compact, CompactFlow::Active(_)));
            let mut a = reference.clone();
            let mut b = compact.clone();
            p.timestamp_us += 1;
            p.window_size = 0;
            a.update_flow(&p, fwd);
            b.update_flow(&p, fwd);
            assert_equivalent(&a, &b);
        }
    }
}

#[cfg(feature = "sparse-biflow")]
mod sparse;

#[cfg(feature = "variable-biflow")]
mod variable;

#[cfg(feature = "gpu-fold")]
#[test]
#[ignore = "requires an NVIDIA CUDA device and an isolated test process"]
fn cuda_ordered_folds_match_scalar_on_reuse_fallback_and_snapshots() {
    use crate::flows::features::biflow::gpu;
    use crate::packet_features::{ACK_FLAG, RST_FLAG, SYN_FLAG};
    let mut session = gpu::Session::start("64").unwrap();
    let mut saved = Vec::new();
    let mut device_records = 0;
    for wave in 0..8 {
        let mut flows = Vec::new();
        for index in 0..80 {
            let protocol = if index % 2 == 0 {
                ip_protocol::TCP
            } else {
                ip_protocol::UDP
            };
            let mut reference = flow::<RustiFlow>(protocol);
            let mut compact = flow::<CompactFlow>(protocol);
            let mut sequences = [u32::MAX - 239, 0];
            let mut timestamp_us = 1_000_000;
            let count = 64 + (index + wave) % 16;
            for i in 0..count {
                let fwd = match i {
                    0 => true,
                    1 => false,
                    _ => (i + wave) % 17 < 9,
                };
                let d = usize::from(!fwd);
                let mut length = [40, 82, 140, 455, 1500, 2047, 900, 40][(i + index) % 8];
                if index % 7 == 0 {
                    length = 256;
                }
                if i == 48 && index % 13 == 0 {
                    length = u16::MAX;
                }
                let mut flags = ACK_FLAG;
                if protocol == ip_protocol::TCP {
                    flags = match i {
                        0 => SYN_FLAG,
                        1 => SYN_FLAG | ACK_FLAG,
                        _ if i + 1 == count => RST_FLAG,
                        _ => ACK_FLAG,
                    };
                }
                let mut packet = PacketFeatures {
                    protocol,
                    timestamp_us,
                    length,
                    data_length: length - 40,
                    flags,
                    header_length: 20,
                    sequence_number: sequences[d],
                    sequence_number_ack: sequences[1 - d],
                    window_size: 8192,
                    ..Default::default()
                };
                if i == 53 {
                    match index % 11 {
                        0 => packet.window_size = 0,
                        1 => packet.header_length = 24,
                        2 => packet.sequence_number = packet.sequence_number.wrapping_add(29),
                        3 => packet.timestamp_us += 1_000_001,
                        _ => {}
                    }
                }
                let done = reference.update_flow(&packet, fwd);
                assert_eq!(compact.update_flow(&packet, fwd), done);
                if i == 22 {
                    let mut a = reference.clone();
                    let mut b = compact.clone();
                    a.close_flow(timestamp_us, FlowExpireCause::None);
                    b.close_flow(timestamp_us, FlowExpireCause::None);
                    saved.push((a, b));
                }
                if i == 37 && index == 6 {
                    assert_equivalent(&reference, &compact);
                }
                sequences[d] = sequences[d].wrapping_add(
                    u32::from(packet.data_length) + u32::from(packet.has_flag(SYN_FLAG)),
                );
                timestamp_us += [0, 1, 7, 50, 1234, 100_000, 1_000_000][(i + wave) % 7];
            }
            flows.push((reference, compact, timestamp_us, protocol));
        }
        for (mut a, mut b, ts, proto) in flows {
            if proto == ip_protocol::UDP {
                let cause = match wave % 3 {
                    0 => FlowExpireCause::IdleTimeout,
                    1 => FlowExpireCause::ActiveTimeout,
                    _ => FlowExpireCause::ExporterShutdown,
                };
                a.close_flow(ts, cause);
                b.close_flow(ts, cause);
            }
            if matches!(&b,CompactFlow::Active(live) if live.is_closed()) {
                device_records += 1;
            }
            saved.push((a, b));
        }
    }
    assert!(device_records > 100);
    // Keep old generations alive until slots have been reused repeatedly.
    for (a, b) in saved.into_iter().rev() {
        assert_equivalent(&a, &b);
        assert_equivalent(&a, &b.clone());
    }
    #[cfg(feature = "sparse-biflow")]
    sparse::device_gap_snapshots();
    #[cfg(feature = "variable-biflow")]
    variable::vary_at_every_fold_position();
    session.finish().unwrap();
}

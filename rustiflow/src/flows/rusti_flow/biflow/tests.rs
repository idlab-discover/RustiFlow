use super::*;
use std::net::Ipv4Addr;

fn flow<T: Flow>(protocol: u8) -> T {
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

fn assert_equivalent(reference: &RustiFlow, compact: &CompactFlow) {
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
                assert_eq!(
                    matches!(compact, CompactFlow::Active(_)),
                    proto == ip_protocol::UDP && i <= 4295
                );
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

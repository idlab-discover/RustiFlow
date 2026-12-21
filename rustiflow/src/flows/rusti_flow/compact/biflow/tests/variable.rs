use super::*;
use crate::packet_features::{ACK_FLAG, PSH_FLAG, SYN_FLAG};

#[test]
pub(super) fn vary_at_every_fold_position() {
    // Includes first change before any full fold, live GPU or CPU
    // prefixes and all nine tail lengths. Replay a clone separately.
    for at in 0..28 {
        for (vary_header, vary_window) in [(true, false), (false, true), (true, true)] {
            let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
            let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
            let mut seq = [u32::MAX - 1256, 250u32];
            for i in 0..55 {
                let d = if i < 3 {
                    i % 2
                } else {
                    usize::from(i % 7 >= 4)
                };
                let bytes = if i < 3 || i % 11 < 3 {
                    0
                } else {
                    [16, 612, 84][i % 3]
                };
                let header = if i < at || !vary_header {
                    20
                } else {
                    [32, 20, 40][(i - at) % 3]
                };
                let flags = match i {
                    0 => SYN_FLAG,
                    1 => SYN_FLAG | ACK_FLAG,
                    _ if i % 7 == 4 => ACK_FLAG | PSH_FLAG,
                    _ => ACK_FLAG,
                };
                if i == 19 {
                    seq[d] = seq[d].wrapping_add(38);
                }
                let mut packet = PacketFeatures {
                    protocol: ip_protocol::TCP,
                    timestamp_us: 1_000_000 + i as i64 * 1021,
                    flags,
                    window_size: if i < at || !vary_window {
                        8192
                    } else {
                        [0, 0, 16384, 8192, 256, u16::MAX][(i - at) % 6]
                    },
                    length: 20 + u16::from(header) + bytes,
                    header_length: header,
                    data_length: bytes,
                    sequence_number: seq[d],
                    sequence_number_ack: seq[1 - d],
                    ..Default::default()
                };
                let fwd = d == 0;
                seq[d] = seq[d].wrapping_add(u32::from(bytes) + u32::from(i < 2));
                if i == at {
                    let mut a = reference.clone();
                    let mut b = compact.clone();
                    let start = packet.timestamp_us;
                    for j in 0..13 {
                        packet.timestamp_us = start + j;
                        assert_eq!(b.update_flow(&packet, fwd), a.update_flow(&packet, fwd));
                    }
                    packet.timestamp_us = start;
                    assert_equivalent(&a, &b);
                }
                assert_eq!(
                    compact.update_flow(&packet, fwd),
                    reference.update_flow(&packet, fwd)
                );
                assert!(matches!(compact, CompactFlow::Active(_)));
                if i == at || i == 53 {
                    assert_equivalent(&reference, &compact);
                    let mut a = reference.clone();
                    let mut b = compact.clone();
                    a.close_flow(packet.timestamp_us + 1, FlowExpireCause::ActiveTimeout);
                    b.close_flow(packet.timestamp_us + 1, FlowExpireCause::ActiveTimeout);
                    assert_equivalent(&a, &b);
                }
                if i == 54 {
                    packet.timestamp_us -= 1;
                    assert_eq!(
                        compact.update_flow(&packet, fwd),
                        reference.update_flow(&packet, fwd)
                    );
                    assert!(matches!(compact, CompactFlow::Expanded(_)));
                    assert_equivalent(&reference, &compact);
                }
            }
        }
    }
}

#[test]
fn window_tail_matches_every_projection_and_jumbo_boundary() {
    // Every stable and varying tail length, including a change on the
    // first sample. Two projections cannot consume the active tail.
    for at in 0..=18 {
        for jumbo in 0..6 {
            let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
            let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
            let mut seq = [u32::MAX - 500, 300];
            for i in 0..at + 15 {
                let d = usize::from(i % 5 > 2);
                let length = if i == at + jumbo {
                    u16::MAX
                } else if i == at + jumbo + 6 {
                    2048
                } else {
                    [40, 100, 2047, 42][i % 4]
                };
                let window_size = if i < at {
                    4096
                } else {
                    [0, 1, 8192, 0x8001, u16::MAX, 17, 0x7fff][(i - at) % 7]
                };
                let packet = PacketFeatures {
                    protocol: ip_protocol::TCP,
                    timestamp_us: 1_000_000 + i as i64 * 7283,
                    flags: ACK_FLAG,
                    window_size,
                    length,
                    header_length: 20,
                    data_length: length - 40,
                    sequence_number: seq[d],
                    sequence_number_ack: seq[1 - d],
                    ..Default::default()
                };
                seq[d] = seq[d].wrapping_add(packet.data_length.into());
                assert_eq!(
                    compact.update_flow(&packet, d == 0),
                    reference.update_flow(&packet, d == 0)
                );
                assert!(matches!(compact, CompactFlow::Active(_)));
                assert_equivalent(&reference, &compact);
                assert_equivalent(&reference, &compact.clone());
            }
        }
    }
}

use super::*;
use crate::packet_features::{ACK_FLAG, FIN_FLAG, RST_FLAG, SYN_FLAG};

fn segment(at: i64, seq: u32, length: u16) -> PacketFeatures {
    PacketFeatures {
        protocol: ip_protocol::TCP,
        timestamp_us: 1_000_000 + at,
        flags: ACK_FLAG,
        window_size: 8192,
        length: length + 40,
        header_length: 20,
        data_length: length,
        sequence_number: seq,
        ..Default::default()
    }
}

#[test]
fn first_gap_preserves_every_pending_tail_and_both_projections() {
    for before in 1usize..=29 {
        for fixed in [true, false] {
            let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
            let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
            let mut seq = [u32::MAX - 63, 0];
            for i in 0..before + 18 {
                let d = usize::from(i > before && i % 2 == 0);
                let bytes = if fixed {
                    32
                } else {
                    [0, 0, 36, 16, 2007, 2008][i % 6]
                };
                let delta = match (i.checked_sub(before), d) {
                    (Some(0), _) => 110,
                    (Some(5), 0) => -230,
                    (Some(11), _) => -64,
                    _ => 0,
                };
                let mut packet = segment(i as i64, seq[d].wrapping_add_signed(delta), bytes);
                if i == 0 {
                    packet.flags = SYN_FLAG;
                }
                // A zero length ACK by itself consumes no sequence space.
                if i == before && bytes == 0 {
                    packet.flags |= FIN_FLAG;
                }
                seq[d] = packet.sequence_number.wrapping_add(
                    u32::from(bytes) + u32::from(packet.flags & (SYN_FLAG | FIN_FLAG) != 0),
                );
                assert_eq!(
                    compact.update_flow(&packet, d == 0),
                    reference.update_flow(&packet, d == 0)
                );
                assert!(matches!(compact, CompactFlow::Active(_)));
                if i + 1 >= before {
                    assert_equivalent(&reference, &compact);
                    let mut a = reference.clone();
                    let mut b = compact.clone();
                    let close = packet.timestamp_us + 1;
                    a.close_flow(close, FlowExpireCause::ExporterShutdown);
                    b.close_flow(close, FlowExpireCause::ExporterShutdown);
                    assert_equivalent(&a, &b);
                }
            }
            let mut reset = segment(100, seq[0], 0);
            reset.flags = RST_FLAG;
            assert!(reference.update_flow(&reset, true));
            assert!(compact.update_flow(&reset, true));
            assert_equivalent(&reference, &compact);
        }
    }
}

#[test]
fn sparse_ranges_match_scalar_eviction_late_fills_and_expansion() {
    let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
    let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
    let mut seed = 0x536d_4c71_u32;
    for i in 0..6500 {
        let d = i % 2;
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        // First create 1,536 disjoint intervals per direction, exceeding
        // scalar retention. Then revisit both retained and evicted regions.
        let (offset, length) = match i {
            0..3072 => (i / 2 * 64, 32),
            3072..6400 => ((seed % 1536) * 64 + (seed >> 27), 8 + (seed % 97) as u16),
            _ => (1536 * 64 + (i - 6400) / 2 * 32, 32),
        };
        let mut p = segment(i.into(), (u32::MAX - 90 + d).wrapping_add(offset), length);
        if i == 6480 {
            p.window_size = 0;
        }
        assert_eq!(
            compact.update_flow(&p, d == 0),
            reference.update_flow(&p, d == 0)
        );
        assert_eq!(
            matches!(compact, CompactFlow::Active(_)),
            i < 6480 || cfg!(feature = "variable-biflow")
        );
        if i % 111 == 0 || i > 6470 {
            assert_equivalent(&reference, &compact);
        }
    }
}

#[test]
fn commits_pending_suffix_before_multiple_wraps_and_old_retransmits() {
    let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
    let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
    let mut end = u32::MAX - 100;
    for i in 0..140_010 {
        let (start, length) = match i {
            0 => (end, 20),
            1 => (end.wrapping_add(31), 10),
            2 => (end.wrapping_add(23), 11),
            3 => (end.wrapping_sub(30), 51),
            140_008 => (end.wrapping_sub(29), 59),
            _ => (end, 65_000),
        };
        let mut packet = segment(i, start, length);
        end = start.wrapping_add(u32::from(length));
        if i == 140_009 {
            packet.timestamp_us -= 2;
        }
        assert_eq!(
            compact.update_flow(&packet, true),
            reference.update_flow(&packet, true)
        );
        assert_eq!(matches!(compact, CompactFlow::Active(_)), i < 140_009);
        if i < 15 || i % 1024 == 0 || i >= 140_007 {
            assert_equivalent(&reference, &compact);
        }
    }
}

// Reuse the one GPU owner in the isolated CUDA test. Every first gap
// follows an in-flight fold with zero through eight more samples pending.
#[cfg(feature = "gpu-fold")]
pub(super) fn device_gap_snapshots() {
    enum Exit {
        Device,
        Jumbo,
        Window,
    }
    let mut saved = Vec::new();
    for before in 9..18 {
        for exit in [Exit::Device, Exit::Jumbo, Exit::Window] {
            let mut reference = flow::<RustiFlow>(ip_protocol::TCP);
            let mut compact = flow::<CompactFlow>(ip_protocol::TCP);
            let mut end = [300u32, 0];
            for i in 0..before {
                let d = (i % 2) as usize;
                let mut packet = segment(i, end[d], 32);
                if i < 2 {
                    packet.flags |= SYN_FLAG;
                }
                end[d] += 32 + u32::from(i < 2);
                assert_eq!(
                    compact.update_flow(&packet, d == 0),
                    reference.update_flow(&packet, d == 0)
                );
            }
            // The first clone queues a read. Its clone shares that reply but
            // can still accept packets and resume independently on the CPU.
            let mut branch = compact.clone();
            let mut scalar = reference.clone();
            saved.push((scalar.clone(), branch.clone()));
            for i in 0..20 {
                let start = end[1] + 70 + 32 * i;
                let p = segment(before + i64::from(i), start, 32);
                assert_eq!(branch.update_flow(&p, false), scalar.update_flow(&p, false));
            }
            saved.push((scalar, branch));

            // Jump forward, fill the hole, then overlap both intervals.
            // Resume at the original high end and issue more device folds.
            for i in 0..27 {
                let start = match i {
                    0 => end[0] + 32,
                    1 => end[0],
                    2 => end[0] + 16,
                    _ => end[0] + (i - 1) * 32,
                };
                let p = segment(before + i64::from(i), start, 32);
                assert_eq!(
                    compact.update_flow(&p, true),
                    reference.update_flow(&p, true)
                );
                if i == 2 {
                    saved.push((reference.clone(), compact.clone()));
                }
            }
            let mut last = segment(before + 27, end[0] + 26 * 32, 32);
            match exit {
                Exit::Device => last.flags = RST_FLAG,
                Exit::Jumbo => last = segment(before + 27, last.sequence_number, 2048),
                Exit::Window => last.window_size = 0,
            }
            assert_eq!(
                compact.update_flow(&last, true),
                reference.update_flow(&last, true)
            );
            if !matches!(exit, Exit::Device) {
                let ts = last.timestamp_us + 1;
                compact.close_flow(ts, FlowExpireCause::ExporterShutdown);
                reference.close_flow(ts, FlowExpireCause::ExporterShutdown);
            }
            assert_eq!(
                matches!(&compact, CompactFlow::Active(live) if live.is_closed()),
                matches!(exit, Exit::Device)
                    || (cfg!(feature = "variable-biflow") && matches!(exit, Exit::Window))
            );
            saved.push((reference, compact));
        }
    }
    // Some old generations are read only after their IDs have been reused.
    for (a, b) in saved.into_iter().rev() {
        assert_equivalent(&a, &b);
        assert_equivalent(&a, &b.clone());
    }
}

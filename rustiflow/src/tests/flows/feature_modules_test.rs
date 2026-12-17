#[cfg(test)]
mod tests {
    use crate::flows::row::{CsvRow, Record};
    use common::ip_protocol;

    use crate::{
        flows::{
            features::{
                active_idle_stats::ActiveIdleStats,
                bulk_stats::BulkStats,
                iat_stats::IATStats,
                icmp_stats::IcmpStats,
                packet_stats::PacketLengthStats,
                payload_stats::PayloadLengthStats,
                retransmission_stats::RetransmissionStats,
                subflow_stats::SubflowStats,
                tcp_flag_stats::TcpFlagStats,
                tcp_quality_stats::TcpQualityStats,
                timing_stats::TimingStats,
                util::{FeatureStats, FlowFeature},
                window_size_stats::WindowSizeStats,
            },
            util::FlowExpireCause,
        },
        packet_features::{PacketFeatures, ACK_FLAG, FIN_FLAG, SYN_FLAG},
    };

    fn packet(timestamp_us: i64) -> PacketFeatures {
        PacketFeatures {
            timestamp_us,
            ..Default::default()
        }
    }

    #[test]
    fn tcp_flag_byte_drives_all_directional_counts_in_export_order() {
        let mut stats = TcpFlagStats::new();
        let mut p = packet(0);
        p.protocol = ip_protocol::TCP;
        // Make every bit distinguishable. CSV places CWR before ECE.
        for bit in 0..8 {
            p.flags = 1 << bit;
            for sample in 0..9 {
                stats.update(&p, sample <= bit, 0);
            }
        }
        assert_eq!(
            stats.dump(),
            "1,2,3,4,5,6,8,7,8,7,6,5,4,3,1,2,9,9,9,9,9,9,9,9,UAPRSF"
        );
    }

    #[test]
    fn late_packets_do_not_create_an_extra_idle_period() {
        let mut active = ActiveIdleStats::new(0);
        for timestamp in [0, 6_000_000, 1_000_000, 6_100_000] {
            active.update(&packet(timestamp), true, 0);
        }
        active.close(6_100_000, FlowExpireCause::ExporterShutdown);
        assert_eq!(
            (
                active.idle_stats.get_count(),
                active.idle_stats.get_total(),
                active.active_stats.get_total()
            ),
            (1, 6000.0, 100.0)
        );
    }

    #[test]
    fn retransmission_history_is_bounded_and_preserves_recent_gaps() {
        for forward in [true, false] {
            let mut stats = RetransmissionStats::new();
            let mut p = packet(0);
            p.protocol = 6;
            p.data_length = 100;
            for index in 0..40_000 {
                p.sequence_number = index * 200;
                stats.update(&p, forward, 0);
            }
            p.sequence_number = 0;
            stats.update(&p, forward, 0);
            assert_eq!(
                stats.fwd_retransmission_count + stats.bwd_retransmission_count,
                0
            );
            p.sequence_number = 39_999 * 200;
            stats.update(&p, forward, 0);
            assert_eq!(
                stats.fwd_retransmission_count + stats.bwd_retransmission_count,
                1
            );
            p.sequence_number += 100;
            stats.update(&p, forward, 0);
            assert_eq!(
                stats.fwd_retransmission_count + stats.bwd_retransmission_count,
                1
            );
        }
    }

    #[test]
    fn retransmission_ranges_cross_the_sequence_wrap() {
        for forward in [true, false] {
            let mut stats = RetransmissionStats::new();
            let mut p = packet(0);
            p.protocol = 6;
            p.sequence_number = u32::MAX - 49;
            p.data_length = 100;
            stats.update(&p, forward, 0);
            p.sequence_number = 0;
            p.data_length = 50;
            stats.update(&p, forward, 0);
            assert_eq!(
                stats.fwd_retransmission_count + stats.bwd_retransmission_count,
                1
            );
            p.sequence_number = 50;
            stats.update(&p, forward, 0);
            assert_eq!(
                stats.fwd_retransmission_count + stats.bwd_retransmission_count,
                1
            );
        }
    }

    #[test]
    fn late_packets_extend_ranges_without_rewinding_interarrival_clocks() {
        let mut stats = IATStats::new();
        stats.update(&packet(0), true, 0);
        assert_eq!(stats.timing.get_bwd_duration(), 0.0);
        for (timestamp, forward) in [
            (5_000, false),
            (-1_000, true),
            (3_000, false),
            (4_000, true),
            (8_000, false),
        ] {
            stats.update(&packet(timestamp), forward, 0);
        }
        assert_eq!(
            [
                stats.timing.first_timestamp_fwd_ms(),
                stats.timing.first_timestamp_bwd_ms(),
                stats.timing.last_timestamp_fwd_ms(),
                stats.timing.last_timestamp_bwd_ms(),
                stats.timing.get_fwd_duration(),
                stats.timing.get_bwd_duration(),
            ],
            [-1.0, 3.0, 4.0, 8.0, 5.0, 5.0]
        );
        assert_eq!(
            [&stats.iat, &stats.fwd_iat, &stats.bwd_iat].map(|s| (
                s.get_count(),
                s.get_min(),
                s.get_total()
            )),
            [(5, 0.0, 8.0), (2, 0.0, 4.0), (2, 0.0, 3.0)]
        );
    }

    #[test]
    fn out_of_order_timing_uses_timestamp_bounds_and_monotonic_intervals() {
        for forward in [true, false] {
            let mut timing = TimingStats::new();
            let mut iat = IATStats::new();
            let mut bulk = BulkStats::new();
            let mut active = ActiveIdleStats::new(500_000);
            for timestamp in [500_000, 900_000, 100_000, 1_000_000] {
                let mut p = packet(timestamp);
                p.length = 100;
                timing.update(&p, forward, 0);
                iat.update(&p, forward, 0);
                bulk.update(&p, forward, 0);
                active.update(&p, forward, 0);
            }
            let (first, last, duration, directional_iat) = if forward {
                (
                    timing.first_timestamp_fwd_ms(),
                    timing.last_timestamp_fwd_ms(),
                    timing.get_fwd_duration(),
                    &iat.fwd_iat,
                )
            } else {
                (
                    timing.first_timestamp_bwd_ms(),
                    timing.last_timestamp_bwd_ms(),
                    timing.get_bwd_duration(),
                    &iat.bwd_iat,
                )
            };
            assert_eq!((first, last, duration), (100.0, 1000.0, 900.0));
            assert_eq!(
                (iat.iat.get_count(), iat.iat.get_min(), iat.iat.get_total()),
                (3, 0.0, 500.0)
            );
            assert_eq!(directional_iat.get_total(), 500.0);
            bulk.close(1_000_000, FlowExpireCause::ExporterShutdown);
            let duration = if forward {
                &bulk.fwd_bulk_duration
            } else {
                &bulk.bwd_bulk_duration
            };
            assert_eq!(duration.get_total(), 900.0);
            active.close(1_000_000, FlowExpireCause::ExporterShutdown);
            assert_eq!(active.active_stats.get_total(), 500.0);
        }
    }

    #[test]
    fn uninterrupted_bulk_counts_more_than_four_gibibytes() {
        let mut bulk = BulkStats::new();
        let mut p = packet(0);
        p.length = u16::MAX;
        for _ in 0..65_538 {
            bulk.update(&p, true, 0);
        }
        bulk.close(0, FlowExpireCause::ExporterShutdown);
        assert_eq!(bulk.fwd_bulk_payload_size.get_total(), 65_538.0 * 65_535.0);
    }

    #[test]
    fn zero_length_packets_do_not_split_alternating_bulks() {
        let mut bulk = BulkStats::new();
        for (i, forward) in [true, false, true].into_iter().enumerate() {
            for j in 0..4 {
                let mut p = packet((4 * i + j) as i64);
                p.length = if forward { 100 } else { 200 };
                bulk.update(&p, forward, 0);
                bulk.update(&packet(p.timestamp_us), !forward, 0);
            }
        }
        bulk.close(12, FlowExpireCause::ExporterShutdown);
        assert_eq!(
            (
                bulk.fwd_bulk_packets.get_count(),
                bulk.bwd_bulk_packets.get_count(),
                bulk.fwd_bulk_payload_size.get_total(),
                bulk.bwd_bulk_payload_size.get_total(),
            ),
            (2, 1, 800.0, 800.0)
        );
    }

    #[test]
    fn bulk_rates_preserve_microseconds_and_use_seconds() {
        for forward in [true, false] {
            for (times, duration_ms, rate) in [
                ([0, 100_000, 200_000, 500_000], 500.0, 800.0),
                ([1_001, 1_002, 1_003, 1_006], 0.005, 80_000_000.0),
                ([1_001; 4], 0.0, 0.0),
            ] {
                let mut bulk = BulkStats::new();
                for timestamp in times {
                    let mut packet = packet(timestamp);
                    packet.length = 100;
                    bulk.update(&packet, forward, timestamp);
                }
                bulk.close(times[3], FlowExpireCause::ExporterShutdown);
                let (duration, actual_rate) = if forward {
                    (&bulk.fwd_bulk_duration, bulk.fwd_bulk_rate())
                } else {
                    (&bulk.bwd_bulk_duration, bulk.bwd_bulk_rate())
                };
                assert_eq!(
                    (duration.get_count(), duration.get_total()),
                    (1, duration_ms)
                );
                assert!(
                    (actual_rate - rate).abs() <= rate * 1e-12,
                    "{actual_rate} != {rate}"
                );
                let mut csv = String::new();
                bulk.write_fields(&mut CsvRow::new(&mut csv));
                assert_eq!(csv.trim_start_matches(','), bulk.dump());
                assert!(bulk
                    .dump()
                    .split(',')
                    .all(|value| value.parse::<f64>().unwrap().is_finite()));
            }
        }
    }

    #[test]
    fn bulk_idle_boundary_and_accumulation() {
        for forward in [true, false] {
            for gap in [999_999, 1_000_000, 1_000_001] {
                let mut bulk = BulkStats::new();
                for timestamp in [1, 2, 3, 4, 4 + gap, 5 + gap, 6 + gap, 7 + gap] {
                    let mut packet = packet(timestamp);
                    packet.length = 100;
                    bulk.update(&packet, forward, timestamp);
                }
                // A direction switch finalizes the previous direction.
                let mut other = packet(8 + gap);
                other.length = 100;
                bulk.update(&other, !forward, other.timestamp_us);
                bulk.close(other.timestamp_us, FlowExpireCause::ExporterShutdown);
                let (duration, rate) = if forward {
                    (&bulk.fwd_bulk_duration, bulk.fwd_bulk_rate())
                } else {
                    (&bulk.bwd_bulk_duration, bulk.bwd_bulk_rate())
                };
                let expected = if gap > 1_000_000 {
                    (2, 0.006)
                } else {
                    (1, (gap + 6) as f64 / 1000.0)
                };
                assert_eq!((duration.get_count(), duration.get_total()), expected);
                assert!((rate - 800_000.0 / expected.1).abs() < 1e-6);
            }
        }
        let mut empty = BulkStats::new();
        empty.close(0, FlowExpireCause::ExporterShutdown);
        assert_eq!((empty.fwd_bulk_rate(), empty.bwd_bulk_rate()), (0.0, 0.0));
    }

    fn population_std(values: &[f64]) -> f64 {
        let mean = values.iter().sum::<f64>() / values.len() as f64;
        let variance = values
            .iter()
            .map(|value| (value - mean).powi(2))
            .sum::<f64>()
            / values.len() as f64;
        variance.sqrt()
    }

    #[test]
    fn integer_extrema_preserve_exported_statistics() {
        let mut compact = FeatureStats::for_u16();
        let mut reference = FeatureStats::new();
        for sample in [None, Some(u16::MAX), Some(123), Some(0), Some(1), Some(123)] {
            if let Some(value) = sample {
                compact.add_value(value);
                reference.add_value(f64::from(value));
            }
            let mut actual = String::new();
            let mut expected = String::new();
            compact.write_fields(&mut CsvRow::new(&mut actual));
            reference.write_fields(&mut CsvRow::new(&mut expected));
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn feature_stats_match_population_statistics_and_are_order_invariant() {
        let values = [100.0, 50.0, 0.0, 75.0, 200.0, 125.0];

        let mut forward = FeatureStats::new();
        for value in values {
            forward.add_value(value);
        }

        let mut reverse = FeatureStats::new();
        for value in values.into_iter().rev() {
            reverse.add_value(value);
        }

        let expected_total = values.iter().sum::<f64>();
        let expected_mean = expected_total / values.len() as f64;
        let expected_std = population_std(&values);

        for stats in [&forward, &reverse] {
            assert_eq!(stats.get_count(), values.len() as i64);
            assert!((stats.get_total() - expected_total).abs() < f64::EPSILON);
            assert!((stats.get_mean() - expected_mean).abs() < f64::EPSILON);
            assert!((stats.get_std() - expected_std).abs() < f64::EPSILON);
            assert_eq!(stats.get_min(), 0.0);
            assert_eq!(stats.get_max(), 200.0);
        }
    }

    #[test]
    fn packet_length_stats_merge_directional_variance_correctly() {
        let mut stats = PacketLengthStats::new();

        let mut fwd_first = packet(1_000_000);
        fwd_first.length = 60;
        stats.update(&fwd_first, true, fwd_first.timestamp_us);

        let mut bwd_first = packet(1_000_500);
        bwd_first.length = 30;
        stats.update(&bwd_first, false, fwd_first.timestamp_us);

        let mut fwd_second = packet(1_001_000);
        fwd_second.length = 90;
        stats.update(&fwd_second, true, bwd_first.timestamp_us);

        let mut bwd_second = packet(1_001_500);
        bwd_second.length = 150;
        stats.update(&bwd_second, false, fwd_second.timestamp_us);

        let expected = [60.0, 30.0, 90.0, 150.0];
        assert!((stats.flow_mean() - 82.5).abs() < f64::EPSILON);
        assert!((stats.flow_std() - population_std(&expected)).abs() < f64::EPSILON);
    }

    #[test]
    fn icmp_stats_keep_first_type_code_and_track_behavior_counts() {
        let mut stats = IcmpStats::new();

        let mut first = packet(1_000_000);
        first.protocol = ip_protocol::ICMP;
        first.icmp_type = Some(8);
        first.icmp_code = Some(0);
        stats.update(&first, true, first.timestamp_us);

        let mut second = packet(2_000_000);
        second.protocol = ip_protocol::ICMP;
        second.icmp_type = Some(3);
        second.icmp_code = Some(1);
        stats.update(&second, false, first.timestamp_us);

        let mut third = packet(3_000_000);
        third.protocol = ip_protocol::ICMPV6;
        third.icmp_type = Some(129);
        third.icmp_code = Some(0);
        stats.update(&third, true, second.timestamp_us);

        let mut fourth = packet(4_000_000);
        fourth.protocol = ip_protocol::ICMPV6;
        fourth.icmp_type = Some(1);
        fourth.icmp_code = Some(4);
        stats.update(&fourth, false, third.timestamp_us);

        assert_eq!(stats.get_type(), 8);
        assert_eq!(stats.get_code(), 0);
        assert_eq!(stats.echo_request_count, 1);
        assert_eq!(stats.echo_reply_count, 1);
        assert_eq!(stats.error_count, 2);
        assert_eq!(stats.destination_unreachable_count, 2);
        assert_eq!(stats.dump(), "8,0,1,1,2,2");
    }

    #[test]
    fn retransmission_stats_only_track_tcp_overlap_by_direction() {
        let mut stats = RetransmissionStats::new();

        let mut pure_ack = packet(1_000_000);
        pure_ack.protocol = ip_protocol::TCP;
        pure_ack.flags = ACK_FLAG;
        pure_ack.sequence_number = 11;
        stats.update(&pure_ack, true, pure_ack.timestamp_us);
        stats.update(&pure_ack, true, pure_ack.timestamp_us);

        let mut udp = packet(1_250_000);
        udp.protocol = ip_protocol::UDP;
        udp.sequence_number = 0;
        stats.update(&udp, true, pure_ack.timestamp_us);
        stats.update(&udp, true, pure_ack.timestamp_us);

        let mut icmp = packet(1_500_000);
        icmp.protocol = ip_protocol::ICMP;
        icmp.sequence_number = 22;
        stats.update(&icmp, true, pure_ack.timestamp_us);
        stats.update(&icmp, true, pure_ack.timestamp_us);

        let mut fwd = packet(2_000_000);
        fwd.protocol = ip_protocol::TCP;
        fwd.sequence_number = 100;
        fwd.data_length = 100;
        stats.update(&fwd, true, pure_ack.timestamp_us);

        let mut partial_fwd = packet(2_100_000);
        partial_fwd.protocol = ip_protocol::TCP;
        partial_fwd.sequence_number = 150;
        partial_fwd.data_length = 100;
        stats.update(&partial_fwd, true, fwd.timestamp_us);

        let mut bwd = packet(2_500_000);
        bwd.protocol = ip_protocol::TCP;
        bwd.flags = SYN_FLAG;
        bwd.sequence_number = 200;
        stats.update(&bwd, false, fwd.timestamp_us);

        let mut duplicate_syn = packet(2_600_000);
        duplicate_syn.protocol = ip_protocol::TCP;
        duplicate_syn.flags = SYN_FLAG;
        duplicate_syn.sequence_number = 200;
        stats.update(&duplicate_syn, false, bwd.timestamp_us);

        assert_eq!(stats.fwd_retransmission_count, 1);
        assert_eq!(stats.bwd_retransmission_count, 1);
        assert_eq!(stats.dump(), "2,1,1");
    }

    #[test]
    fn retransmission_stats_treat_fin_sequence_space_as_retransmittable() {
        let mut stats = RetransmissionStats::new();

        let mut fin = packet(1_000_000);
        fin.protocol = ip_protocol::TCP;
        fin.flags = FIN_FLAG | ACK_FLAG;
        fin.sequence_number = 500;
        stats.update(&fin, true, fin.timestamp_us);

        let mut duplicate_fin = packet(1_100_000);
        duplicate_fin.protocol = ip_protocol::TCP;
        duplicate_fin.flags = FIN_FLAG | ACK_FLAG;
        duplicate_fin.sequence_number = 500;
        stats.update(&duplicate_fin, true, fin.timestamp_us);

        assert_eq!(stats.fwd_retransmission_count, 1);
        assert_eq!(stats.bwd_retransmission_count, 0);
    }

    #[test]
    fn retransmission_stats_count_syn_and_fin_with_data_across_wrap() {
        let mut stats = RetransmissionStats::new();
        for (flags, sequence_number, data_length, retransmissions) in [
            (SYN_FLAG, u32::MAX - 1, 1, 0),
            (ACK_FLAG, 0, 2, 0),
            (FIN_FLAG | ACK_FLAG, 2, 2, 0),
            (ACK_FLAG, 4, 0, 0),
            (ACK_FLAG, 4, 1, 1),
            (ACK_FLAG, u32::MAX, 1, 2),
            (ACK_FLAG, 5, 1, 2),
        ] {
            let segment = PacketFeatures {
                protocol: ip_protocol::TCP,
                flags,
                sequence_number,
                data_length,
                ..Default::default()
            };
            stats.update(&segment, true, 0);
            assert_eq!(
                stats.fwd_retransmission_count, retransmissions,
                "sequence {sequence_number}, length {data_length}, flags {flags}"
            );
        }
    }

    #[test]
    fn retransmission_stats_ignore_adjacent_tcp_segments_but_count_later_overlap() {
        let mut stats = RetransmissionStats::new();

        let mut first = packet(1_000_000);
        first.protocol = ip_protocol::TCP;
        first.sequence_number = 100;
        first.data_length = 100;
        stats.update(&first, true, first.timestamp_us);

        let mut adjacent = packet(1_050_000);
        adjacent.protocol = ip_protocol::TCP;
        adjacent.sequence_number = 200;
        adjacent.data_length = 100;
        stats.update(&adjacent, true, first.timestamp_us);

        let mut overlap = packet(1_100_000);
        overlap.protocol = ip_protocol::TCP;
        overlap.sequence_number = 150;
        overlap.data_length = 100;
        stats.update(&overlap, true, adjacent.timestamp_us);

        assert_eq!(stats.fwd_retransmission_count, 1);
        assert_eq!(stats.bwd_retransmission_count, 0);
        assert_eq!(stats.dump(), "1,1,0");
    }

    #[test]
    fn window_size_stats_capture_initial_sizes_for_each_direction() {
        let mut stats = WindowSizeStats::new();

        let mut fwd_first = packet(1_000_000);
        fwd_first.window_size = 1_024;
        stats.update(&fwd_first, true, fwd_first.timestamp_us);

        let mut bwd_first = packet(1_100_000);
        bwd_first.window_size = 2_048;
        stats.update(&bwd_first, false, fwd_first.timestamp_us);

        let mut fwd_second = packet(1_200_000);
        fwd_second.window_size = 4_096;
        stats.update(&fwd_second, true, bwd_first.timestamp_us);

        let mut bwd_second = packet(1_300_000);
        bwd_second.window_size = 8_192;
        stats.update(&bwd_second, false, fwd_second.timestamp_us);

        let row = stats.dump();
        let fields: Vec<_> = row.split(',').collect();
        assert_eq!(&fields[..2], ["1024", "2048"]);
        assert_eq!(
            &fields[7..],
            ["5120", "2560", "1536", "4096", "1024", "10240", "5120", "3072", "8192", "2048"]
        );
    }

    #[test]
    fn a_zero_initial_window_remains_zero_after_the_window_reopens() {
        let mut stats = WindowSizeStats::new();
        let mut p = packet(1_000_000);
        stats.update(&p, true, p.timestamp_us);
        p.window_size = 100;
        stats.update(&p, true, p.timestamp_us);
        assert_eq!(
            stats.dump(),
            "0,0,100,50,50,100,0,100,50,50,100,0,0,0,0,0,0"
        );
    }

    #[test]
    fn payload_stats_count_non_zero_payload_packets_per_direction() {
        let mut stats = PayloadLengthStats::new();

        let mut fwd_zero = packet(1_000_000);
        fwd_zero.data_length = 0;
        stats.update(&fwd_zero, true, fwd_zero.timestamp_us);

        let mut fwd_payload = packet(1_100_000);
        fwd_payload.data_length = 37;
        stats.update(&fwd_payload, true, fwd_zero.timestamp_us);

        let mut bwd_zero = packet(1_200_000);
        bwd_zero.data_length = 0;
        stats.update(&bwd_zero, false, fwd_payload.timestamp_us);

        let mut bwd_payload = packet(1_300_000);
        bwd_payload.data_length = 19;
        stats.update(&bwd_payload, false, bwd_zero.timestamp_us);

        assert_eq!(stats.fwd_non_zero_payload_packets, 1);
        assert_eq!(stats.bwd_non_zero_payload_packets, 1);
        assert_eq!(stats.payload_len.get_count(), 4);
    }

    #[test]
    fn tcp_quality_stats_count_duplicate_acks_and_zero_window_events() {
        let mut stats = TcpQualityStats::new();

        let mut first_ack = packet(1_000_000);
        first_ack.protocol = ip_protocol::TCP;
        first_ack.flags = ACK_FLAG;
        first_ack.sequence_number_ack = 500;
        first_ack.window_size = 4096;
        stats.update(&first_ack, true, first_ack.timestamp_us);

        let mut duplicate_ack = packet(1_000_500);
        duplicate_ack.protocol = ip_protocol::TCP;
        duplicate_ack.flags = ACK_FLAG;
        duplicate_ack.sequence_number_ack = 500;
        duplicate_ack.window_size = 4096;
        stats.update(&duplicate_ack, true, first_ack.timestamp_us);

        let mut changed_window = packet(1_001_000);
        changed_window.protocol = ip_protocol::TCP;
        changed_window.flags = ACK_FLAG;
        changed_window.sequence_number_ack = 500;
        changed_window.window_size = 2048;
        stats.update(&changed_window, true, duplicate_ack.timestamp_us);

        let mut zero_window = packet(1_001_500);
        zero_window.protocol = ip_protocol::TCP;
        zero_window.flags = ACK_FLAG;
        zero_window.sequence_number_ack = 800;
        zero_window.window_size = 0;
        stats.update(&zero_window, false, changed_window.timestamp_us);

        let mut zero_window_repeat = packet(1_002_000);
        zero_window_repeat.protocol = ip_protocol::TCP;
        zero_window_repeat.flags = ACK_FLAG;
        zero_window_repeat.sequence_number_ack = 800;
        zero_window_repeat.window_size = 0;
        stats.update(&zero_window_repeat, false, zero_window.timestamp_us);

        let mut tcp_payload = packet(1_002_500);
        tcp_payload.protocol = ip_protocol::TCP;
        tcp_payload.flags = ACK_FLAG;
        tcp_payload.sequence_number_ack = 500;
        tcp_payload.data_length = 32;
        tcp_payload.window_size = 4096;
        stats.update(&tcp_payload, true, zero_window_repeat.timestamp_us);

        let mut udp = packet(1_003_000);
        udp.protocol = ip_protocol::UDP;
        udp.window_size = 0;
        stats.update(&udp, false, tcp_payload.timestamp_us);

        assert_eq!(stats.fwd_duplicate_ack_count, 1);
        assert_eq!(stats.bwd_duplicate_ack_count, 1);
        assert_eq!(stats.fwd_zero_window_count, 0);
        assert_eq!(stats.bwd_zero_window_count, 2);
        assert_eq!(stats.dump(), "2,1,1,2,0,2");
    }

    #[test]
    fn subflow_stats_count_initial_subflow_and_increment_only_on_gaps_greater_than_one_second() {
        let mut stats = SubflowStats::new();

        let first_ts = 1_000_000;
        let second_ts = 2_000_000;
        let third_ts = 3_000_001;

        let first = packet(first_ts);
        stats.update(&first, true, first_ts);

        let second = packet(second_ts);
        stats.update(&second, false, first_ts);

        let third = packet(third_ts);
        stats.update(&third, true, second_ts);

        assert_eq!(stats.subflow_count, 2);
    }

    #[test]
    fn active_idle_stats_record_active_and_idle_periods_on_gap_and_close() {
        let mut stats = ActiveIdleStats::new(0);

        let first = packet(1_000_000);
        stats.update(&first, true, 0);

        let second = packet(7_000_000);
        stats.update(&second, false, first.timestamp_us);

        stats.close(10_000_000, FlowExpireCause::IdleTimeout);

        assert_eq!(stats.active_stats.get_total(), 1_000.0);
        assert_eq!(stats.active_stats.get_count(), 1);
        assert_eq!(stats.idle_stats.get_total(), 6_000.0);
        assert_eq!(stats.idle_stats.get_count(), 1);
    }

    #[test]
    fn active_idle_stats_preserve_gap_precision_and_exact_threshold_behavior() {
        let first = packet(1_000_000);
        let mut stats = ActiveIdleStats::new(first.timestamp_us);
        stats.update(&first, true, 0);

        let exact_threshold = packet(6_000_000);
        stats.update(&exact_threshold, false, first.timestamp_us);

        let over_threshold = packet(11_000_500);
        stats.update(&over_threshold, true, exact_threshold.timestamp_us);

        assert_eq!(stats.active_stats.get_count(), 1);
        assert!((stats.active_stats.get_total() - 5_000.0).abs() < f64::EPSILON);
        assert_eq!(stats.idle_stats.get_count(), 1);
        assert!((stats.idle_stats.get_total() - 5_000.5).abs() < f64::EPSILON);
    }

    #[test]
    fn iat_stats_preserve_sub_millisecond_precision() {
        let mut stats = IATStats::new();

        let first = packet(1_000_000);
        stats.update(&first, true, first.timestamp_us);

        let second = packet(1_000_500);
        stats.update(&second, true, first.timestamp_us);

        let third = packet(1_001_250);
        stats.update(&third, false, second.timestamp_us);

        assert_eq!(stats.fwd_iat.get_count(), 1);
        assert!((stats.fwd_iat.get_mean() - 0.5).abs() < f64::EPSILON);
        assert_eq!(stats.iat.get_count(), 2);
        assert!((stats.iat.get_total() - 1.25).abs() < f64::EPSILON);
    }

    #[test]
    fn timing_stats_preserve_sub_millisecond_precision() {
        let mut stats = TimingStats::new();

        let first = packet(1_000_000);
        stats.update(&first, true, first.timestamp_us);

        let second = packet(1_000_750);
        stats.update(&second, true, first.timestamp_us);

        let third = packet(1_001_250);
        stats.update(&third, false, second.timestamp_us);

        let fourth = packet(1_002_125);
        stats.update(&fourth, false, third.timestamp_us);

        assert!((stats.first_timestamp_fwd_ms() - 1_000.0).abs() < f64::EPSILON);
        assert!((stats.last_timestamp_fwd_ms() - 1_000.75).abs() < f64::EPSILON);
        assert!((stats.get_fwd_duration() - 0.75).abs() < f64::EPSILON);
        assert!((stats.get_bwd_duration() - 0.875).abs() < f64::EPSILON);
    }

    #[test]
    fn push_csv_f64_matches_display_formatting() {
        let mut values = vec![
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.5,
            -2.5,
            146.1,
            1_700_000_000_003.306,
            9_007_199_254_740_991.0,
            9_007_199_254_740_992.0,
            -9_007_199_254_740_992.0,
            1e21,
            1e-7,
            f64::MAX,
            f64::MIN,
            f64::MIN_POSITIVE,
            f64::EPSILON,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
        ];
        // Deterministic xorshift sweep over integral and fractional magnitudes.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..10_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let integral = (state >> 11) as f64;
            values.push(integral);
            values.push(-integral / 3.0);
            values.push(f64::from_bits(state));
        }

        for value in values {
            let mut output = String::new();
            let mut row = CsvRow::new(&mut output);
            row.field(value);
            row.field(value);
            assert_eq!(
                output,
                format!("{value},{value}"),
                "bits {:#x}",
                value.to_bits()
            );
        }
    }

    #[test]
    fn push_csv_int_matches_display_formatting() {
        let values = [
            0,
            1,
            -1,
            9,
            10,
            -10,
            99,
            100,
            65_535,
            i64::MAX,
            i64::MIN,
            i64::MIN + 1,
        ];
        for value in values {
            let mut output = String::new();
            let mut row = CsvRow::new(&mut output);
            row.field(value);
            row.field(value);
            assert_eq!(output, format!("{value},{value}"));
        }
    }
}

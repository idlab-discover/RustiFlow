use crate::flows::row::Record;
use std::{collections::VecDeque, ops::Range};

use common::ip_protocol;

use crate::{
    flows::util::FlowExpireCause,
    packet_features::{PacketFeatures, ACK_FLAG, FIN_FLAG, SYN_FLAG},
};

use super::util::FlowFeature;

const MAX_SEQUENCE_RANGES: usize = 1024;

#[derive(Clone)]
pub struct RetransmissionStats {
    pub fwd_retransmission_count: i64,
    pub bwd_retransmission_count: i64,
    fwd_history: SequenceHistory,
    bwd_history: SequenceHistory,
}

#[derive(Clone, Default)]
struct SequenceHistory {
    // Disjoint, non-adjacent half-open ranges in unwrapped sequence space.
    // The highest range is inline and serves as the unwrap reference.
    // An empty latest range means this direction has seen no sequence space.
    latest: Range<i64>,
    earlier: Option<Box<EarlierRanges>>,
}

// Keep the in-order flow small. Only gaps and late data need this
// sorted history, which never holds more than 1023 disjoint ranges.
#[derive(Clone, Default)]
struct EarlierRanges {
    ranges: VecDeque<Range<i64>>,
}

impl EarlierRanges {
    fn append(&mut self, range: Range<i64>) {
        if self.ranges.len() == MAX_SEQUENCE_RANGES - 1 {
            self.ranges.pop_front();
        }
        self.ranges.push_back(range);
    }

    fn merge(&mut self, mut start: i64, mut end: i64, latest: &mut Range<i64>) -> bool {
        let ranges = &mut self.ranges;
        // Late packets often touch the latest few gaps. Limit the backward
        // scan and use binary search for more distant sequence numbers.
        let mut first = ranges.len();
        let limit = first.saturating_sub(8);
        while first > limit && ranges[first - 1].end >= start {
            first -= 1;
        }
        if first == limit && first != 0 {
            first = ranges.partition_point(|range| range.end < start);
        }

        // Adjoining ranges merge, but only shared bytes count as a repeat.
        let mut overlaps = end > latest.start;
        let mut last = first;
        while last < ranges.len() && ranges[last].start <= end {
            let range = &ranges[last];
            overlaps |= range.start < end && range.end > start;
            start = start.min(range.start);
            end = end.max(range.end);
            last += 1;
        }
        if end >= latest.start {
            ranges.truncate(first);
            *latest = start..latest.end.max(end);
        } else if last != first {
            ranges[first] = start..end;
            ranges.drain(first + 1..last);
        } else if ranges.len() < MAX_SEQUENCE_RANGES - 1 {
            ranges.insert(first, start..end);
        } else if first > 0 {
            // Evict the lowest range first. At position zero the new
            // range itself would be evicted, so leave a full deque alone.
            ranges.pop_front();
            ranges.insert(first - 1, start..end);
        }
        overlaps
    }
}

impl SequenceHistory {
    /// Each contiguous segment that crosses 2^32 is committed individually,
    /// so the pending suffix ends in the same epoch as its starting point.
    #[cfg(feature = "sparse-biflow")]
    fn extend_to(&mut self, end: u32) {
        if !self.latest.is_empty() {
            let suffix = end
                .checked_sub(self.latest.end as u32)
                .expect("pending sequence suffix cannot span a wrap");
            self.latest.end += i64::from(suffix);
        }
    }

    fn observe(&mut self, sequence: u32, length: u32) -> bool {
        if length == 0 {
            return false;
        }
        let length = i64::from(length);
        if sequence == self.latest.end as u32 {
            self.latest.end += length;
            return false;
        }
        if self.latest.is_empty() {
            let start = i64::from(sequence);
            self.latest = start..start + length;
            return false;
        }
        self.observe_nonadjacent(sequence, length)
    }

    // Keep the range searches and merging out of the in-order path.
    #[inline(never)]
    fn observe_nonadjacent(&mut self, sequence: u32, length: i64) -> bool {
        // Choose the nearest sequence epoch. As with TCP serial comparisons,
        // a jump of half the sequence space or more is ambiguous.
        let reference = self.latest.end;
        let start = reference + i64::from(sequence.wrapping_sub(reference as u32) as i32);
        let end = start + length;
        if start > self.latest.end {
            let previous = std::mem::replace(&mut self.latest, start..end);
            self.earlier.get_or_insert_default().append(previous);
            return false;
        }
        if start >= self.latest.start {
            self.latest.end = self.latest.end.max(end);
            return true;
        }

        self.earlier
            .get_or_insert_default()
            .merge(start, end, &mut self.latest)
    }
}

/// Counts packets overlapping retained TCP data or SYN/FIN sequence space.
/// Each direction retains at most 1024 merged ranges, evicting the lowest
/// sequence ranges first. Retransmissions into evicted history may be missed.
impl RetransmissionStats {
    #[cfg(feature = "compact-biflow")]
    pub(in crate::flows) fn continuous([fwd, bwd]: [Range<i64>; 2]) -> Self {
        let mut stats = Self::new();
        stats.fwd_history.latest = fwd;
        stats.bwd_history.latest = bwd;
        stats
    }

    /// Commit adjacent bytes before the ordinary history handles a gap,
    /// repeat, late fill, wrap, or a direction's first observed segment.
    #[cfg(feature = "sparse-biflow")]
    pub(in crate::flows) fn observe_after_suffix(
        &mut self,
        packet: &PacketFeatures,
        fwd: bool,
        end: u32,
    ) -> u32 {
        let (history, count) = if fwd {
            (&mut self.fwd_history, &mut self.fwd_retransmission_count)
        } else {
            (&mut self.bwd_history, &mut self.bwd_retransmission_count)
        };
        history.extend_to(end);
        Self::update_direction(history, count, packet);
        // A retransmit or late fill must not regress the high end.
        history.latest.end as u32
    }

    #[cfg(feature = "sparse-biflow")]
    pub(in crate::flows) fn snapshot_through(&self, end: [u32; 2]) -> Self {
        let mut copy = self.clone();
        copy.fwd_history.extend_to(end[0]);
        copy.bwd_history.extend_to(end[1]);
        copy
    }

    pub fn new() -> Self {
        Self {
            fwd_retransmission_count: 0,
            bwd_retransmission_count: 0,
            fwd_history: SequenceHistory::default(),
            bwd_history: SequenceHistory::default(),
        }
    }

    pub(in crate::flows) fn sequence_len(packet: &PacketFeatures) -> u32 {
        u32::from(packet.data_length)
            + u32::from(packet.has_flag(SYN_FLAG))
            + u32::from(packet.has_flag(FIN_FLAG))
    }

    fn update_direction(history: &mut SequenceHistory, count: &mut i64, packet: &PacketFeatures) {
        let length = Self::sequence_len(packet);
        if history.observe(packet.sequence_number, length) {
            *count += 1;
        }
    }
}

impl FlowFeature for RetransmissionStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        if packet.protocol != ip_protocol::TCP {
            // Retransmission stats are TCP-only.
            return;
        }

        // Exclude pure ACKs (only ACK flag set, no data length).
        if packet.flags == ACK_FLAG && packet.data_length == 0 {
            return;
        }

        if is_forward {
            Self::update_direction(
                &mut self.fwd_history,
                &mut self.fwd_retransmission_count,
                packet,
            );
        } else {
            Self::update_direction(
                &mut self.bwd_history,
                &mut self.bwd_retransmission_count,
                packet,
            );
        }
    }

    fn close(&mut self, _last_timestamp_us: i64, _cause: FlowExpireCause) {
        // No active state to close
    }

    fn write_fields(&self, output: &mut impl Record) {
        output.field(self.fwd_retransmission_count + self.bwd_retransmission_count);
        output.field(self.fwd_retransmission_count);
        output.field(self.bwd_retransmission_count);
    }

    fn headers() -> String {
        "flow_retransmission_count,fwd_retransmission_count,bwd_retransmission_count".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::{SequenceHistory, MAX_SEQUENCE_RANGES};

    impl SequenceHistory {
        fn earlier_len(&self) -> usize {
            self.earlier
                .as_ref()
                .map_or(0, |history| history.ranges.len())
        }
    }

    #[test]
    fn range_tracking_matches_byte_coverage_across_wrap() {
        let mut history = SequenceHistory::default();
        let mut seen = [false; 520];
        let mut seed = 17_u32;
        for _ in 0..2000 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let offset = (seed % 500) as usize;
            let length = ((seed >> 16) % 20 + 1) as usize;
            let bytes = &mut seen[offset..offset + length];
            let expected = bytes.iter().any(|seen| *seen);
            let sequence = (u32::MAX - 200).wrapping_add(offset as u32);
            assert_eq!(history.observe(sequence, length as u32), expected);
            bytes.fill(true);
        }
    }

    #[test]
    fn reused_sequence_numbers_in_a_later_epoch_are_new_data() {
        let mut history = SequenceHistory::default();
        for epoch in 0..3 {
            for quarter in 0..4 {
                let sequence = quarter * (1 << 30);
                assert!(!history.observe(sequence, 100), "epoch {epoch}");
                assert!(history.observe(sequence, 100));
            }
        }
    }

    #[test]
    fn out_of_order_segments_fill_and_overlap_ranges_across_wrap() {
        let mut history = SequenceHistory::default();
        for (sequence, length, overlaps) in [
            (u32::MAX - 7, 4, false),
            (0, 4, false),
            (4, 4, false),
            (u32::MAX - 3, 4, false),
            (u32::MAX - 19, 2, false),
            (u32::MAX - 18, 1, true),
            (u32::MAX - 18, 22, true),
            (8, 1, false),
            (2, 12, true),
            (14, 1, false),
        ] {
            assert_eq!(history.observe(sequence, length), overlaps, "{sequence}");
        }
        assert_eq!(history.earlier_len(), 0);
    }

    #[test]
    fn sparse_sequence_history_stays_bounded_and_merges_adjacent_ranges() {
        let mut history = SequenceHistory::default();
        for index in 0..40_000 {
            assert!(!history.observe(index * 200, 100));
            assert!(history.earlier_len() < MAX_SEQUENCE_RANGES);
        }
        assert_eq!(history.earlier_len() + 1, MAX_SEQUENCE_RANGES);
        assert!(!history.observe(0, 100));
        assert!(!history.observe(0, 100));
        assert!(!history.observe(39_998 * 200 + 100, 100));
        assert_eq!(history.earlier_len() + 1, MAX_SEQUENCE_RANGES - 1);
        assert!(history.observe(39_998 * 200 + 50, 200));
        assert_eq!(history.earlier_len() + 1, MAX_SEQUENCE_RANGES - 1);
    }

    #[test]
    fn late_segments_match_retained_coverage_after_wrap_and_eviction() {
        let mut history = SequenceHistory::default();
        let mut expected = Vec::<std::ops::Range<i64>>::new();
        let mut seed = 97_u32;
        let base = i64::from(u32::MAX) - 41_000;
        for i in 0..6_000_i64 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let back = if i < 3000 || i % 2 == 0 {
                0
            } else {
                i64::from(seed % 45_000)
            };
            let start = base + 16 * i - back;
            let length = 1 + (seed >> 16) % 12;
            let end = start + i64::from(length);
            let overlaps = expected.iter().any(|r| r.start < end && r.end > start);
            assert_eq!(history.observe(start as u32, length), overlaps, "step {i}");

            let first = expected.partition_point(|r| r.end < start);
            let last = expected.partition_point(|r| r.start <= end);
            let merged = expected
                .drain(first..last)
                .fold(start..end, |a, b| a.start.min(b.start)..a.end.max(b.end));
            expected.insert(first, merged);
            if expected.len() > MAX_SEQUENCE_RANGES {
                expected.remove(0);
            }
            assert_eq!(history.earlier_len() + 1, expected.len());
        }
        let mut actual = Vec::from(history.earlier.unwrap().ranges);
        actual.push(history.latest);
        assert_eq!(actual, expected);
    }
}

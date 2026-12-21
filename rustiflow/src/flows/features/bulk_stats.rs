use crate::flows::row::Record;
use crate::{flows::util::FlowExpireCause, packet_features::PacketFeatures};

use super::util::{safe_per_second_rate, FeatureStats, FlowFeature};

const MIN_BULK_PACKETS: i64 = 4;
pub(in crate::flows) const BULK_IDLE_US: i64 = 1_000_000;

#[derive(Clone)]
pub(in crate::flows) struct BulkState {
    forward: bool,
    // Timestamps retain integer microseconds from PacketFeatures.
    start_time: i64,
    last_time: i64,
    packet_count: i64,
    size: u64,
}

impl BulkState {
    #[cfg(feature = "gpu-fold")]
    pub(super) fn from_gpu(
        forward: bool,
        start_time: i64,
        last_time: i64,
        count: u32,
        size: u64,
    ) -> Self {
        Self {
            forward,
            start_time,
            last_time,
            packet_count: i64::from(count),
            size,
        }
    }

    /// Return the previous bulk only if changing direction or timing out
    /// closed a run long enough to contribute to the distributions.
    pub(in crate::flows) fn observe(
        current: &mut Option<BulkState>,
        packet: &PacketFeatures,
        is_forward: bool,
    ) -> Option<Self> {
        if packet.length == 0 {
            return None;
        }

        if let Some(bulk) = current {
            if bulk.forward == is_forward
                && packet.timestamp_us.saturating_sub(bulk.last_time) <= BULK_IDLE_US
            {
                bulk.update(packet.length, packet.timestamp_us);
                return None;
            }
        }

        let next = Self::new(packet.timestamp_us, packet.length, is_forward);
        current
            .replace(next)
            .filter(|bulk| bulk.packet_count >= MIN_BULK_PACKETS)
    }

    fn new(start_time: i64, packet_len: u16, forward: bool) -> Self {
        Self {
            forward,
            start_time,
            last_time: start_time,
            packet_count: 1,
            size: u64::from(packet_len),
        }
    }

    fn update(&mut self, packet_len: u16, timestamp: i64) {
        self.packet_count += 1;
        self.size += u64::from(packet_len);
        self.start_time = self.start_time.min(timestamp);
        self.last_time = self.last_time.max(timestamp);
    }
}

#[repr(C)]
#[derive(Clone)]
pub struct BulkStats {
    // A direction change ends the previous bulk, so at most one is open.
    pub(in crate::flows) current: Option<BulkState>,

    pub fwd_bulk_payload_size: FeatureStats,
    pub fwd_bulk_packets: FeatureStats,
    /// Exported duration statistics are fractional milliseconds.
    pub fwd_bulk_duration: FeatureStats,

    pub bwd_bulk_payload_size: FeatureStats,
    pub bwd_bulk_packets: FeatureStats,
    /// Exported duration statistics are fractional milliseconds.
    pub bwd_bulk_duration: FeatureStats,
}

impl BulkStats {
    pub fn new() -> Self {
        BulkStats {
            fwd_bulk_payload_size: FeatureStats::new(),
            fwd_bulk_packets: FeatureStats::new(),
            fwd_bulk_duration: FeatureStats::new(),
            current: None,

            bwd_bulk_payload_size: FeatureStats::new(),
            bwd_bulk_packets: FeatureStats::new(),
            bwd_bulk_duration: FeatureStats::new(),
        }
    }

    /// Restore a single open forward bulk before its first boundary.
    #[cfg(all(feature = "compact-flow", not(feature = "compact-biflow")))]
    pub(in crate::flows) fn start_forward(
        &mut self,
        start_time: i64,
        last_time: i64,
        packet_count: i64,
        size: u64,
    ) {
        self.current = Some(BulkState {
            forward: true,
            start_time,
            last_time,
            packet_count,
            size,
        });
    }

    /// Get the rate of bulk packet bytes in the forward direction per second.
    /// Zero total duration returns zero as an undefined-rate fallback. A positive
    /// bulk count with zero duration distinguishes this case from no bulk.
    pub fn fwd_bulk_rate(&self) -> f64 {
        safe_per_second_rate(
            self.fwd_bulk_payload_size.get_total(),
            self.fwd_bulk_duration.get_total() * 1_000.0,
        )
    }

    /// Get the rate of bulk bytes in the backward direction per second.
    pub fn bwd_bulk_rate(&self) -> f64 {
        safe_per_second_rate(
            self.bwd_bulk_payload_size.get_total(),
            self.bwd_bulk_duration.get_total() * 1_000.0,
        )
    }

    /// Finalize a BulkState (if it meets the minimum packet threshold),
    /// adding its stats to the appropriate FeatureStats.
    pub(in crate::flows) fn finalize_bulk(&mut self, bulk: BulkState) {
        if bulk.packet_count >= MIN_BULK_PACKETS {
            let duration_ms = (bulk.last_time - bulk.start_time) as f64 / 1_000.0;

            if bulk.forward {
                self.fwd_bulk_packets.add_value(bulk.packet_count as f64);
                self.fwd_bulk_payload_size.add_value(bulk.size as f64);
                self.fwd_bulk_duration.add_value(duration_ms);
            } else {
                self.bwd_bulk_packets.add_value(bulk.packet_count as f64);
                self.bwd_bulk_payload_size.add_value(bulk.size as f64);
                self.bwd_bulk_duration.add_value(duration_ms);
            }
        }
    }
}

impl FlowFeature for BulkStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp: i64) {
        if let Some(previous) = BulkState::observe(&mut self.current, packet, is_forward) {
            self.finalize_bulk(previous);
        }
    }

    fn close(&mut self, _last_timestamp: i64, _cause: FlowExpireCause) {
        if let Some(bulk) = self.current.take() {
            self.finalize_bulk(bulk);
        }
    }

    fn write_fields(&self, output: &mut impl Record) {
        output.field(self.fwd_bulk_rate());
        output.field(self.bwd_bulk_rate());
        output.field(self.fwd_bulk_packets.get_count());
        output.field(self.bwd_bulk_packets.get_count());
        self.fwd_bulk_packets.write_fields(output);
        self.bwd_bulk_packets.write_fields(output);
        self.fwd_bulk_payload_size.write_fields(output);
        self.bwd_bulk_payload_size.write_fields(output);
        self.fwd_bulk_duration.write_fields(output);
        self.bwd_bulk_duration.write_fields(output);
    }

    fn headers() -> String {
        format!(
            "{},{},{},{},{},{},{},{},{},{}",
            "fwd_bulk_rate_s",
            "bwd_bulk_rate_s",
            "fwd_bulk_count",
            "bwd_bulk_count",
            FeatureStats::dump_headers("fwd_bulk_packets"),
            FeatureStats::dump_headers("bwd_bulk_packets"),
            FeatureStats::dump_headers("fwd_bulk_bytes"),
            FeatureStats::dump_headers("bwd_bulk_bytes"),
            FeatureStats::dump_headers("fwd_bulk_duration"),
            FeatureStats::dump_headers("bwd_bulk_duration"),
        )
    }
}

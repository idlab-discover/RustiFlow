use std::net::IpAddr;

use crate::packet_features::PacketFeatures;

use super::{
    features::connection_history::{Connection, ConnectionCounts},
    util::FlowExpireCause,
};

/// Emit typed fields in header order.
pub trait Flow: Send + Sync + 'static + Clone {
    const CAPTURE_TCP_PAYLOAD: bool = false;
    const USES_CONNECTION_HISTORY: bool = false;

    fn connection(&self) -> Option<Connection> {
        None
    }

    fn set_connection_counts(&mut self, _counts: ConnectionCounts) {}

    /// A missing label defers forward five-tuple formatting until export.
    fn new(
        flow_key: impl Into<Option<String>>,
        ipv4_source: IpAddr,
        port_source: u16,
        ipv4_destination: IpAddr,
        port_destination: u16,
        protocol: u8,
        timestamp_us: i64,
    ) -> Self;

    /// When `BasicFlow` terminates, include the packet and finalize features
    /// before returning true for immediate export.
    fn update_flow(&mut self, packet: &PacketFeatures, fwd: bool) -> bool;

    /// Finalize a timeout, shutdown, or cumulative snapshot (cause `None`).
    fn close_flow(&mut self, timestamp_us: i64, cause: FlowExpireCause);

    fn write_fields(&self, output: &mut impl super::row::Record);
    fn write_clean_fields(&self, output: &mut impl super::row::Record);

    #[cfg(test)]
    fn dump(&self) -> String {
        let mut row = String::new();
        self.write_fields(&mut super::row::CsvRow::new(&mut row));
        row
    }

    #[cfg(test)]
    fn dump_without_contamination(&self) -> String {
        let mut row = String::new();
        self.write_clean_fields(&mut super::row::CsvRow::new(&mut row));
        row
    }

    fn get_first_timestamp_us(&self) -> i64;

    /// Headers for `write_fields`.
    fn get_features() -> String;

    /// Headers for `write_clean_fields`, omitting raw identifiers.
    fn get_features_without_contamination() -> String;

    /// Expire after strictly exceeding whole-second thresholds.
    fn is_expired(
        &self,
        timestamp_us: i64,
        active_timeout: u64,
        idle_timeout: u64,
    ) -> (bool, FlowExpireCause);

    /// Earliest timeout, or `None` if unreachable. Late packets can advance
    /// the active deadline. Check `is_expired` for the cause.
    #[cfg(feature = "experiment-deadline-index")]
    fn expiration_deadline_us(&self, active_timeout: u64, idle_timeout: u64) -> Option<i64>;
}

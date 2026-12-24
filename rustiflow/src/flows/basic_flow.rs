use crate::{flow_key::FlowKey, flows::row::Record};
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use common::ip_protocol;

use crate::{
    flows::util::{
        classify_ip_scope, classify_path_locality, iana_port_mapping, IpScope, PathLocality,
    },
    packet_features::{PacketFeatures, ACK_FLAG, FIN_FLAG, RST_FLAG, SYN_FLAG},
};

use super::{flow::Flow, util::FlowExpireCause};

const MICROS_PER_SECOND: i64 = 1_000_000;

#[derive(Clone, PartialEq, Debug)]
pub(crate) enum FlowState {
    Established,
    FinSent,
    FinAcked,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum TcpCloseStyle {
    NotApplicable,
    None,
    HalfClose,
    BidirectionalFin,
    FourWayFin,
    SimultaneousFin,
    Reset,
}

impl TcpCloseStyle {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::None => "none",
            Self::HalfClose => "half_close",
            Self::BidirectionalFin => "bidirectional_fin",
            Self::FourWayFin => "four_way_fin",
            Self::SimultaneousFin => "simultaneous_fin",
            Self::Reset => "reset",
        }
    }
}

// Zero is a valid TCP serial.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Observation {
    HighestForward,
    HighestBackward,
    HandshakeAck,
    ExpectedHandshake,
    ExpectedForward,
    ExpectedBackward,
    FinForward,
    FinBackward,
}

use Observation::{
    ExpectedBackward, ExpectedForward, ExpectedHandshake, FinBackward, FinForward, HandshakeAck,
    HighestBackward, HighestForward,
};

#[derive(Clone, Copy, Default, PartialEq)]
enum SynPair {
    #[default]
    Unseen,
    Syn,
    SynAck,
    Matched,
}

#[derive(Clone, Default)]
struct TcpSerials {
    value: [u32; Observation::FinBackward as usize + 1],
    present: u8,
    syn_pair: SynPair,
    // A SYN allows any ACK in its interval. Before it arrives, retain only
    // observed SYN-ACK endpoints, never the gap between conflicting replies.
    syn_span: u16,
    syn_first: u32,
}

const _: () = assert!((Observation::FinBackward as u32) < u8::BITS);

impl TcpSerials {
    fn observe_syn(&mut self, packet: &PacketFeatures) {
        let first = packet.sequence_number.wrapping_add(1);
        let bytes = packet
            .data_length
            .saturating_add(packet.uncaptured_syn_bytes);
        let covers = |ack: u32| ack.wrapping_sub(first) <= u32::from(bytes);
        match self.syn_pair {
            SynPair::Matched => {}
            SynPair::Syn if self.syn_first == first => {
                self.syn_span = self.syn_span.max(bytes);
            }
            SynPair::SynAck
                if covers(self.syn_first)
                    || covers(self.syn_first.wrapping_add(u32::from(self.syn_span))) =>
            {
                self.syn_pair = SynPair::Matched;
            }
            SynPair::Unseen | SynPair::Syn | SynPair::SynAck => {
                self.syn_pair = SynPair::Syn;
                self.syn_first = first;
                self.syn_span = bytes;
            }
        }
    }

    fn observe_syn_ack(&mut self, packet: &PacketFeatures) {
        let ack = packet.sequence_number_ack;
        let expected = packet.sequence_number.wrapping_add(1);
        match self.syn_pair {
            SynPair::Matched => return,
            SynPair::Syn if ack.wrapping_sub(self.syn_first) > u32::from(self.syn_span) => return,
            SynPair::Syn => self.syn_pair = SynPair::Matched,
            SynPair::SynAck if self.get(ExpectedHandshake) == Some(expected) => {
                if ack == self.syn_first {
                    return;
                }
                let delta = ack.wrapping_sub(self.syn_first) as i32;
                // If one SYN could not cover both ACKs, retain the latest.
                self.syn_span = u16::try_from(delta.unsigned_abs()).unwrap_or(0);
                if delta < 0 || self.syn_span == 0 {
                    self.syn_first = ack;
                }
            }
            SynPair::Unseen | SynPair::SynAck => {
                self.syn_pair = SynPair::SynAck;
                self.syn_first = ack;
                self.syn_span = 0;
            }
        }
        self.set(ExpectedHandshake, expected);
    }

    fn get(&self, which: Observation) -> Option<u32> {
        (self.present & (1 << which as u8) != 0).then_some(self.value[which as usize])
    }

    fn set(&mut self, which: Observation, value: u32) {
        self.value[which as usize] = value;
        self.present |= 1 << which as u8;
    }

    fn keep_first(&mut self, which: Observation, value: u32) {
        if self.get(which).is_none() {
            self.set(which, value);
        }
    }
}

#[repr(C)]
#[derive(Clone)]
pub struct BasicFlow {
    pub first_timestamp_us: i64,
    pub last_timestamp_us: i64,
    pub protocol: u8,
    pub flow_expire_cause: FlowExpireCause,
    pub(crate) state_fwd: FlowState,
    pub(crate) state_bwd: FlowState,
    pub tcp_handshake_completed: bool,
    pub tcp_reset_before_handshake: bool,
    pub tcp_reset_after_handshake: bool,
    pub tcp_close_style: TcpCloseStyle,
    acks: TcpSerials,

    #[cfg(all(feature = "deferred-biflow", not(feature = "dense-biflow")))]
    identity: Box<FlowIdentity>,
    #[cfg(any(not(feature = "deferred-biflow"), feature = "dense-biflow"))]
    identity: FlowIdentity,
}

/// Original endpoint orientation for export.
#[repr(C)]
#[derive(Clone)]
pub struct FlowIdentity {
    flow_id: Option<Box<str>>,
    pub ip_destination: IpAddr,
    pub ip_source: IpAddr,
    pub port_destination: u16,
    pub port_source: u16,
}

impl std::ops::Deref for BasicFlow {
    type Target = FlowIdentity;
    fn deref(&self) -> &FlowIdentity {
        &self.identity
    }
}

impl std::ops::DerefMut for BasicFlow {
    fn deref_mut(&mut self) -> &mut FlowIdentity {
        &mut self.identity
    }
}

impl BasicFlow {
    pub fn flow_key(&self) -> FlowKey {
        FlowKey::new(
            self.ip_source,
            self.port_source,
            self.ip_destination,
            self.port_destination,
            self.protocol,
        )
    }

    pub(super) fn write_flow_id(&self, output: &mut impl Record) {
        if let Some(id) = self.flow_id.as_deref() {
            output.field(id);
        } else {
            output.field(&self.flow_key());
        }
    }

    fn is_tcp(&self) -> bool {
        self.protocol == ip_protocol::TCP
    }

    fn observe_tcp_handshake(&mut self, packet: &PacketFeatures, forward: bool) {
        if !self.is_tcp() || self.tcp_handshake_completed {
            return;
        }

        if forward && packet.has_flag(SYN_FLAG) && !packet.has_flag(ACK_FLAG) {
            self.acks.observe_syn(packet);
        }
        if !forward && packet.has_flag(SYN_FLAG) && packet.has_flag(ACK_FLAG) {
            self.acks.observe_syn_ack(packet);
        }
        if forward && packet.has_flag(ACK_FLAG) && !packet.has_flag(SYN_FLAG) {
            self.acks.set(HandshakeAck, packet.sequence_number_ack);
        }
        self.tcp_handshake_completed = self.acks.syn_pair == SynPair::Matched
            && acknowledges(
                self.acks.get(HandshakeAck),
                self.acks.get(ExpectedHandshake),
            );
    }

    fn update_tcp_close_style(&mut self, cause: FlowExpireCause) {
        let saw_fin_fwd = self.acks.get(ExpectedBackward).is_some();
        let saw_fin_bwd = self.acks.get(ExpectedForward).is_some();
        self.tcp_close_style = if !self.is_tcp() {
            TcpCloseStyle::NotApplicable
        } else if cause == FlowExpireCause::TcpReset {
            TcpCloseStyle::Reset
        } else if saw_fin_fwd && saw_fin_bwd {
            if self.state_fwd == FlowState::FinAcked && self.state_bwd == FlowState::FinAcked {
                if self.acks.get(FinForward).is_some()
                    && self.acks.get(FinBackward).is_some()
                    && !acknowledges(self.acks.get(FinForward), self.acks.get(ExpectedForward))
                    && !acknowledges(self.acks.get(FinBackward), self.acks.get(ExpectedBackward))
                {
                    TcpCloseStyle::SimultaneousFin
                } else {
                    TcpCloseStyle::FourWayFin
                }
            } else {
                TcpCloseStyle::BidirectionalFin
            }
        } else if saw_fin_fwd || saw_fin_bwd {
            TcpCloseStyle::HalfClose
        } else {
            TcpCloseStyle::None
        };
    }

    /// Both FINs, including payload, must be acknowledged.
    pub fn is_tcp_finished(&mut self, packet: &PacketFeatures, forward: bool) -> bool {
        if !self.is_tcp() {
            return false;
        }
        if packet.has_flag(ACK_FLAG) {
            let highest = if forward {
                HighestForward
            } else {
                HighestBackward
            };
            let previous = self.acks.get(highest);
            if previous.is_none() || acknowledges(Some(packet.sequence_number_ack), previous) {
                self.acks.set(highest, packet.sequence_number_ack);
            }
        }
        if packet.has_flag(FIN_FLAG) {
            let expected = packet
                .sequence_number
                .wrapping_add(u32::from(packet.data_length))
                .wrapping_add(1);
            if forward {
                self.acks.keep_first(ExpectedBackward, expected);
                if packet.has_flag(ACK_FLAG) {
                    self.acks.keep_first(FinForward, packet.sequence_number_ack);
                }
            } else {
                self.acks.keep_first(ExpectedForward, expected);
                if packet.has_flag(ACK_FLAG) {
                    self.acks
                        .keep_first(FinBackward, packet.sequence_number_ack);
                }
            }
        }
        // ACKs may precede FINs.
        if self.acks.get(ExpectedBackward).is_some() {
            self.state_fwd = if acknowledges(
                self.acks.get(HighestBackward),
                self.acks.get(ExpectedBackward),
            ) {
                FlowState::FinAcked
            } else {
                FlowState::FinSent
            };
        }
        if self.acks.get(ExpectedForward).is_some() {
            self.state_bwd = if acknowledges(
                self.acks.get(HighestForward),
                self.acks.get(ExpectedForward),
            ) {
                FlowState::FinAcked
            } else {
                FlowState::FinSent
            };
        }
        self.state_fwd == FlowState::FinAcked && self.state_bwd == FlowState::FinAcked
    }

    pub fn get_flow_duration_usec(&self) -> i64 {
        self.last_timestamp_us - self.first_timestamp_us
    }

    pub fn get_flow_duration_msec(&self) -> i64 {
        (self.last_timestamp_us - self.first_timestamp_us) / 1_000
    }

    pub fn get_last_timestamp(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_micros(self.last_timestamp_us).unwrap()
    }

    pub fn get_first_timestamp(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_micros(self.first_timestamp_us).unwrap()
    }

    pub fn get_ip_version(&self) -> u8 {
        match self.ip_source {
            IpAddr::V4(_) => 4,
            IpAddr::V6(_) => 6,
        }
    }

    pub fn get_source_ip_scope(&self) -> IpScope {
        classify_ip_scope(self.ip_source)
    }

    pub fn get_destination_ip_scope(&self) -> IpScope {
        classify_ip_scope(self.ip_destination)
    }

    pub fn get_path_locality(&self) -> PathLocality {
        classify_path_locality(self.ip_source, self.ip_destination)
    }
}

// Serial order is unambiguous only within half the sequence space.
fn acknowledges(ack: Option<u32>, expected: Option<u32>) -> bool {
    ack.zip(expected)
        .is_some_and(|(ack, expected)| (ack.wrapping_sub(expected) as i32) >= 0)
}

impl Flow for BasicFlow {
    fn new(
        flow_id: impl Into<Option<String>>,
        ip_source: IpAddr,
        port_source: u16,
        ip_destination: IpAddr,
        port_destination: u16,
        protocol: u8,
        first_timestamp_us: i64,
    ) -> Self {
        let identity = FlowIdentity {
            flow_id: flow_id.into().map(String::into_boxed_str),
            ip_destination,
            ip_source,
            port_destination,
            port_source,
        };
        #[cfg(all(feature = "deferred-biflow", not(feature = "dense-biflow")))]
        let identity = Box::new(identity);
        BasicFlow {
            identity,
            protocol,
            first_timestamp_us,
            last_timestamp_us: first_timestamp_us,
            flow_expire_cause: FlowExpireCause::None,
            state_fwd: FlowState::Established,
            state_bwd: FlowState::Established,
            tcp_handshake_completed: false,
            tcp_reset_before_handshake: false,
            tcp_reset_after_handshake: false,
            tcp_close_style: TcpCloseStyle::None,
            acks: TcpSerials::default(),
        }
    }

    fn update_flow(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        self.first_timestamp_us = self.first_timestamp_us.min(packet.timestamp_us);
        self.last_timestamp_us = self.last_timestamp_us.max(packet.timestamp_us);

        if self.is_tcp() && packet.has_flag(RST_FLAG) {
            self.tcp_reset_before_handshake = !self.tcp_handshake_completed;
            self.tcp_reset_after_handshake = self.tcp_handshake_completed;
            self.close_flow(packet.timestamp_us, FlowExpireCause::TcpReset);
            return true;
        }

        self.observe_tcp_handshake(packet, fwd);
        if self.is_tcp_finished(packet, fwd) {
            self.close_flow(packet.timestamp_us, FlowExpireCause::TcpTermination);
            return true;
        }

        false
    }

    fn close_flow(&mut self, _timestamp_us: i64, cause: FlowExpireCause) {
        self.flow_expire_cause = cause;
        self.update_tcp_close_style(cause);
    }

    fn write_fields(&self, output: &mut impl Record) {
        self.write_flow_id(output);
        output.field(self.ip_source);
        output.field(self.port_source);
        output.field(self.ip_destination);
        output.field(self.port_destination);
        output.field(self.protocol);
        output.field(self.get_first_timestamp());
        output.field(self.get_last_timestamp());
        output.field(self.get_flow_duration_usec());
        output.field(self.flow_expire_cause.as_str());
    }

    fn get_features() -> String {
        "flow_id,source_ip,source_port,destination_ip,destination_port,protocol,\
            first_timestamp,last_timestamp,duration,flow_expire_cause"
            .to_string()
    }

    fn write_clean_fields(&self, output: &mut impl Record) {
        output.field(iana_port_mapping(self.port_source));
        output.field(iana_port_mapping(self.port_destination));
        output.field(self.protocol);
        output.field(self.get_flow_duration_usec());
        output.field(self.flow_expire_cause.as_str());
    }

    fn get_features_without_contamination() -> String {
        "src_port_iana,dst_port_iana,protocol,duration,flow_expire_cause".to_string()
    }

    fn get_first_timestamp_us(&self) -> i64 {
        self.first_timestamp_us
    }

    fn is_expired(
        &self,
        timestamp_us: i64,
        active_timeout: u64,
        idle_timeout: u64,
    ) -> (bool, FlowExpireCause) {
        self.expiry()
            .is_expired(timestamp_us, active_timeout, idle_timeout)
    }

    #[cfg(feature = "experiment-deadline-index")]
    fn expiration_deadline_us(&self, active_timeout: u64, idle_timeout: u64) -> Option<i64> {
        self.expiry()
            .expiration_deadline_us(active_timeout, idle_timeout)
    }
}

pub(in crate::flows) struct Expiry {
    pub(in crate::flows) first_timestamp_us: i64,
    pub(in crate::flows) last_timestamp_us: i64,
    pub(in crate::flows) flow_expire_cause: FlowExpireCause,
}

impl BasicFlow {
    pub(in crate::flows) fn expiry(&self) -> Expiry {
        Expiry {
            first_timestamp_us: self.first_timestamp_us,
            last_timestamp_us: self.last_timestamp_us,
            flow_expire_cause: self.flow_expire_cause,
        }
    }
}

impl Expiry {
    pub(in crate::flows) fn is_expired(
        &self,
        timestamp_us: i64,
        active_timeout: u64,
        idle_timeout: u64,
    ) -> (bool, FlowExpireCause) {
        if self.flow_expire_cause != FlowExpireCause::None {
            return (true, self.flow_expire_cause);
        }

        if (timestamp_us.saturating_sub(self.first_timestamp_us).max(0) / MICROS_PER_SECOND) as u64
            > active_timeout
        {
            return (true, FlowExpireCause::ActiveTimeout);
        }

        if (timestamp_us.saturating_sub(self.last_timestamp_us).max(0) / MICROS_PER_SECOND) as u64
            > idle_timeout
        {
            return (true, FlowExpireCause::IdleTimeout);
        }

        (false, FlowExpireCause::None)
    }

    #[cfg(feature = "experiment-deadline-index")]
    pub(in crate::flows) fn expiration_deadline_us(
        &self,
        active_timeout: u64,
        idle_timeout: u64,
    ) -> Option<i64> {
        // Strict whole-second expiry adds one. Overflow means unreachable.
        fn deadline(timestamp_us: i64, timeout: u64) -> Option<i64> {
            let delay_us = i64::try_from(timeout)
                .ok()?
                .checked_add(1)?
                .checked_mul(MICROS_PER_SECOND)?;
            timestamp_us.checked_add(delay_us)
        }

        match (
            deadline(self.first_timestamp_us, active_timeout),
            deadline(self.last_timestamp_us, idle_timeout),
        ) {
            (Some(active), Some(idle)) => Some(active.min(idle)),
            (only, None) | (None, only) => only,
        }
    }
}

#[cfg(feature = "dense-biflow")]
impl BasicFlow {
    /// Cache ACKs only when they cannot complete a handshake or teardown.
    pub(in crate::flows) fn cache_acks(&self, highest: &mut [u32; 2]) -> u8 {
        if self.acks.get(ExpectedBackward).is_some()
            || self.acks.get(ExpectedForward).is_some()
            || (!self.tcp_handshake_completed && self.acks.syn_pair == SynPair::Matched)
        {
            return 0;
        }
        let mut eligible = 0;
        for (d, which) in [HighestForward, HighestBackward].into_iter().enumerate() {
            if let Some(value) = self.acks.get(which) {
                highest[d] = value;
                eligible |= 1 << d;
            }
        }
        eligible
    }

    /// Regressing ACKs can change the last handshake ACK.
    pub(in crate::flows) fn advance_cached(ack: u32, previous: u32) -> bool {
        acknowledges(Some(ack), Some(previous))
    }

    pub(in crate::flows) fn restore_acks(&mut self, highest: [u32; 2], dirty: u8) {
        if dirty & 1 != 0 {
            self.acks.set(HighestForward, highest[0]);
            if !self.tcp_handshake_completed {
                self.acks.set(HandshakeAck, highest[0]);
            }
        }
        if dirty & 2 != 0 {
            self.acks.set(HighestBackward, highest[1]);
        }
    }
}

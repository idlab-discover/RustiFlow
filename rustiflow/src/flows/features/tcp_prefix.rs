//! An in-order TCP prefix needs one continuous sequence interval per
//! direction. Defer allocation of flag and quality statistics until a
//! control segment arrives. BasicFlow always owns handshakes and teardown.
use crate::packet_features::{PacketFeatures, ACK_FLAG};

use super::{
    payload_stats::PayloadLengthStats, retransmission_stats::RetransmissionStats,
    tcp_flag_stats::TcpFlagStats, tcp_quality_stats::TcpQualityStats, util::FlowFeature,
    window_size_stats::WindowSizeStats,
};

#[derive(Clone)]
struct Controls {
    flags: TcpFlagStats,
    quality: TcpQualityStats,
    with_extra_flags: [u32; 2],
}

impl Controls {
    fn new() -> Self {
        Self {
            flags: TcpFlagStats::new(),
            quality: TcpQualityStats::new(),
            with_extra_flags: [0; 2],
        }
    }
}

#[derive(Clone, Default)]
pub(in crate::flows) struct TcpPrefix {
    end: [u32; 2],
    valid: [bool; 2],
    window: u16,
    pending_ack: [bool; 2],
    controls: Option<Box<Controls>>,
}

impl TcpPrefix {
    /// Return false without changing the prefix if the window varies,
    /// closes, or this packet requires a gap or retransmission history.
    pub(in crate::flows) fn observe(
        &mut self,
        packet: &PacketFeatures,
        fwd: bool,
        previous: i64,
    ) -> bool {
        if packet.window_size == 0 || (self.window != 0 && self.window != packet.window_size) {
            return false;
        }
        let d = usize::from(!fwd);
        let len = RetransmissionStats::sequence_len(packet);
        if len != 0 {
            if self.valid[d] && self.end[d] != packet.sequence_number {
                return false;
            }
            self.end[d] = packet.sequence_number.wrapping_add(len);
            self.valid[d] = true;
        }
        self.window = packet.window_size;
        // A data-bearing ACK clears a pending duplicate ACK candidate.
        // Subsequent data ACKs cannot change the quality counters here.
        if packet.flags != ACK_FLAG || packet.data_length == 0 || self.pending_ack[d] {
            let controls = self
                .controls
                .get_or_insert_with(|| Box::new(Controls::new()));
            if packet.flags != ACK_FLAG {
                controls.with_extra_flags[d] += 1;
                controls.flags.update(packet, fwd, previous);
            }
            controls.quality.update(packet, fwd, previous);
            self.pending_ack[d] = controls.quality.has_candidate(fwd);
        }
        true
    }

    /// Borrow the controls through projection. A dense flow can have more
    /// recent sequence ends without needing a copy of the boxed controls.
    pub(in crate::flows) fn snapshot(&self) -> TcpSnapshot<'_> {
        TcpSnapshot {
            end: self.end,
            window: self.window,
            controls: self.controls.as_deref(),
        }
    }
}

pub(in crate::flows) struct TcpSnapshot<'a> {
    end: [u32; 2],
    window: u16,
    controls: Option<&'a Controls>,
}

impl TcpSnapshot<'_> {
    #[cfg(feature = "dense-biflow")]
    pub(in crate::flows) fn with_ends(mut self, end: [u32; 2]) -> Self {
        self.end = end;
        self
    }

    pub(in crate::flows) fn restore(
        self,
        [fwd, bwd]: [u32; 2],
        lengths: &PayloadLengthStats,
        flags: &mut TcpFlagStats,
        quality: &mut TcpQualityStats,
        window: &mut WindowSizeStats,
        retransmission: &mut RetransmissionStats,
    ) {
        let [special_fwd, special_bwd] = if let Some(extra) = self.controls {
            *flags = extra.flags.clone();
            *quality = extra.quality.clone();
            extra.with_extra_flags
        } else {
            [0, 0]
        };
        flags.fwd_ack_flag_count += i64::from(fwd - special_fwd);
        flags.bwd_ack_flag_count += i64::from(bwd - special_bwd);
        *window = WindowSizeStats::constant(self.window, fwd.into(), bwd.into());
        // Each contiguous range starts at (end − length) modulo 2^32.
        // Payload sums are exact for u32 packet counts and u16 lengths.
        // Add SYN and FIN before unwrapping, even after multiple wraps.
        let bytes = [
            lengths.fwd_payload_len.get_total() as i64
                + flags.fwd_syn_flag_count
                + flags.fwd_fin_flag_count,
            lengths.bwd_payload_len.get_total() as i64
                + flags.bwd_syn_flag_count
                + flags.bwd_fin_flag_count,
        ];
        *retransmission = RetransmissionStats::continuous(std::array::from_fn(|d| {
            let first = i64::from(self.end[d].wrapping_sub(bytes[d] as u32));
            first..first + bytes[d]
        }));
    }
}

#[cfg(feature = "dense-biflow")]
impl TcpPrefix {
    /// A data ACK can clear a pending duplicate ACK candidate, so the
    /// first data segment after one must still update quality statistics.
    pub(in crate::flows) fn data_cache(&self) -> ([u32; 2], u16, u8) {
        let eligible = u8::from(self.valid[0] && !self.pending_ack[0])
            | (u8::from(self.valid[1] && !self.pending_ack[1]) << 1);
        (self.end, self.window, eligible)
    }

    pub(in crate::flows) fn restore_ends(&mut self, ends: [u32; 2]) {
        self.end = ends;
    }
}

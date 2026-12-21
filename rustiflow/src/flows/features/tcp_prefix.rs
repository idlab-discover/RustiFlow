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
    // The first and highest edges describe an exact interval until the
    // first gap, repeat or wrap. No measurement snapshot is needed.
    #[cfg(feature = "sparse-biflow")]
    first: [u32; 2],
    #[cfg(feature = "sparse-biflow")]
    history: Option<Box<RetransmissionStats>>,
}

impl TcpPrefix {
    /// Reject a changed or closed window, or a discontinuity that this
    /// build cannot represent, before updating any observations.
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
            #[cfg(not(feature = "sparse-biflow"))]
            let next = {
                if self.valid[d] && self.end[d] != packet.sequence_number {
                    return false;
                }
                packet.sequence_number.wrapping_add(len)
            };
            #[cfg(feature = "sparse-biflow")]
            let next = self.next_end(packet, d, len);
            self.end[d] = next;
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

    #[cfg(feature = "sparse-biflow")]
    fn next_end(&mut self, packet: &PacketFeatures, d: usize, length: u32) -> u32 {
        let (next, wraps) = packet.sequence_number.overflowing_add(length);
        if self.valid[d] && self.end[d] == packet.sequence_number && !wraps {
            return next;
        }
        if self.history.is_none() && !self.valid[d] && !wraps {
            self.first[d] = packet.sequence_number;
            return next;
        }
        // Seed both directions before consuming this segment. An unseen
        // direction still has the empty 0..0 range. Crossing 2^32 also
        // takes this path so the initial intervals never lose an epoch.
        let history = self.history.get_or_insert_with(|| {
            Box::new(RetransmissionStats::continuous(std::array::from_fn(|i| {
                i64::from(self.first[i])..i64::from(self.end[i])
            })))
        });
        history.observe_after_suffix(packet, d == 0, self.end[d])
    }

    /// Borrow the controls through projection. A dense flow can have more
    /// recent sequence ends without needing a copy of the boxed controls.
    pub(in crate::flows) fn snapshot(&self) -> TcpSnapshot<'_> {
        TcpSnapshot {
            end: self.end,
            window: self.window,
            controls: self.controls.as_deref(),
            #[cfg(feature = "sparse-biflow")]
            history: self.history.as_deref(),
        }
    }
}

pub(in crate::flows) struct TcpSnapshot<'a> {
    end: [u32; 2],
    window: u16,
    controls: Option<&'a Controls>,
    #[cfg(feature = "sparse-biflow")]
    history: Option<&'a RetransmissionStats>,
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
        #[cfg(feature = "sparse-biflow")]
        if let Some(history) = self.history {
            *retransmission = history.snapshot_through(self.end);
            return;
        }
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

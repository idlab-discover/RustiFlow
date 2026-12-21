//! An in-order TCP prefix needs one continuous sequence interval per
//! direction. Defer allocation of flag and quality statistics until a
//! control segment arrives. BasicFlow always owns handshakes and teardown.
use crate::packet_features::{PacketFeatures, ACK_FLAG};

use super::{
    payload_stats::PayloadLengthStats, retransmission_stats::RetransmissionStats,
    tcp_flag_stats::TcpFlagStats, tcp_quality_stats::TcpQualityStats, util::FlowFeature,
    window_size_stats::WindowSizeStats,
};

#[cfg(feature = "variable-biflow")]
use super::window_size_stats::VariableWindows;

// The CUDA ABI does not carry receive windows. Keep the existing eager
// updates in CUDA builds, including when a device is not active.
#[cfg(feature = "variable-biflow")]
pub(in crate::flows) const DEFER_WINDOWS: bool = cfg!(not(feature = "gpu-fold"));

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
    // Dense already owns both high ends in its live cache.
    #[cfg(not(feature = "dense-biflow"))]
    end: [u32; 2],
    #[cfg(feature = "variable-biflow")]
    windows: Option<Box<VariableWindows>>,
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
    /// Reject an unsupported window or sequence before accepting any observations.
    pub(in crate::flows) fn observe(
        &mut self,
        packet: &PacketFeatures,
        fwd: bool,
        previous: i64,
        #[cfg(feature = "dense-biflow")] end: &mut [u32; 2],
        #[cfg(feature = "variable-biflow")] prior_counts: impl FnOnce() -> [u32; 2],
    ) -> bool {
        #[cfg(not(feature = "variable-biflow"))]
        if packet.window_size == 0 || (self.window != 0 && self.window != packet.window_size) {
            return false;
        }
        let d = usize::from(!fwd);
        let len = RetransmissionStats::sequence_len(packet);
        #[cfg(not(feature = "dense-biflow"))]
        let end = &mut self.end;
        if len != 0 {
            #[cfg(not(feature = "sparse-biflow"))]
            let next = {
                if self.valid[d] && end[d] != packet.sequence_number {
                    return false;
                }
                packet.sequence_number.wrapping_add(len)
            };
            #[cfg(feature = "sparse-biflow")]
            let next = self.next_end(packet, d, len, *end);
            end[d] = next;
            self.valid[d] = true;
        }
        #[cfg(not(feature = "variable-biflow"))]
        {
            self.window = packet.window_size;
        }
        #[cfg(feature = "variable-biflow")]
        self.observe_window(packet.window_size, fwd, prior_counts);
        // A data-bearing ACK clears a pending duplicate ACK candidate.
        // Subsequent data ACKs cannot change the quality counters here.
        if packet.flags != ACK_FLAG
            || packet.data_length == 0
            || self.pending_ack[d]
            || packet.window_size == 0
        {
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

    #[cfg(feature = "variable-biflow")]
    fn observe_window(&mut self, value: u16, fwd: bool, prior_counts: impl FnOnce() -> [u32; 2]) {
        // Zero marks a varying stream after the first packet. Actual zero
        // windows always pass through quality tracking, even on data ACKs.
        if let Some(windows) = &mut self.windows {
            if !DEFER_WINDOWS {
                windows.observe(value, fwd);
            }
        } else if value == 0 || (self.window != 0 && value != self.window) {
            let mut windows = Box::new(VariableWindows::from_constant(self.window, prior_counts()));
            if !DEFER_WINDOWS {
                windows.observe(value, fwd);
            }
            self.windows = Some(windows);
            self.window = 0;
        } else {
            self.window = value;
        }
    }

    #[cfg(feature = "variable-biflow")]
    pub(in crate::flows) fn update_windows(&mut self, value: u16, fwd: bool) {
        self.windows
            .as_deref_mut()
            .expect("varying TCP window has its own measurements")
            .observe(value, fwd);
    }

    #[cfg(feature = "sparse-biflow")]
    fn next_end(&mut self, packet: &PacketFeatures, d: usize, length: u32, end: [u32; 2]) -> u32 {
        let (next, wraps) = packet.sequence_number.overflowing_add(length);
        if self.valid[d] && end[d] == packet.sequence_number && !wraps {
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
                i64::from(self.first[i])..i64::from(end[i])
            })))
        });
        history.observe_after_suffix(packet, d == 0, end[d])
    }

    /// Borrow the controls through projection. A dense flow can have more
    /// recent sequence ends without needing a copy of the boxed controls.
    pub(in crate::flows) fn snapshot(
        &self,
        #[cfg(feature = "dense-biflow")] end: [u32; 2],
    ) -> TcpSnapshot<'_> {
        #[cfg(not(feature = "dense-biflow"))]
        let end = self.end;
        TcpSnapshot {
            end,
            #[cfg(feature = "variable-biflow")]
            windows: self.windows.as_deref(),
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
    #[cfg(feature = "variable-biflow")]
    windows: Option<&'a VariableWindows>,
    #[cfg(feature = "sparse-biflow")]
    history: Option<&'a RetransmissionStats>,
}

impl TcpSnapshot<'_> {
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
        #[cfg(feature = "variable-biflow")]
        if let Some(windows) = self.windows {
            *window = windows.snapshot();
        }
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
    pub(in crate::flows) fn data_cache(&self) -> (u16, u8) {
        let eligible = u8::from(self.valid[0] && !self.pending_ack[0])
            | (u8::from(self.valid[1] && !self.pending_ack[1]) << 1);
        (self.window, eligible)
    }
}

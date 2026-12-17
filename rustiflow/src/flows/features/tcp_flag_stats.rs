use crate::flows::row::Record;
use crate::{
    flows::util::FlowExpireCause,
    packet_features::{
        PacketFeatures, ACK_FLAG, CWR_FLAG, ECE_FLAG, FIN_FLAG, PSH_FLAG, RST_FLAG, SYN_FLAG,
        URG_FLAG,
    },
};

use super::util::FlowFeature;

#[derive(Clone)]
pub struct TcpFlagStats {
    /// The number of flags in the forward direction.
    pub fwd_fin_flag_count: u32,
    pub fwd_syn_flag_count: u32,
    pub fwd_rst_flag_count: u32,
    pub fwd_psh_flag_count: u32,
    pub fwd_ack_flag_count: u32,
    pub fwd_urg_flag_count: u32,
    pub fwd_cwr_flag_count: u32,
    pub fwd_ece_flag_count: u32,
    /// The number of flags in the backward direction.
    pub bwd_fin_flag_count: u32,
    pub bwd_syn_flag_count: u32,
    pub bwd_rst_flag_count: u32,
    pub bwd_psh_flag_count: u32,
    pub bwd_ack_flag_count: u32,
    pub bwd_urg_flag_count: u32,
    pub bwd_cwr_flag_count: u32,
    pub bwd_ece_flag_count: u32,
}

impl TcpFlagStats {
    pub fn new() -> Self {
        TcpFlagStats {
            fwd_fin_flag_count: 0,
            fwd_syn_flag_count: 0,
            fwd_rst_flag_count: 0,
            fwd_psh_flag_count: 0,
            fwd_ack_flag_count: 0,
            fwd_urg_flag_count: 0,
            fwd_cwr_flag_count: 0,
            fwd_ece_flag_count: 0,
            bwd_fin_flag_count: 0,
            bwd_syn_flag_count: 0,
            bwd_rst_flag_count: 0,
            bwd_psh_flag_count: 0,
            bwd_ack_flag_count: 0,
            bwd_urg_flag_count: 0,
            bwd_cwr_flag_count: 0,
            bwd_ece_flag_count: 0,
        }
    }

    pub fn get_flags(&self) -> String {
        let mut flags = String::with_capacity(6);
        if self.fwd_urg_flag_count + self.bwd_urg_flag_count != 0 {
            flags.push('U');
        } else {
            flags.push('.');
        }
        if self.fwd_ack_flag_count + self.bwd_ack_flag_count != 0 {
            flags.push('A');
        } else {
            flags.push('.');
        }
        if self.fwd_psh_flag_count + self.bwd_psh_flag_count != 0 {
            flags.push('P');
        } else {
            flags.push('.');
        }
        if self.fwd_rst_flag_count + self.bwd_rst_flag_count != 0 {
            flags.push('R');
        } else {
            flags.push('.');
        }
        if self.fwd_syn_flag_count + self.bwd_syn_flag_count != 0 {
            flags.push('S');
        } else {
            flags.push('.');
        }
        if self.fwd_fin_flag_count + self.bwd_fin_flag_count != 0 {
            flags.push('F');
        } else {
            flags.push('.');
        }
        flags
    }
}

impl FlowFeature for TcpFlagStats {
    fn update(&mut self, packet: &PacketFeatures, is_forward: bool, _last_timestamp_us: i64) {
        if is_forward {
            self.fwd_fin_flag_count += u32::from(packet.has_flag(FIN_FLAG));
            self.fwd_syn_flag_count += u32::from(packet.has_flag(SYN_FLAG));
            self.fwd_rst_flag_count += u32::from(packet.has_flag(RST_FLAG));
            self.fwd_psh_flag_count += u32::from(packet.has_flag(PSH_FLAG));
            self.fwd_ack_flag_count += u32::from(packet.has_flag(ACK_FLAG));
            self.fwd_urg_flag_count += u32::from(packet.has_flag(URG_FLAG));
            self.fwd_cwr_flag_count += u32::from(packet.has_flag(CWR_FLAG));
            self.fwd_ece_flag_count += u32::from(packet.has_flag(ECE_FLAG));
        } else {
            self.bwd_fin_flag_count += u32::from(packet.has_flag(FIN_FLAG));
            self.bwd_syn_flag_count += u32::from(packet.has_flag(SYN_FLAG));
            self.bwd_rst_flag_count += u32::from(packet.has_flag(RST_FLAG));
            self.bwd_psh_flag_count += u32::from(packet.has_flag(PSH_FLAG));
            self.bwd_ack_flag_count += u32::from(packet.has_flag(ACK_FLAG));
            self.bwd_urg_flag_count += u32::from(packet.has_flag(URG_FLAG));
            self.bwd_cwr_flag_count += u32::from(packet.has_flag(CWR_FLAG));
            self.bwd_ece_flag_count += u32::from(packet.has_flag(ECE_FLAG));
        }
    }

    fn close(&mut self, _last_timestamp_us: i64, _cause: FlowExpireCause) {
        // No active state to close
    }

    fn write_fields(&self, output: &mut impl Record) {
        output.field(self.fwd_fin_flag_count);
        output.field(self.fwd_syn_flag_count);
        output.field(self.fwd_rst_flag_count);
        output.field(self.fwd_psh_flag_count);
        output.field(self.fwd_ack_flag_count);
        output.field(self.fwd_urg_flag_count);
        output.field(self.fwd_cwr_flag_count);
        output.field(self.fwd_ece_flag_count);
        output.field(self.bwd_fin_flag_count);
        output.field(self.bwd_syn_flag_count);
        output.field(self.bwd_rst_flag_count);
        output.field(self.bwd_psh_flag_count);
        output.field(self.bwd_ack_flag_count);
        output.field(self.bwd_urg_flag_count);
        output.field(self.bwd_cwr_flag_count);
        output.field(self.bwd_ece_flag_count);
        output.field(self.fwd_fin_flag_count + self.bwd_fin_flag_count);
        output.field(self.fwd_syn_flag_count + self.bwd_syn_flag_count);
        output.field(self.fwd_rst_flag_count + self.bwd_rst_flag_count);
        output.field(self.fwd_psh_flag_count + self.bwd_psh_flag_count);
        output.field(self.fwd_ack_flag_count + self.bwd_ack_flag_count);
        output.field(self.fwd_urg_flag_count + self.bwd_urg_flag_count);
        output.field(self.fwd_cwr_flag_count + self.bwd_cwr_flag_count);
        output.field(self.fwd_ece_flag_count + self.bwd_ece_flag_count);
        output.field(self.get_flags().as_str());
    }

    fn headers() -> String {
        [
            "fwd_fin_flag_count",
            "fwd_syn_flag_count",
            "fwd_rst_flag_count",
            "fwd_psh_flag_count",
            "fwd_ack_flag_count",
            "fwd_urg_flag_count",
            "fwd_cwr_flag_count",
            "fwd_ece_flag_count",
            "bwd_fin_flag_count",
            "bwd_syn_flag_count",
            "bwd_rst_flag_count",
            "bwd_psh_flag_count",
            "bwd_ack_flag_count",
            "bwd_urg_flag_count",
            "bwd_cwr_flag_count",
            "bwd_ece_flag_count",
            // Totals
            "total_fin_flag_count",
            "total_syn_flag_count",
            "total_rst_flag_count",
            "total_psh_flag_count",
            "total_ack_flag_count",
            "total_urg_flag_count",
            "total_cwr_flag_count",
            "total_ece_flag_count",
            // Flags as a string
            "flags",
        ]
        .join(",")
    }
}

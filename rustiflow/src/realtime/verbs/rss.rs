use std::net::IpAddr;

use anyhow::{bail, ensure, Context, Result};
use common::{
    ip_protocol,
    wire::{EthernetHeader, Ipv4Header, ETHER_TYPE_IPV4, ETHER_TYPE_IPV6},
};
use zerocopy::FromBytes;

use crate::packet_features::PacketFeatures;

// With receive.c's repeating key every 16-bit network word has the same
// Toeplitz contribution. Only the low bits select an indirection slot.
const LOW: [u16; 256] = {
    let mut table = [0; 256];
    let mut i = 1_usize;
    while i < 256 {
        table[i] = table[i & (i - 1)] ^ 0x6d5a_u16.rotate_right(i.trailing_zeros() + 1);
        i += 1;
    }
    table
};

fn hash(word: u16) -> u16 {
    let [high, low] = word.to_be_bytes();
    LOW[high as usize].swap_bytes() ^ LOW[low as usize]
}

fn fold(packet: &PacketFeatures) -> Result<u16> {
    match (packet.source_ip, packet.destination_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let addresses = a.to_bits() ^ b.to_bits();
            let ports = match packet.protocol {
                ip_protocol::UDP | ip_protocol::TCP => packet.source_port ^ packet.destination_port,
                ip_protocol::ICMP => 0,
                proto => bail!("unsupported IPv4 RSS protocol {proto}"),
            };
            Ok(addresses as u16 ^ (addresses >> 16) as u16 ^ ports)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let x = a.to_bits() ^ b.to_bits();
            let x = x as u64 ^ (x >> 64) as u64;
            let x = x as u32 ^ (x >> 32) as u32;
            Ok(x as u16 ^ (x >> 16) as u16)
        }
        _ => bail!("mixed IP versions in RSS tuple"),
    }
}

pub(super) struct Table {
    owners: Box<[u8]>,
}

impl Table {
    pub(super) fn new(queues: usize, slots: u32) -> Result<Self> {
        ensure!(
            (1..=32).contains(&queues)
                && slots.is_power_of_two()
                && slots <= 1024
                && slots as usize >= queues,
            "unsupported RSS layout with {queues} queues and {slots} slots"
        );
        let owners = (0..slots as usize).map(|i| (i % queues) as u8).collect();
        Ok(Self { owners })
    }

    fn owner(&self, packet: &PacketFeatures) -> Result<u32> {
        let slot = hash(fold(packet)?) as usize & (self.owners.len() - 1);
        Ok(u32::from(self.owners[slot]))
    }

    pub(super) fn decode(
        &self,
        queue: u32,
        bytes: &[u8],
        timestamp_us: i64,
    ) -> Result<Option<PacketFeatures>> {
        let (ethernet, payload) = EthernetHeader::ref_from_prefix(bytes)
            .ok()
            .context("missing Ethernet header")?;
        let decoded = match ethernet.ether_type.get() {
            ETHER_TYPE_IPV4 => {
                let (header, _) = Ipv4Header::ref_from_prefix(payload)
                    .ok()
                    .context("missing IPv4 header")?;
                ensure!(
                    header.fragment_offset() == 0 && !header.more_fragments(),
                    "cannot verify RSS ownership of fragmented IPv4"
                );
                PacketFeatures::from_ipv4_packet(payload, timestamp_us, false)
            }
            ETHER_TYPE_IPV6 => PacketFeatures::from_ipv6_packet(payload, timestamp_us, false),
            kind => bail!("RSS verification requires untagged IP, received EtherType {kind:#06x}"),
        };
        if let Some(packet) = &decoded {
            let expected = self.owner(packet)?;
            ensure!(
                queue == expected,
                "RSS ownership mismatch, received on queue {queue}, expected {expected}"
            );
        }
        Ok(decoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_bitwise_toeplitz_for_every_fold() {
        for word in 0..=u16::MAX {
            let mut key = 0x6d5a6d5a_u32;
            let mut expected = 0;
            for bit in (0..16).rev() {
                if word & (1 << bit) != 0 {
                    expected ^= key;
                }
                key = key.rotate_left(1);
            }
            assert_eq!(u32::from(hash(word)), expected & 0xffff);
        }
    }

    #[test]
    fn uses_actual_indirection_geometry_in_both_directions() {
        for (src, sport, dst, dport, proto, expected) in [
            ("198.18.117.6", 12380, "198.18.117.254", 9128, 17, [8, 0, 0]),
            ("198.18.117.1", 12345, "198.18.117.254", 9123, 6, [7, 13, 7]),
            ("192.0.2.17", 0, "203.0.113.99", 0, 1, [3, 3, 11]),
            (
                "2001:db8:117::1",
                12345,
                "2001:db8:117::254",
                9123,
                6,
                [11, 3, 13],
            ),
            (
                "::ffff:198.18.0.1",
                9,
                "::ffff:198.19.0.1",
                10000,
                17,
                [13, 5, 13],
            ),
        ] {
            for (a, ap, b, bp) in [(src, sport, dst, dport), (dst, dport, src, sport)] {
                let packet = PacketFeatures {
                    source_ip: a.parse().unwrap(),
                    source_port: ap,
                    destination_ip: b.parse().unwrap(),
                    destination_port: bp,
                    protocol: proto,
                    ..Default::default()
                };
                let actual = [(14, 1024), (14, 512), (16, 16)]
                    .map(|(q, s)| Table::new(q, s).unwrap().owner(&packet).unwrap());
                assert_eq!(actual, expected);
            }
        }
        for (q, s) in [(0, 1), (3, 3), (7, 4), (1, 2048), (33, 64)] {
            assert!(Table::new(q, s).is_err());
        }
    }

    #[test]
    fn checks_raw_scope_and_owner_before_delivering_updates() {
        let table = Table::new(14, 1024).unwrap();
        let mut frame = [0u8; 42];
        frame[12..15].copy_from_slice(&[8, 0, 0x45]);
        frame[17] = 28;
        frame[23] = 17;
        frame[26..34].copy_from_slice(&[198, 18, 117, 6, 198, 18, 117, 254]);
        frame[34..36].copy_from_slice(&12380_u16.to_be_bytes());
        frame[36..38].copy_from_slice(&9128_u16.to_be_bytes());
        frame[39] = 8;
        frame[20] = 0x40;
        assert_eq!(
            table.decode(8, &frame, 123).unwrap().unwrap().timestamp_us,
            123
        );
        assert!(table.decode(0, &frame, 123).is_err());
        let one = Table::new(1, 1).unwrap();
        for flags in [0x2000_u16, 1, 0x2001] {
            frame[20..22].copy_from_slice(&flags.to_be_bytes());
            assert!(one.decode(0, &frame, 123).is_err());
        }
        frame[20..22].fill(0);
        frame[12..14].copy_from_slice(&[0x81, 0]);
        assert!(one.decode(0, &frame, 123).is_err());
    }
}

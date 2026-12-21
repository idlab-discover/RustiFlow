//! Retain both full addresses and both family tags in 38 bytes.
//! Hashing and canonicalization use the original FlowKey unchanged.
use crate::flow_key::FlowKey;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(PartialEq)]
#[repr(C)]
pub(super) struct StoredKey {
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
    versions: u8,
    protocol: u8,
}

impl StoredKey {
    pub(super) fn store(key: FlowKey) -> Self {
        fn pack(ip: IpAddr) -> ([u8; 16], u8) {
            match ip {
                IpAddr::V4(v4) => {
                    let mut out = [0; 16];
                    out[..4].copy_from_slice(&v4.octets());
                    (out, 0)
                }
                IpAddr::V6(v6) => (v6.octets(), 1),
            }
        }
        let (source, src) = pack(key.source.ip);
        let (destination, dst) = pack(key.destination.ip);
        Self {
            source,
            destination,
            source_port: key.source.port,
            destination_port: key.destination.port,
            versions: src | dst << 1,
            protocol: key.protocol,
        }
    }

    pub(super) fn unpack(&self) -> FlowKey {
        fn decode(address: [u8; 16], v6: bool) -> IpAddr {
            if v6 {
                IpAddr::V6(Ipv6Addr::from(address))
            } else {
                IpAddr::V4(Ipv4Addr::new(
                    address[0], address[1], address[2], address[3],
                ))
            }
        }
        FlowKey::new(
            decode(self.source, self.versions & 1 != 0),
            self.source_port,
            decode(self.destination, self.versions & 2 != 0),
            self.destination_port,
            self.protocol,
        )
    }
}

impl PartialEq<FlowKey> for StoredKey {
    fn eq(&self, key: &FlowKey) -> bool {
        self == &Self::store(*key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(
        target_pointer_width = "64",
        not(feature = "experiment-deadline-index")
    ))]
    #[test]
    fn two_cache_lines_include_the_staged_key() {
        use crate::{flow_table::FlowEntry, flows::rusti_flow::compact::CompactFlow};
        use std::mem::{align_of, size_of};
        type Entry = FlowEntry<CompactFlow>;
        assert_eq!(
            (
                size_of::<StoredKey>(),
                size_of::<Entry>(),
                align_of::<Entry>()
            ),
            (38, 128, 64)
        );
    }

    #[test]
    fn both_family_bits_survive_equal_bytes() {
        let addresses = [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            IpAddr::V6(Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped()),
        ];
        let keys: Vec<_> = addresses
            .iter()
            .flat_map(|&src| addresses.map(|dst| FlowKey::new(src, 65535, dst, 0, 6)))
            .collect();
        for a in &keys {
            let dense = StoredKey::store(*a);
            assert_eq!(dense.unpack(), *a);
            for b in &keys {
                assert_eq!(dense == *b, a == b);
            }
        }
    }
}

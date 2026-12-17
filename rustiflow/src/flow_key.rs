use crate::packet_features::PacketFeatures;
use std::{fmt, hash::BuildHasher, net::IpAddr, num::NonZeroUsize};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct EndpointKey {
    pub ip: IpAddr,
    pub port: u16,
}

impl EndpointKey {
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FlowKey {
    pub source: EndpointKey,
    pub destination: EndpointKey,
    pub protocol: u8,
}

impl FlowKey {
    pub fn new(
        source_ip: IpAddr,
        source_port: u16,
        destination_ip: IpAddr,
        destination_port: u16,
        protocol: u8,
    ) -> Self {
        Self {
            source: EndpointKey::new(source_ip, source_port),
            destination: EndpointKey::new(destination_ip, destination_port),
            protocol,
        }
    }

    pub fn reverse(self) -> Self {
        Self {
            source: self.destination,
            destination: self.source,
            protocol: self.protocol,
        }
    }

    pub fn canonical(self) -> Self {
        self.canonicalize().0
    }

    /// Returns the canonical biflow key together with the orientation `self`
    /// had relative to it. A key whose endpoints are equal is canonical.
    #[inline]
    pub fn canonicalize(self) -> (Self, KeyOrientation) {
        if self.source <= self.destination {
            (self, KeyOrientation::Canonical)
        } else {
            (self.reverse(), KeyOrientation::Reversed)
        }
    }
}

/// Direction of a packet's 5-tuple relative to its canonical biflow key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyOrientation {
    Canonical,
    Reversed,
}

/// Write the common decimal IPv4 form directly into the row buffer.
/// Let std handle IPv6 compression and mapped addresses.
pub(crate) fn write_address(output: &mut impl fmt::Write, ip: IpAddr) -> fmt::Result {
    match ip {
        IpAddr::V4(addr) => {
            let [first, rest @ ..] = addr.octets();
            let mut digits = itoa::Buffer::new();
            output.write_str(digits.format(first))?;
            for octet in rest {
                output.write_char('.')?;
                output.write_str(digits.format(octet))?;
            }
            Ok(())
        }
        IpAddr::V6(addr) => write!(output, "{addr}"),
    }
}

impl FlowKey {
    pub(crate) fn write_to(&self, output: &mut impl fmt::Write) -> fmt::Result {
        let mut digits = itoa::Buffer::new();
        for endpoint in [self.source, self.destination] {
            write_address(output, endpoint.ip)?;
            output.write_char(':')?;
            output.write_str(digits.format(endpoint.port))?;
            output.write_char('-')?;
        }
        output.write_str(digits.format(self.protocol))
    }
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_to(f)
    }
}

/// Hash builder for flow-keyed state.
///
/// Every instance draws its own seed on top of a random per-process seed, so
/// remote traffic cannot precompute colliding keys, and independently built
/// instances (for example a shard selector and a shard's flow map) do not
/// correlate their bucket choices.
pub type FlowKeyHashBuilder = foldhash::quality::RandomState;

/// Assigns both directions of a flow to the same shard.
#[derive(Clone)]
pub struct ShardSelector {
    hash_builder: FlowKeyHashBuilder,
    shard_count: NonZeroUsize,
}

impl ShardSelector {
    pub fn new(shard_count: NonZeroUsize) -> Self {
        Self {
            hash_builder: FlowKeyHashBuilder::default(),
            shard_count,
        }
    }

    /// Canonicalize only the hash input. The table still checks full flow keys.
    #[inline(always)]
    pub fn shard_index(&self, packet: &PacketFeatures) -> usize {
        if self.shard_count.get() == 1 {
            return 0;
        }
        let hash = match (packet.source_ip, packet.destination_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                // Each endpoint fits in 48 bits. Sort with a single integer
                // comparison and use the spare high bits for the protocol.
                let a = (u64::from(src.to_bits()) << 16) | u64::from(packet.source_port);
                let b = (u64::from(dst.to_bits()) << 16) | u64::from(packet.destination_port);
                let first = a.min(b) | (u64::from(packet.protocol) << 48);
                self.hash_builder.hash_one((first, a.max(b)))
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let a = (src.to_bits(), packet.source_port);
                let b = (dst.to_bits(), packet.destination_port);
                let (first, second) = if a <= b { (a, b) } else { (b, a) };
                self.hash_builder
                    .hash_one((first.0, second.0, first.1, second.1, packet.protocol))
            }
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => self
                .hash_builder
                .hash_one(packet.flow_key_value().canonical()),
        };
        // Scale a uniform 64-bit hash into the shard range without division.
        ((u128::from(hash) * self.shard_count.get() as u128) >> 64) as usize
    }
}

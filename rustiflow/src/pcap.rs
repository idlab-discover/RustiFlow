use std::fs::File;
use std::num::{NonZeroU64, NonZeroUsize};

use crate::flow_key::ShardSelector;
use crate::output::FlowSink;
use crate::Flow;
use crate::{
    flow_table::{finish_shard_workers, FlowTable},
    packet_features::PacketFeatures,
};
use anyhow::{anyhow, bail, Context};
use chrono::{DateTime, Utc};
use common::wire::{
    EthernetHeader, LinuxCookedHeader, VlanTag, ETHER_TYPE_IPV4, ETHER_TYPE_IPV6, ETHER_TYPE_VLAN,
};
use log::{debug, error, warn};
use pcap_parser::traits::PcapReaderIterator;
use pcap_parser::{create_reader, Block, OptionCode, PcapBlockOwned, PcapError, PcapNGOption};
use tokio::{sync::mpsc, task::JoinSet};
use zerocopy::FromBytes;

#[cfg(all(
    feature = "io-uring-prefetch",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod prefetch;

pub async fn read_pcap_file<T>(
    path: &str,
    exporter: impl FlowSink<T>,
    num_threads: u8,
    active_timeout: u64,
    idle_timeout: u64,
    early_export: Option<NonZeroU64>,
    expiration_check_interval: u64,
) -> Result<(), anyhow::Error>
where
    T: Flow,
{
    let shard_count =
        NonZeroUsize::new(usize::from(num_threads)).context("thread count must be at least 1")?;

    debug!("Opening the pcap file: {:?} ...", path);

    let capture = CaptureReader::open(path)?;
    let (senders, workers) = spawn_shard_workers::<T>(
        num_threads,
        exporter,
        active_timeout,
        idle_timeout,
        early_export,
        expiration_check_interval,
    );
    let dispatcher = ShardDispatcher::new(shard_count, senders);
    let read = dispatch_packets(
        capture,
        dispatcher,
        T::CAPTURE_TCP_PAYLOAD,
        (expiration_check_interval * 1_000_000) as i64,
    )
    .await;
    // No dispatchers remain, even on a read error. Let every worker finalize
    // its valid prefix and check for a panic before accepting the export.
    let processed = finish_shard_workers(workers).await?;
    let decoded = read.with_context(|| format!("stopped reading {path}"))?;
    anyhow::ensure!(
        processed == decoded,
        "offline capture decoded {decoded} packets but flow shards processed {processed}",
    );
    debug!("Finished reading the pcap file: {path:?}");
    Ok(())
}

async fn dispatch_packets(
    mut capture: CaptureReader,
    mut dispatcher: ShardDispatcher,
    capture_tcp_payload: bool,
    check_interval_us: i64,
) -> anyhow::Result<u64> {
    // A corrupt record ends the read like end of file, but is reported once
    // the packets before it have been dispatched.
    let mut decoded = 0;
    let mut next_check_time_us = None;
    let mut last_timestamp_us = None;
    let result = 'read: loop {
        #[cfg(feature = "gpu-fold")]
        anyhow::ensure!(!crate::gpu::failed(), "GPU worker unavailable");
        let window = match capture.next_window() {
            Ok(Some(window)) => window,
            Ok(None) => break Ok(decoded),
            Err(error) => break Err(error),
        };
        for packet in window {
            let (timestamp_us, data) = match packet {
                Ok(packet) => (packet.timestamp_us, packet.data),
                Err(error) => break 'read Err(error),
            };
            last_timestamp_us = Some(timestamp_us);
            if next_check_time_us.is_none_or(|next_check| timestamp_us >= next_check) {
                dispatcher.expire(timestamp_us).await?;
                next_check_time_us = Some(timestamp_us.saturating_add(check_interval_us));
            }

            if let Some(features) = decode_frame(data, timestamp_us, capture_tcp_payload) {
                decoded += 1;
                if let Some(shard) = dispatcher.push(features) {
                    dispatcher.send_pending(shard).await?;
                }
            }
        }
    };
    if let Some(timestamp_us) = last_timestamp_us {
        dispatcher.expire(timestamp_us).await?;
        for sender in &dispatcher.senders {
            sender
                .send(ShardMessage::Finish(timestamp_us))
                .await
                .context("finishing offline shard")?;
        }
    }
    result
}

/// libpcap's `MAXIMUM_SNAPLEN`: no Ethernet or Linux cooked capture record
/// may be longer, and files that declare no snapshot length get this one.
const MAXIMUM_SNAPLEN: u32 = 262_144;
/// pcapng block type of the Packet Block that Enhanced Packet Blocks replaced.
const OBSOLETE_PACKET_BLOCK: u32 = 2;
/// Streaming read buffer. Each record must fit in it whole, so it is
/// comfortably larger than `MAXIMUM_SNAPLEN` plus a record header.
const READ_BUFFER_BYTES: usize = 1 << 20;

/// One captured frame, with the timestamp libpcap would have reported at its
/// default microsecond precision.
struct CapturedPacket<'a> {
    timestamp_us: i64,
    data: &'a [u8],
}

/// Streams the packets of a classic pcap or pcapng file through a fixed-size
/// buffer, with the semantics of libpcap's `pcap_next_ex`: timestamps are
/// truncated to microseconds and frames are cut to the snapshot length.
///
/// End of file and a truncated final record both end the stream; the latter
/// with a warning. A record that cannot be framed is an error.
struct CaptureReader {
    blocks: Box<dyn PcapReaderIterator + Send>,
    /// Complete bytes in the current window. Commit them before the next
    /// refill so a returned packet can borrow the underlying buffer.
    cursor: usize,
    format: CaptureFormat,
}

enum CaptureFormat {
    Pcap {
        modified: bool,
        nanosecond: bool,
        big_endian: bool,
        snaplen: u32,
    },
    PcapNg {
        /// Byte order of the current section.
        big_endian: bool,
        /// Interfaces of the current section, indexed by interface ID.
        interfaces: Vec<PcapNgInterface>,
        /// Snapshot length of the first interface in the file, which is what
        /// libpcap applies to every packet.
        snaplen: Option<u32>,
    },
}

struct PcapNgInterface {
    /// Timestamp units per second, from `if_tsresol`.
    units_per_second: u64,
    /// Seconds added to every timestamp, from `if_tsoffset`.
    offset_seconds: i64,
}

impl CaptureReader {
    fn open(path: &str) -> anyhow::Result<Self> {
        let file = File::open(path).with_context(|| format!("cannot open {path}"))?;
        #[cfg(all(
            feature = "io-uring-prefetch",
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let file = prefetch::Reader::new(file);
        let mut blocks = create_reader(READ_BUFFER_BYTES, file)
            .map_err(|e| anyhow!("{path} is not a pcap or pcapng file: {e}"))?;
        // The legacy reader yields its file header as the first block, and a
        // pcapng file must start with a Section Header Block.
        let (len, format) = match blocks.next() {
            Ok((len, PcapBlockOwned::LegacyHeader(header))) => (
                len,
                CaptureFormat::Pcap {
                    modified: header.is_modified_format(),
                    nanosecond: header.is_nanosecond_precision(),
                    big_endian: header.is_bigendian(),
                    snaplen: effective_snaplen(header.snaplen),
                },
            ),
            Ok((len, PcapBlockOwned::NG(Block::SectionHeader(shb)))) => (
                len,
                CaptureFormat::PcapNg {
                    big_endian: shb.big_endian(),
                    interfaces: Vec::new(),
                    snaplen: None,
                },
            ),
            Ok((_, PcapBlockOwned::Legacy(_) | PcapBlockOwned::NG(_))) => {
                bail!("{path} does not start with a capture file header")
            }
            Err(e) => bail!("cannot read the header of {path}: {e}"),
        };
        blocks.consume(len);
        Ok(Self {
            blocks,
            cursor: 0,
            format,
        })
    }

    /// The streaming parser handles refills, incomplete records and the
    /// first frame. Borrow the same window for the following complete
    /// classic pcap records or pcapng enhanced packets. Stop before any
    /// change to a section or interface so the reader applies it in order.
    fn next_window(
        &mut self,
    ) -> anyhow::Result<Option<impl Iterator<Item = anyhow::Result<CapturedPacket<'_>>> + '_>> {
        loop {
            // Refill shifts only the incomplete tail. Shifting at half capacity
            // copies the unread half of the buffer on every full read.
            self.blocks
                .consume_noshift(std::mem::take(&mut self.cursor));
            let offset = self.blocks.consumed();
            let buffer_start = self.blocks.data().as_ptr() as usize;
            // The borrow `next` returns cannot leave the loop iteration, so a
            // packet's frame is recorded as a range of the read buffer and
            // borrowed again below. `next` parses the buffer without moving it.
            let (timestamp_us, frame) = match self.blocks.next() {
                Ok((len, block)) => {
                    self.cursor = len;
                    let Some(packet) = self.format.packet(block, offset)? else {
                        continue;
                    };
                    let start = (packet.data.as_ptr() as usize)
                        .checked_sub(buffer_start)
                        .expect("packet data lies in the read buffer");
                    let frame = start..start + packet.data.len();
                    (packet.timestamp_us, frame)
                }
                Err(PcapError::Eof) => return Ok(None),
                Err(PcapError::Incomplete(_)) => {
                    if let Err(e) = self.blocks.refill() {
                        bail!("read failed at offset {offset}: {e}");
                    }
                    continue;
                }
                Err(PcapError::UnexpectedEof) => {
                    self.format
                        .check_truncated_record(self.blocks.data(), offset)?;
                    warn!(
                        "Capture file ends inside the record at offset {offset}; ignoring that record"
                    );
                    return Ok(None);
                }
                Err(PcapError::BufferTooSmall) => {
                    bail!(
                        "corrupt record at offset {offset}: longer than {READ_BUFFER_BYTES} bytes"
                    )
                }
                Err(e) => bail!("corrupt record at offset {offset}: {e}"),
            };
            let buffer = self.blocks.data();
            assert_eq!(buffer.as_ptr() as usize, buffer_start);
            let first = CapturedPacket {
                timestamp_us,
                data: &buffer[frame],
            };
            let format = &self.format;
            let cursor = &mut self.cursor;
            let tail = std::iter::from_fn(move || {
                let CaptureFormat::Pcap {
                    big_endian,
                    modified: false,
                    nanosecond,
                    snaplen,
                } = *format
                else {
                    return format.next_enhanced(buffer, cursor, offset);
                };
                let bytes = &buffer[*cursor..];
                // An incomplete frame must return to the streaming parser.
                // Keep its bytes intact so refill and errors follow one path.
                let (rest, record) = if big_endian {
                    pcap_parser::parse_pcap_frame_be(bytes)
                } else {
                    pcap_parser::parse_pcap_frame(bytes)
                }
                .ok()?;
                let record_offset = offset + *cursor;
                *cursor = buffer.len() - rest.len();
                Some(legacy_packet(record, nanosecond, snaplen, record_offset))
            });
            return Ok(Some(std::iter::once(Ok(first)).chain(tail)));
        }
    }
}

#[inline]
fn legacy_packet(
    record: pcap_parser::LegacyPcapBlock<'_>,
    nanosecond: bool,
    snaplen: u32,
    offset: usize,
) -> anyhow::Result<CapturedPacket<'_>> {
    check_legacy_caplen(record.caplen, offset)?;
    let fraction_limit = if nanosecond { 1_000_000_000 } else { 1_000_000 };
    if record.ts_usec >= fraction_limit {
        bail!("corrupt record at offset {offset}: timestamp fraction out of range");
    }
    let ts_usec = if nanosecond {
        record.ts_usec / 1000
    } else {
        record.ts_usec
    };
    Ok(CapturedPacket {
        timestamp_us: i64::from(record.ts_sec) * 1_000_000 + i64::from(ts_usec),
        data: truncate_to_snaplen(record.data, snaplen),
    })
}

#[inline]
fn enhanced_packet<'a>(
    epb: pcap_parser::pcapng::EnhancedPacketBlock<'a>,
    interfaces: &[PcapNgInterface],
    snaplen: Option<u32>,
    offset: usize,
) -> anyhow::Result<CapturedPacket<'a>> {
    let interface = pcapng_interface(interfaces, epb.if_id, offset)?;
    let units = (u64::from(epb.ts_high) << 32) | u64::from(epb.ts_low);
    let timestamp_us = interface.timestamp_us(units, offset)?;
    Ok(CapturedPacket {
        timestamp_us,
        data: truncate_to_snaplen(
            &epb.data[..epb.data.len().min(epb.caplen as usize)],
            snaplen.unwrap_or(MAXIMUM_SNAPLEN),
        ),
    })
}

impl CaptureFormat {
    /// Only walk complete enhanced packets. Every section, interface
    /// change or short read goes back through the streaming parser.
    fn next_enhanced<'a>(
        &self,
        buffer: &'a [u8],
        cursor: &mut usize,
        offset: usize,
    ) -> Option<anyhow::Result<CapturedPacket<'a>>> {
        let Self::PcapNg {
            big_endian,
            ref interfaces,
            snaplen,
        } = *self
        else {
            return None;
        };
        let bytes = &buffer[*cursor..];
        let (rest, epb) = if big_endian {
            pcap_parser::pcapng::parse_enhancedpacketblock_be(bytes)
        } else {
            pcap_parser::pcapng::parse_enhancedpacketblock_le(bytes)
        }
        .ok()?;
        let record_offset = offset + *cursor;
        *cursor = buffer.len() - rest.len();
        Some(enhanced_packet(epb, interfaces, snaplen, record_offset))
    }

    /// Returns the packet a block carries, or updates the reader state for a
    /// block that carries none.
    fn packet<'a>(
        &mut self,
        block: PcapBlockOwned<'a>,
        offset: usize,
    ) -> anyhow::Result<Option<CapturedPacket<'a>>> {
        match (self, block) {
            (
                CaptureFormat::Pcap {
                    nanosecond,
                    snaplen,
                    ..
                },
                PcapBlockOwned::Legacy(record),
            ) => legacy_packet(record, *nanosecond, *snaplen, offset).map(Some),
            (
                CaptureFormat::PcapNg {
                    big_endian,
                    interfaces,
                    snaplen,
                },
                PcapBlockOwned::NG(block),
            ) => match block {
                Block::SectionHeader(shb) => {
                    *big_endian = shb.big_endian();
                    interfaces.clear();
                    Ok(None)
                }
                Block::InterfaceDescription(idb) => {
                    let units_per_second = units_per_second(idb.if_tsresol).with_context(|| {
                        format!(
                            "corrupt interface at offset {offset}: invalid if_tsresol {}",
                            idb.if_tsresol
                        )
                    })?;
                    snaplen.get_or_insert(effective_snaplen(idb.snaplen));
                    interfaces.push(PcapNgInterface {
                        units_per_second,
                        offset_seconds: if_tsoffset(&idb.options, *big_endian),
                    });
                    Ok(None)
                }
                Block::EnhancedPacket(epb) => {
                    enhanced_packet(epb, interfaces, *snaplen, offset).map(Some)
                }
                // A Simple Packet Block belongs to interface 0 and carries no
                // timestamp; libpcap reports it at the interface offset.
                Block::SimplePacket(spb) => {
                    let interface = pcapng_interface(interfaces, 0, offset)?;
                    let timestamp_us = interface.timestamp_us(0, offset)?;
                    Ok(Some(CapturedPacket {
                        timestamp_us,
                        data: truncate_to_snaplen(
                            &spb.data[..spb.data.len().min(spb.origlen as usize)],
                            snaplen.unwrap_or(MAXIMUM_SNAPLEN),
                        ),
                    }))
                }
                Block::NameResolution(_)
                | Block::InterfaceStatistics(_)
                | Block::SystemdJournalExport(_)
                | Block::DecryptionSecrets(_)
                | Block::ProcessInformation(_)
                | Block::Custom(_) => Ok(None),
                Block::Unknown(unknown) => {
                    // pcap-parser reads the type as little-endian.
                    let block_type = if *big_endian {
                        unknown.block_type.swap_bytes()
                    } else {
                        unknown.block_type
                    };
                    // libpcap still reads the obsolete Packet Block. Skipping
                    // it would drop packets silently.
                    if block_type == OBSOLETE_PACKET_BLOCK {
                        bail!("unsupported obsolete pcapng Packet Block at offset {offset}");
                    }
                    Ok(None)
                }
            },
            (_, PcapBlockOwned::LegacyHeader(_)) => {
                bail!("corrupt file: second pcap file header at offset {offset}")
            }
            (CaptureFormat::Pcap { .. }, PcapBlockOwned::NG(_))
            | (CaptureFormat::PcapNg { .. }, PcapBlockOwned::Legacy(_)) => {
                bail!("corrupt file: mixed pcap and pcapng records at offset {offset}")
            }
        }
    }

    /// Fails if the record that runs past the end of the file was never a
    /// plausible record, so that corruption is not mistaken for a capture that
    /// was cut short while being written.
    fn check_truncated_record(&self, remaining: &[u8], offset: usize) -> anyhow::Result<()> {
        match self {
            CaptureFormat::Pcap { big_endian, .. } => {
                let Some(caplen) = remaining.get(8..12) else {
                    return Ok(());
                };
                let caplen = [caplen[0], caplen[1], caplen[2], caplen[3]];
                let caplen = if *big_endian {
                    u32::from_be_bytes(caplen)
                } else {
                    u32::from_le_bytes(caplen)
                };
                check_legacy_caplen(caplen, offset)
            }
            // pcapng blocks carry their own length, which the parser has
            // already checked against the block structure.
            CaptureFormat::PcapNg { .. } => Ok(()),
        }
    }
}

impl PcapNgInterface {
    /// Convert interface ticks to epoch microseconds, truncating like libpcap.
    /// Split before applying the signed offset so it can bring large unsigned
    /// tick counts back into range.
    fn timestamp_us(&self, units: u64, offset: usize) -> anyhow::Result<i64> {
        let (seconds, micros) = match self.units_per_second {
            1_000_000 => (units / 1_000_000, units % 1_000_000),
            1_000_000_000 => (units / 1_000_000_000, (units % 1_000_000_000) / 1_000),
            scale => {
                // Other decimal and binary resolutions can overflow u64
                // during scaling. The result is always below one million.
                let fraction = u128::from(units % scale);
                let micros = fraction * 1_000_000 / u128::from(scale);
                (units / scale, micros as u64)
            }
        };
        let seconds = i64::try_from(seconds)
            .ok()
            .and_then(|seconds| seconds.checked_add(self.offset_seconds))
            .with_context(|| {
                format!("corrupt packet at offset {offset}: timestamp out of range")
            })?;
        // Classic pcap seconds fit in u32. Only pcapng offsets and timestamp
        // units can place a packet outside the exporter's UTC date range.
        if !(DateTime::<Utc>::MIN_UTC.timestamp()..=DateTime::<Utc>::MAX_UTC.timestamp())
            .contains(&seconds)
        {
            bail!("corrupt record at offset {offset}: timestamp out of range");
        }
        // Chrono's entire supported range fits in i64 microseconds.
        Ok(seconds * 1_000_000 + micros as i64)
    }
}

/// Decodes `if_tsoffset` in the section's byte order. pcap-parser's own
/// decoder always reads it as little-endian.
fn if_tsoffset(options: &[PcapNGOption], big_endian: bool) -> i64 {
    options
        .iter()
        .find(|option| option.code == OptionCode::IfTsoffset)
        .and_then(|option| option.value.get(..8))
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map_or(0, |bytes| {
            if big_endian {
                i64::from_be_bytes(bytes)
            } else {
                i64::from_le_bytes(bytes)
            }
        })
}

/// Decodes `if_tsresol`: 10^n units per second, or 2^n when the top bit is
/// set. pcap-parser's own decoder rejects every binary resolution.
fn units_per_second(if_tsresol: u8) -> Option<u64> {
    let exponent = u32::from(if_tsresol & 0x7f);
    if if_tsresol & 0x80 == 0 {
        10_u64.checked_pow(exponent)
    } else {
        1_u64.checked_shl(exponent)
    }
}

fn pcapng_interface(
    interfaces: &[PcapNgInterface],
    interface_id: u32,
    offset: usize,
) -> anyhow::Result<&PcapNgInterface> {
    usize::try_from(interface_id)
        .ok()
        .and_then(|index| interfaces.get(index))
        .with_context(|| {
            format!("corrupt packet at offset {offset}: no interface with ID {interface_id}")
        })
}

/// libpcap rejects a classic pcap record longer than `MAXIMUM_SNAPLEN` as
/// corrupt instead of reading it.
fn check_legacy_caplen(caplen: u32, offset: usize) -> anyhow::Result<()> {
    if caplen > MAXIMUM_SNAPLEN {
        bail!(
            "corrupt record at offset {offset}: capture length {caplen} exceeds {MAXIMUM_SNAPLEN}"
        );
    }
    Ok(())
}

/// libpcap treats a snapshot length of 0, or one above `MAXIMUM_SNAPLEN`, as
/// `MAXIMUM_SNAPLEN`.
fn effective_snaplen(snaplen: u32) -> u32 {
    if snaplen == 0 || snaplen > MAXIMUM_SNAPLEN {
        MAXIMUM_SNAPLEN
    } else {
        snaplen
    }
}

/// libpcap never returns more of a frame than the file's snapshot length.
fn truncate_to_snaplen(data: &[u8], snaplen: u32) -> &[u8] {
    &data[..data.len().min(snaplen as usize)]
}

/// Packets routed to a shard per channel send.
const SHARD_BATCH_SIZE: usize = 512;
/// Batches that may wait for a shard (about 10k packets).
const SHARD_QUEUE_CAPACITY: usize = 10_000 / SHARD_BATCH_SIZE;

enum ShardMessage {
    Packets(Vec<PacketFeatures>),
    Expire(i64),
    Finish(i64),
}

/// Routes packets and capture-clock sweeps in the same order to every shard.
struct ShardDispatcher {
    selector: ShardSelector,
    senders: Vec<mpsc::Sender<ShardMessage>>,
    pending: Vec<Vec<PacketFeatures>>,
}

impl ShardDispatcher {
    fn new(shard_count: NonZeroUsize, senders: Vec<mpsc::Sender<ShardMessage>>) -> Self {
        Self {
            selector: ShardSelector::new(shard_count),
            pending: senders
                .iter()
                .map(|_| Vec::with_capacity(SHARD_BATCH_SIZE))
                .collect(),
            senders,
        }
    }

    /// Only a full batch needs an asynchronous channel send.
    fn push(&mut self, packet_features: PacketFeatures) -> Option<usize> {
        let shard_index = self.selector.shard_index(&packet_features);
        let batch = &mut self.pending[shard_index];
        batch.push(packet_features);
        (batch.len() >= SHARD_BATCH_SIZE).then_some(shard_index)
    }

    /// Sends every partially filled batch.
    async fn flush(&mut self) -> anyhow::Result<()> {
        for shard_index in 0..self.pending.len() {
            if !self.pending[shard_index].is_empty() {
                self.send_pending(shard_index).await?;
            }
        }
        Ok(())
    }

    /// Flush packets before sending the same capture-clock sweep to every shard.
    async fn expire(&mut self, timestamp_us: i64) -> anyhow::Result<()> {
        self.flush().await?;
        for sender in &self.senders {
            sender
                .send(ShardMessage::Expire(timestamp_us))
                .await
                .context("expiring offline shard")?;
        }
        Ok(())
    }

    async fn send_pending(&mut self, shard_index: usize) -> anyhow::Result<()> {
        let batch = std::mem::replace(
            &mut self.pending[shard_index],
            Vec::with_capacity(SHARD_BATCH_SIZE),
        );
        self.senders[shard_index]
            .send(ShardMessage::Packets(batch))
            .await
            .with_context(|| format!("sending packets to offline shard {shard_index}"))
    }
}

/// Locate the network header once, then decode Ethernet and Linux cooked
/// frames through the same IP parser, including single-tag VLAN captures.
pub(crate) fn decode_frame(
    data: &[u8],
    timestamp_us: i64,
    capture_tcp_payload: bool,
) -> Option<PacketFeatures> {
    let Ok((ethernet, ethernet_payload)) = EthernetHeader::ref_from_prefix(data) else {
        error!("Error parsing packet...");
        return None;
    };
    let (mut ether_type, mut payload) = match ethernet.ether_type.get() {
        kind @ (ETHER_TYPE_IPV4 | ETHER_TYPE_IPV6 | ETHER_TYPE_VLAN) => (kind, ethernet_payload),
        _ => {
            let Ok((cooked, payload)) = LinuxCookedHeader::ref_from_prefix(data) else {
                debug!("Packet too short for Linux cooked capture header");
                return None;
            };
            (cooked.protocol.get(), payload)
        }
    };
    if ether_type == ETHER_TYPE_VLAN {
        let Ok((tag, inner)) = VlanTag::ref_from_prefix(payload) else {
            debug!("VLAN packet too short to contain inner EtherType");
            return None;
        };
        ether_type = tag.ether_type.get();
        payload = inner;
    }
    match ether_type {
        ETHER_TYPE_IPV4 => {
            PacketFeatures::from_ipv4_packet(payload, timestamp_us, capture_tcp_payload)
        }
        ETHER_TYPE_IPV6 => {
            PacketFeatures::from_ipv6_packet(payload, timestamp_us, capture_tcp_payload)
        }
        _ => {
            debug!("Unsupported EtherType: {ether_type:#06x}");
            None
        }
    }
}

/// Creates shard channels to FlowTables and spawns processing tasks for each shard.
fn spawn_shard_workers<T>(
    num_shards: u8,
    exporter: impl FlowSink<T>,
    active_timeout: u64,
    idle_timeout: u64,
    early_export: Option<NonZeroU64>,
    expiration_check_interval: u64,
) -> (Vec<mpsc::Sender<ShardMessage>>, JoinSet<u64>)
where
    T: Flow,
{
    debug!("Creating {} sharded FlowTables...", num_shards);
    let mut workers = JoinSet::new();
    let mut shard_senders = Vec::with_capacity(num_shards as usize);
    for shard in 0..num_shards {
        let (tx, mut rx) = mpsc::channel::<ShardMessage>(SHARD_QUEUE_CAPACITY);
        let mut flow_table = FlowTable::new(
            active_timeout,
            idle_timeout,
            early_export,
            exporter.pcap_shard_output(usize::from(shard)),
            expiration_check_interval,
        );

        workers.spawn(async move {
            let mut processed = 0;
            while let Some(message) = rx.recv().await {
                match message {
                    ShardMessage::Packets(packets) => {
                        processed += packets.len() as u64;
                        flow_table.process_offline_batch(&packets).await;
                    }
                    ShardMessage::Expire(timestamp_us) => {
                        flow_table.export_expired_flows(timestamp_us).await;
                        if T::USES_CONNECTION_HISTORY {
                            flow_table.publish_offline_watermark(timestamp_us).await;
                        }
                    }
                    ShardMessage::Finish(timestamp_us) => {
                        flow_table.export_all_flows(timestamp_us).await;
                    }
                }
            }
            processed
        });
        shard_senders.push(tx);
    }
    debug!("Sharded FlowTables created");

    (shard_senders, workers)
}

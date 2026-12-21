#[cfg(target_os = "linux")]
mod batch_keys;
#[cfg(target_os = "linux")]
pub(crate) use batch_keys::BatchCanonicalizer;
#[cfg(not(feature = "staged-flow-lookup"))]
use std::collections::{hash_map::Entry, HashMap};
#[cfg(feature = "staged-flow-lookup")]
use std::hash::BuildHasher;
use std::{num::NonZeroU64, time::Instant};

use crate::{
    export_profile,
    flow_key::{FlowKey, FlowKeyHashBuilder, KeyOrientation},
    flows::util::FlowExpireCause,
    output::ShardOutput,
    packet_features::{PacketFeatures, ACK_FLAG, SYN_FLAG},
    Flow,
};
use anyhow::Context;
#[cfg(feature = "staged-flow-lookup")]
use hashbrown::HashTable;
use log::debug;
use tokio::task::JoinSet;

#[cfg(feature = "experiment-deadline-index")]
mod deadline_index;
#[cfg(all(
    feature = "staged-flow-lookup",
    target_os = "linux",
    target_arch = "x86_64"
))]
mod staged_lookup;
#[cfg(feature = "experiment-deadline-index")]
use deadline_index::{DeadlineBucket, DeadlineIndex};

/// Keep draining the remaining shards after a failure so their writers can
/// finalize. A panic or cancellation must invalidate the packet count.
pub(crate) async fn finish_shard_workers(mut workers: JoinSet<u64>) -> anyhow::Result<u64> {
    let mut processed = 0;
    let mut failure = None;
    while let Some(result) = workers.join_next().await {
        match result {
            Ok(count) => processed += count,
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    if let Some(error) = failure {
        return Err(error).context("joining flow shard");
    }
    Ok(processed)
}

enum Sweep {
    External,
    #[cfg(target_os = "linux")]
    PerPacket,
}

enum FlowUpdate {
    Active,
    EarlyExport,
    Terminated,
}

/// A tracked flow, stored under its canonical biflow key.
/// Keep the orientation with the key. A hit can then check direction without
/// loading the far end of a large entry.
#[repr(C)]
#[cfg_attr(
    all(feature = "dense-biflow", feature = "staged-flow-lookup"),
    repr(align(64))
)]
struct FlowEntry<T> {
    #[cfg(feature = "staged-flow-lookup")]
    key: StoredKey,
    /// Orientation of the initiator inferred at creation; packets with the same
    /// orientation travel in the flow's forward direction.
    forward_orientation: KeyOrientation,
    /// First arrival, advanced by whole intervals after each early export.
    early_export_boundary_us: i64,
    #[cfg(feature = "experiment-deadline-index")]
    deadline_bucket: Option<DeadlineBucket>,
    flow: T,
}

#[cfg(all(feature = "staged-flow-lookup", feature = "dense-biflow"))]
mod dense_key;
#[cfg(all(feature = "staged-flow-lookup", feature = "dense-biflow"))]
use dense_key::StoredKey;
#[cfg(all(feature = "staged-flow-lookup", not(feature = "dense-biflow")))]
type StoredKey = FlowKey;

#[cfg(all(feature = "staged-flow-lookup", not(feature = "dense-biflow")))]
impl StoredKey {
    fn store(key: FlowKey) -> Self {
        key
    }
    fn unpack(&self) -> FlowKey {
        *self
    }
}

pub struct FlowTable<T> {
    #[cfg(not(feature = "staged-flow-lookup"))]
    flow_map: HashMap<FlowKey, FlowEntry<T>, FlowKeyHashBuilder>,
    #[cfg(feature = "staged-flow-lookup")]
    flow_map: HashTable<FlowEntry<T>>,
    #[cfg(feature = "staged-flow-lookup")]
    hash_builder: FlowKeyHashBuilder,
    #[cfg(all(
        feature = "staged-flow-lookup",
        target_os = "linux",
        target_arch = "x86_64"
    ))]
    staged_lookup: bool,
    #[cfg(feature = "experiment-deadline-index")]
    deadlines: DeadlineIndex,
    active_timeout: u64,
    idle_timeout: u64,
    early_export_us: Option<u64>,
    output: ShardOutput<T>,
    next_check_time_us: Option<i64>, // Track the next time we check for flow expirations
    expiration_check_interval_us: i64, // Check for expired flows every x seconds
}

impl<T> FlowTable<T>
where
    T: Flow,
{
    pub fn new(
        active_timeout: u64,
        idle_timeout: u64,
        early_export: Option<NonZeroU64>,
        output: impl Into<ShardOutput<T>>,
        expiration_check_interval: u64,
    ) -> Self {
        Self {
            #[cfg(not(feature = "staged-flow-lookup"))]
            flow_map: HashMap::default(),
            #[cfg(feature = "staged-flow-lookup")]
            flow_map: HashTable::new(),
            #[cfg(feature = "staged-flow-lookup")]
            hash_builder: FlowKeyHashBuilder::default(),
            #[cfg(all(
                feature = "staged-flow-lookup",
                target_os = "linux",
                target_arch = "x86_64"
            ))]
            staged_lookup: std::env::var_os("RUSTIFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP")
                .is_some_and(|value| value == "1"),
            #[cfg(feature = "experiment-deadline-index")]
            deadlines: DeadlineIndex::default(),
            active_timeout,
            idle_timeout,
            // An interval wider than the timestamp domain is unreachable.
            early_export_us: early_export.and_then(|seconds| seconds.get().checked_mul(1_000_000)),
            output: output.into(),
            next_check_time_us: None,
            expiration_check_interval_us: (expiration_check_interval * 1_000_000) as i64,
        }
    }

    /// Avoid moving large flow entries while a hardware receive queue fills.
    #[cfg(all(feature = "verbs-ingress", target_os = "linux"))]
    pub(crate) fn reserve_flows(&mut self, additional: usize) -> anyhow::Result<()> {
        #[cfg(not(feature = "staged-flow-lookup"))]
        self.flow_map.try_reserve(additional)?;
        #[cfg(feature = "staged-flow-lookup")]
        self.flow_map
            .try_reserve(additional, |entry| {
                self.hash_builder.hash_one(entry.key.unpack())
            })
            .map_err(|error| anyhow::anyhow!("reserving flow entries: {error:?}"))?;
        Ok(())
    }

    /// Processes a packet (either IPv4 or IPv6) and updates the flow map.
    ///
    /// Both directions of a biflow share one canonical map entry.
    pub async fn process_packet(&mut self, packet: &PacketFeatures) {
        // Check if enough virtual time has passed to trigger flow expiration checks
        self.check_and_export_expired_flows(packet.timestamp_us)
            .await;
        self.process_packet_without_expiration_scan(packet).await;
    }

    /// Processes a packet when the caller schedules expiration scans separately.
    pub(crate) async fn process_packet_without_expiration_scan(&mut self, packet: &PacketFeatures) {
        let lookup = self.packet_lookup(packet);
        self.apply_lookup(packet, lookup, []).await;
    }

    fn packet_lookup(&self, packet: &PacketFeatures) -> PacketLookup {
        let (key, orientation) = packet.flow_key_value().canonicalize();
        PacketLookup {
            key,
            orientation,
            #[cfg(feature = "staged-flow-lookup")]
            hash: self.hash_builder.hash_one(key),
            #[cfg(feature = "staged-flow-lookup")]
            bucket_hint: None,
        }
    }

    async fn process_runs<'p>(
        &mut self,
        mut packets: &'p [PacketFeatures],
        sweep: Sweep,
    ) -> &'p [PacketFeatures] {
        // A queue dominated by one flow often delivers long runs of
        // adjacent packets for the same key. Keep their table entry live
        // until a key change, export or scheduled sweep.
        while let [first, second, ..] = packets {
            let lookup = self.packet_lookup(first);
            if lookup.key != second.flow_key_value().canonical() {
                break;
            }
            match sweep {
                Sweep::External => {}
                #[cfg(target_os = "linux")]
                Sweep::PerPacket => {
                    self.check_and_export_expired_flows(first.timestamp_us)
                        .await
                }
            }
            let consumed = self.apply_lookup(first, lookup, &packets[1..]).await;
            packets = &packets[consumed..];
        }

        packets
    }

    /// Offline workers receive explicit capture-clock sweeps between batches.
    pub(crate) async fn process_offline_batch(&mut self, packets: &[PacketFeatures]) {
        let packets = self.process_runs(packets, Sweep::External).await;
        #[cfg(all(
            feature = "staged-flow-lookup",
            target_os = "linux",
            target_arch = "x86_64"
        ))]
        if self.staged_lookup {
            self.process_staged_batch(packets, Sweep::External).await;
            return;
        }
        for packet in packets {
            self.process_packet_without_expiration_scan(packet).await;
        }
    }

    /// Processes one already ordered realtime shard batch.
    #[cfg(target_os = "linux")]
    pub(crate) async fn process_batch(
        &mut self,
        packets: &[PacketFeatures],
        canonicalizer: &mut BatchCanonicalizer,
    ) {
        let packets = self.process_runs(packets, Sweep::PerPacket).await;
        #[cfg(all(feature = "staged-flow-lookup", target_arch = "x86_64"))]
        if self.staged_lookup {
            self.process_staged_batch(packets, Sweep::PerPacket).await;
            return;
        }
        if let Some(orientations) = canonicalizer.prepare(packets) {
            for (packet, &orientation) in packets.iter().zip(orientations) {
                self.check_and_export_expired_flows(packet.timestamp_us)
                    .await;
                let key = packet.flow_key_value();
                let key = match orientation {
                    KeyOrientation::Canonical => key,
                    KeyOrientation::Reversed => key.reverse(),
                };
                let lookup = PacketLookup {
                    key,
                    orientation,
                    #[cfg(feature = "staged-flow-lookup")]
                    hash: self.hash_builder.hash_one(key),
                    #[cfg(feature = "staged-flow-lookup")]
                    bucket_hint: None,
                };
                self.apply_lookup(packet, lookup, []).await;
            }
            return;
        }
        for packet in packets {
            self.process_packet(packet).await;
        }
    }

    /// Reuse an occupied entry for adjacent packets of either direction.
    /// The caller checks the first sweep boundary. An empty array of
    /// successors specializes this to a single update for ordinary lookups.
    async fn apply_lookup<'a>(
        &mut self,
        mut packet: &'a PacketFeatures,
        mut lookup: PacketLookup,
        following: impl IntoIterator<Item = &'a PacketFeatures>,
    ) -> usize {
        let mut following = following.into_iter();
        let mut consumed = 1;
        let PacketLookup {
            key: biflow_key,
            #[cfg(feature = "staged-flow-lookup")]
            hash,
            #[cfg(feature = "staged-flow-lookup")]
            bucket_hint,
            ..
        } = lookup;
        // An earlier packet or expiration sweep may have moved or removed the
        // entry. Validate the hinted slot against the full key before using it.
        #[cfg(feature = "staged-flow-lookup")]
        let valid_hint = bucket_hint.filter(|&index| {
            self.flow_map
                .get_bucket(index)
                .is_some_and(|entry| entry.key == biflow_key)
        });
        #[cfg(feature = "staged-flow-lookup")]
        let occupied = match valid_hint {
            Some(index) => self.flow_map.get_bucket_entry(index),
            None => self
                .flow_map
                .find_entry(hash, |entry| entry.key == biflow_key),
        };
        #[cfg(not(feature = "staged-flow-lookup"))]
        let occupied = match self.flow_map.entry(biflow_key) {
            Entry::Occupied(entry) => Ok(entry),
            Entry::Vacant(_) => Err(()),
        };
        match occupied {
            Ok(mut occupied) => loop {
                let entry = occupied.get_mut();
                let (is_expired, cause) = entry.flow.is_expired(
                    packet.timestamp_us,
                    self.active_timeout,
                    self.idle_timeout,
                );

                if is_expired {
                    #[cfg(feature = "staged-flow-lookup")]
                    let mut expired = occupied.remove().0;
                    #[cfg(not(feature = "staged-flow-lookup"))]
                    let mut expired = occupied.remove();
                    #[cfg(feature = "experiment-deadline-index")]
                    self.deadlines.remove(&biflow_key, expired.deadline_bucket);
                    expired.flow.close_flow(packet.timestamp_us, cause);
                    self.output.export(expired.flow).await;
                    self.create_and_insert_flow(packet, lookup).await;
                    return consumed;
                }

                let is_forward = entry.forward_orientation == lookup.orientation;
                #[cfg(feature = "experiment-deadline-index")]
                let earlier_start = packet.timestamp_us < entry.flow.get_first_timestamp_us();
                let update =
                    Self::apply_packet_to_flow(entry, packet, is_forward, self.early_export_us);

                // A late packet can move the active deadline into an earlier
                // bucket or bring a previously unreachable deadline into range.
                #[cfg(feature = "experiment-deadline-index")]
                if earlier_start && !matches!(update, FlowUpdate::Terminated) {
                    let next_bucket = entry
                        .flow
                        .expiration_deadline_us(self.active_timeout, self.idle_timeout)
                        .map(DeadlineBucket::containing);
                    if next_bucket != entry.deadline_bucket {
                        self.deadlines.remove(&biflow_key, entry.deadline_bucket);
                        self.deadlines.insert(biflow_key, next_bucket);
                        entry.deadline_bucket = next_bucket;
                    }
                }

                match update {
                    FlowUpdate::Active => {
                        let Some(next) = following.next() else {
                            break;
                        };
                        // Offline workers receive explicit sweeps and
                        // never schedule one from the next packet.
                        if self
                            .next_check_time_us
                            .is_some_and(|t| next.timestamp_us >= t)
                        {
                            break;
                        }
                        // The occupied entry is already canonical. A match
                        // in either direction saves sorting the endpoints.
                        // Equal endpoints always take the first branch.
                        let key = next.flow_key_value();
                        let direction = if key == biflow_key {
                            KeyOrientation::Canonical
                        } else if key.reverse() == biflow_key {
                            KeyOrientation::Reversed
                        } else {
                            break;
                        };
                        packet = next;
                        lookup.orientation = direction;
                        consumed += 1;
                    }
                    FlowUpdate::EarlyExport => {
                        let snapshot = Self::snapshot(&entry.flow, packet.timestamp_us);
                        self.output.export(snapshot).await;
                        break;
                    }
                    FlowUpdate::Terminated => {
                        #[cfg(feature = "staged-flow-lookup")]
                        let terminated = occupied.remove().0;
                        #[cfg(not(feature = "staged-flow-lookup"))]
                        let terminated = occupied.remove();
                        #[cfg(feature = "experiment-deadline-index")]
                        self.deadlines
                            .remove(&biflow_key, terminated.deadline_bucket);
                        self.output.export(terminated.flow).await;
                        break;
                    }
                }
            },
            Err(_) => {
                self.create_and_insert_flow(packet, lookup).await;
            }
        }
        consumed
    }

    /// Create a flow for the given packet and insert it unless it terminated immediately.
    async fn create_and_insert_flow(&mut self, packet: &PacketFeatures, lookup: PacketLookup) {
        let PacketLookup {
            key: biflow_key,
            orientation,
            ..
        } = lookup;
        // A first SYN-ACK identifies the responder even if its SYN is still queued.
        let packet_key = packet.flow_key_value();
        let is_forward =
            !(packet.protocol == 6 && packet.has_flag(SYN_FLAG) && packet.has_flag(ACK_FLAG));
        let forward_key = if is_forward {
            packet_key
        } else {
            packet_key.reverse()
        };
        let forward_orientation = if is_forward {
            orientation
        } else {
            forward_key.canonicalize().1
        };
        let new_flow = T::new(
            None,
            forward_key.source.ip,
            forward_key.source.port,
            forward_key.destination.ip,
            forward_key.destination.port,
            packet.protocol,
            packet.timestamp_us,
        );
        let mut entry = FlowEntry {
            #[cfg(feature = "staged-flow-lookup")]
            key: StoredKey::store(biflow_key),
            flow: new_flow,
            forward_orientation,
            early_export_boundary_us: packet.timestamp_us,
            #[cfg(feature = "experiment-deadline-index")]
            deadline_bucket: None,
        };
        let snapshot = match Self::apply_packet_to_flow(
            &mut entry,
            packet,
            is_forward,
            self.early_export_us,
        ) {
            FlowUpdate::Active => None,
            FlowUpdate::EarlyExport => Some(Self::snapshot(&entry.flow, packet.timestamp_us)),
            FlowUpdate::Terminated => {
                self.output.export(entry.flow).await;
                return;
            }
        };

        #[cfg(feature = "experiment-deadline-index")]
        {
            entry.deadline_bucket = entry
                .flow
                .expiration_deadline_us(self.active_timeout, self.idle_timeout)
                .map(DeadlineBucket::containing);
            self.deadlines.insert(biflow_key, entry.deadline_bucket);
        }
        // The authoritative lookup found a miss or removed the expired entry.
        #[cfg(not(feature = "staged-flow-lookup"))]
        self.flow_map.insert(biflow_key, entry);
        #[cfg(feature = "staged-flow-lookup")]
        self.flow_map.insert_unique(lookup.hash, entry, |entry| {
            self.hash_builder.hash_one(entry.key.unpack())
        });
        if let Some(snapshot) = snapshot {
            self.output.export(snapshot).await;
        }
    }

    /// Applies a packet to a flow and decides whether it terminated the flow or
    /// reached the flow's next early-export boundary.
    ///
    /// Early exports are cumulative snapshots of the flow so far, closed like a
    /// final export but with cause `None`. Only packets trigger them, so a flow
    /// that goes quiet gets no further snapshots until it expires.
    fn apply_packet_to_flow(
        entry: &mut FlowEntry<T>,
        packet: &PacketFeatures,
        is_forward: bool,
        early_export_us: Option<u64>,
    ) -> FlowUpdate {
        if entry.flow.update_flow(packet, is_forward) {
            return FlowUpdate::Terminated;
        }
        let Some(interval_us) = early_export_us else {
            return FlowUpdate::Active;
        };
        let elapsed_us = packet.timestamp_us.abs_diff(entry.early_export_boundary_us);
        if packet.timestamp_us < entry.early_export_boundary_us || elapsed_us < interval_us {
            return FlowUpdate::Active;
        }

        // A late packet can move the flow's minimum timestamp. Keep the
        // original schedule and skip any boundaries crossed in silence.
        entry.early_export_boundary_us = packet
            .timestamp_us
            .saturating_sub_unsigned(elapsed_us % interval_us);

        FlowUpdate::EarlyExport
    }

    #[cold]
    fn snapshot(flow: &T, timestamp_us: i64) -> T {
        let clone_start = Instant::now();
        let mut snapshot = flow.clone();
        export_profile::record_clone(clone_start.elapsed());
        snapshot.close_flow(timestamp_us, FlowExpireCause::None);
        snapshot
    }

    /// Export all flows in the flow map in order of first packet arrival.
    pub async fn export_all_flows(&mut self, timestamp_us: i64) {
        // Sort small (timestamp, key) pairs rather than the flows themselves, so
        // each flow is moved exactly once, out of the map for export.
        let mut export_order: Vec<_> = self
            .entries()
            .map(|(key, entry)| (entry.flow.get_first_timestamp_us(), key))
            .collect();
        export_order.sort_by_key(|&(first_timestamp_us, _)| first_timestamp_us);

        for (_, key) in export_order {
            if let Some(mut flow) = self.remove_flow(&key) {
                flow.close_flow(timestamp_us, FlowExpireCause::ExporterShutdown);
                self.output.export(flow).await;
            }
        }
        self.output.flush().await;
    }

    /// Checks if enough time has passed to trigger flow expiration checks and exports expired flows.
    async fn check_and_export_expired_flows(&mut self, current_time_us: i64) {
        if self
            .next_check_time_us
            .is_none_or(|next_check| current_time_us >= next_check)
        {
            self.export_expired_flows(current_time_us).await;
            self.next_check_time_us = Some(current_time_us + self.expiration_check_interval_us);
            debug!(
                "Next flow expiration check scheduled at: {:?}",
                self.next_check_time_us
            );
        }
    }

    /// Close and take expired entries during the scan. The table already
    /// has the matching bucket, so a sweep needs neither a key buffer nor
    /// another lookup per expired flow.
    #[cfg(not(feature = "experiment-deadline-index"))]
    pub async fn export_expired_flows(&mut self, timestamp_us: i64) {
        let close_if_expired = |entry: &mut FlowEntry<T>| {
            let (expired, cause) =
                entry
                    .flow
                    .is_expired(timestamp_us, self.active_timeout, self.idle_timeout);
            if expired {
                entry.flow.close_flow(timestamp_us, cause);
            }
            expired
        };
        #[cfg(not(feature = "staged-flow-lookup"))]
        let expired = self
            .flow_map
            .extract_if(|_, entry| close_if_expired(entry))
            .map(|(_, entry)| entry);
        #[cfg(feature = "staged-flow-lookup")]
        let expired = self.flow_map.extract_if(close_if_expired);

        let mut count = 0_usize;
        for entry in expired {
            self.output.export(entry.flow).await;
            count += 1;
        }
        debug!("Exported {count} expired flows");
    }

    #[cfg(feature = "experiment-deadline-index")]
    pub async fn export_expired_flows(&mut self, timestamp_us: i64) {
        let expired_flows = self.expired_flows(timestamp_us);
        debug!("Exporting {} expired flows", expired_flows.len());
        for (key, cause) in expired_flows {
            if let Some(mut flow) = self.remove_flow(&key) {
                flow.close_flow(timestamp_us, cause);
                self.output.export(flow).await;
            }
        }
    }

    pub async fn publish_offline_watermark(&self, timestamp_us: i64) {
        // Expiration works in whole seconds with a strict greater-than test.
        let delay = self.active_timeout.min(self.idle_timeout).saturating_add(1);
        let delay_us = i64::try_from(delay.saturating_mul(1_000_000)).unwrap_or(i64::MAX);
        self.output
            .publish_watermark(timestamp_us.saturating_sub(delay_us))
            .await;
    }

    fn remove_flow(&mut self, key: &FlowKey) -> Option<T> {
        let entry = self.remove(key)?;
        #[cfg(feature = "experiment-deadline-index")]
        self.deadlines.remove(key, entry.deadline_bucket);
        Some(entry.flow)
    }

    #[cfg(feature = "experiment-deadline-index")]
    fn expired_flows(&mut self, timestamp_us: i64) -> Vec<(FlowKey, FlowExpireCause)> {
        let mut reschedule = Vec::new();
        let expired = self
            .deadlines
            .due(timestamp_us)
            .filter_map(|key| {
                #[cfg(feature = "staged-flow-lookup")]
                let entry = self
                    .flow_map
                    .find_mut(self.hash_builder.hash_one(key), |entry| entry.key == key);
                #[cfg(not(feature = "staged-flow-lookup"))]
                let entry = self.flow_map.get_mut(&key);
                let entry = entry.expect("a scheduled deadline belongs to a tracked flow");
                let (is_expired, cause) =
                    entry
                        .flow
                        .is_expired(timestamp_us, self.active_timeout, self.idle_timeout);
                if is_expired {
                    return Some((key, cause));
                }

                // Ordinary updates can push the idle deadline later. Refresh
                // it lazily here. Earlier starts are handled at packet time.
                let next_bucket = entry
                    .flow
                    .expiration_deadline_us(self.active_timeout, self.idle_timeout)
                    .map(DeadlineBucket::containing);
                if next_bucket != entry.deadline_bucket {
                    reschedule.push((key, entry.deadline_bucket, next_bucket));
                    entry.deadline_bucket = next_bucket;
                }
                None
            })
            .collect();

        for (key, old_bucket, new_bucket) in reschedule {
            self.deadlines.remove(&key, old_bucket);
            self.deadlines.insert(key, new_bucket);
        }
        expired
    }

    fn entries(&self) -> impl Iterator<Item = (FlowKey, &FlowEntry<T>)> {
        #[cfg(feature = "staged-flow-lookup")]
        {
            self.flow_map
                .iter()
                .map(|entry| (entry.key.unpack(), entry))
        }
        #[cfg(not(feature = "staged-flow-lookup"))]
        {
            self.flow_map.iter().map(|(key, entry)| (*key, entry))
        }
    }

    #[cfg(not(feature = "staged-flow-lookup"))]
    fn remove(&mut self, key: &FlowKey) -> Option<FlowEntry<T>> {
        self.flow_map.remove(key)
    }
    #[cfg(feature = "staged-flow-lookup")]
    fn remove(&mut self, key: &FlowKey) -> Option<FlowEntry<T>> {
        let hash = self.hash_builder.hash_one(key);
        let (entry, _) = self
            .flow_map
            .find_entry(hash, |entry| entry.key == *key)
            .ok()?
            .remove();
        Some(entry)
    }
}

struct PacketLookup {
    key: FlowKey,
    orientation: KeyOrientation,
    #[cfg(feature = "staged-flow-lookup")]
    hash: u64,
    #[cfg(feature = "staged-flow-lookup")]
    bucket_hint: Option<usize>,
}

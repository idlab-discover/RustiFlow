use std::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};

use super::{FlowTable, PacketLookup};
use crate::{packet_features::PacketFeatures, Flow};

const LOOKAHEAD: usize = 3;
// Bound speculative traffic for large entries. Eleven cache lines cover
// RustiFlow's key and common measurements through interarrival and window
// statistics on x86-64, leaving the colder tail to demand loads.
const PREFETCH_BYTES: usize = 11 * 64;

pub(super) enum Sweep {
    External,
    PerPacket,
}

impl<T: Flow> FlowTable<T> {
    fn stage_lookup(&self, packet: &PacketFeatures) -> PacketLookup {
        let mut lookup = self.packet_lookup(packet);
        // Probe the compact control bytes only. Comparing keys here would wait
        // for the very cache miss we want to overlap with earlier updates.
        // apply_lookup checks the full key and retries on a stale or false hint.
        lookup.bucket_hint = self.flow_map.iter_hash_buckets(lookup.hash).next();
        if let Some(entry) = lookup.bucket_hint.and_then(|i| self.flow_map.get_bucket(i)) {
            let address = std::ptr::from_ref(entry).cast::<i8>();
            for offset in (0..size_of_val(entry).min(PREFETCH_BYTES)).step_by(64) {
                // SAFETY: x86-64 guarantees SSE. These addresses are inside
                // the live entry and are never retained across updates.
                unsafe { _mm_prefetch::<_MM_HINT_T0>(address.add(offset)) };
            }
        }
        lookup
    }

    pub(super) async fn process_staged_batch(&mut self, packets: &[PacketFeatures], sweep: Sweep) {
        // Stage packet i + LOOKAHEAD before applying packet i. Only keys and
        // bucket indices survive a table mutation, never entry references.
        let mut future = packets.iter();
        let mut pending: [Option<PacketLookup>; LOOKAHEAD] =
            std::array::from_fn(|_| future.next().map(|packet| self.stage_lookup(packet)));
        for (index, packet) in packets.iter().enumerate() {
            let next = future.next().map(|packet| self.stage_lookup(packet));
            let lookup = std::mem::replace(&mut pending[index % LOOKAHEAD], next)
                .expect("each packet was staged once");
            if let Sweep::PerPacket = sweep {
                self.check_and_export_expired_flows(packet.timestamp_us)
                    .await;
            }
            self.apply_lookup(packet, lookup, []).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, num::NonZeroU64};

    use tokio::sync::mpsc;

    use super::*;
    use crate::flows::{rusti_flow::RustiFlow, util::FlowExpireCause};

    fn packet(flow: u8, timestamp_us: i64) -> PacketFeatures {
        PacketFeatures {
            source_ip: Ipv4Addr::new(10, 0, 0, flow).into(),
            destination_ip: Ipv4Addr::new(198, 18, 0, 1).into(),
            source_port: 40_000,
            destination_port: 443,
            protocol: 6,
            timestamp_us,
            ..Default::default()
        }
    }

    async fn export_sequence(staged: bool) -> Vec<(String, FlowExpireCause)> {
        let (sender, mut receiver) = mpsc::channel(32);
        let mut table = FlowTable::<RustiFlow>::new(3, 1, NonZeroU64::new(1), sender, 1);
        // Fill the initial three usable buckets so the leading miss must grow
        // the table before any of the remaining hints can be consumed.
        for flow in 1..=3 {
            table.process_packet(&packet(flow, i64::from(flow))).await;
        }
        assert_eq!(table.flow_map.len(), table.flow_map.capacity());
        let mut reset = packet(1, 12);
        reset.flags = crate::packet_features::RST_FLAG;
        let mut reverse = packet(1, 13);
        std::mem::swap(&mut reverse.source_ip, &mut reverse.destination_ip);
        std::mem::swap(&mut reverse.source_port, &mut reverse.destination_port);

        let batch = [
            packet(4, 11),
            reset,
            reverse,
            packet(1, 20),
            packet(2, 1_000_003), // early export and scheduled sweep
            packet(3, 2_000_004), // sweep removes the hinted flow before this hit
            packet(3, 2_000_005),
            packet(4, 2_000_020), // idle expiration without a sweep
            packet(1, 2_100_000), // final pending lookup
        ];
        if staged {
            table.process_staged_batch(&batch, Sweep::PerPacket).await;
        } else {
            for packet in &batch {
                table.process_packet(packet).await;
            }
        }
        table.export_all_flows(batch[8].timestamp_us).await;
        drop(table);
        let mut rows = Vec::new();
        while let Some(flow) = receiver.recv().await {
            rows.push((flow.dump(), flow.basic_flow.flow_expire_cause));
        }
        rows
    }

    #[tokio::test]
    async fn a_false_hash_candidate_never_updates_another_flow() {
        let (sender, mut receiver) = mpsc::channel(4);
        let mut table = FlowTable::<RustiFlow>::new(60, 60, None, sender, 60);
        let first = packet(1, 0);
        let second = packet(2, 1);
        table.process_packet(&first).await;
        let wrong_slot = table.stage_lookup(&first).bucket_hint.unwrap();
        // Force a partial hash match even with a random per-table seed.
        let mut lookup = table.packet_lookup(&second);
        lookup.bucket_hint = Some(wrong_slot);
        table.apply_lookup(&second, lookup, []).await;
        table.process_staged_batch(&[], Sweep::PerPacket).await;
        table
            .process_staged_batch(&[packet(2, 2)], Sweep::PerPacket)
            .await;
        table.export_all_flows(2).await;
        drop(table);
        let mut counts = Vec::new();
        while let Some(flow) = receiver.recv().await {
            counts.push((
                flow.basic_flow.ip_source,
                flow.packet_len_stats.flow_count(),
            ));
        }
        assert_eq!(counts, [(first.source_ip, 1), (second.source_ip, 2)]);
    }

    #[tokio::test]
    async fn staged_offline_batches_wait_for_the_shared_sweep() {
        let (sender, mut receiver) = mpsc::channel(4);
        let mut table = FlowTable::<RustiFlow>::new(60, 2, None, sender, 1);
        table.staged_lookup = true;
        // A shard-local scan at five seconds would split flow 1 before
        // its late packet. Offline sweeps arrive as separate messages.
        table
            .process_offline_batch(&[packet(1, 0), packet(2, 5_000_000), packet(1, 500_000)])
            .await;
        assert!(receiver.is_empty());
        table.export_expired_flows(5_000_000).await;
        let flow = receiver.try_recv().unwrap();
        assert_eq!(
            (
                flow.packet_len_stats.flow_count(),
                flow.basic_flow.flow_expire_cause
            ),
            (2, FlowExpireCause::IdleTimeout)
        );
        assert!(receiver.is_empty());
    }

    #[tokio::test]
    async fn staged_lookup_preserves_flow_lifecycle() {
        let scalar = export_sequence(false).await;
        let staged = export_sequence(true).await;
        assert_eq!(staged, scalar);
        assert!(staged
            .iter()
            .any(|(_, cause)| *cause == FlowExpireCause::TcpReset));
        assert!(staged
            .iter()
            .any(|(_, cause)| *cause == FlowExpireCause::IdleTimeout));
        assert!(staged
            .iter()
            .any(|(_, cause)| *cause == FlowExpireCause::None));
    }
}

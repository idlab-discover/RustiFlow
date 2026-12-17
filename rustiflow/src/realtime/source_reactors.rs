use std::{
    future,
    num::NonZeroUsize,
    ops::Range,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use anyhow::{anyhow, ensure, Context, Result};
use aya::maps::{MapData, RingBuf};
use tokio::{
    io::unix::AsyncFd,
    runtime::Builder,
    sync::{oneshot, watch},
    task::JoinSet,
};

use super::{
    read_env_usize, DrainPolicy, EventDecoder, PacketFeatures, PacketGraphState, PipelineSettings,
    RealtimeSourceStats, ShardSelector, SourceBatcher,
};

pub(super) struct ReactorCount(usize);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shutdown {
    Running,
    Drain,
    Abort,
}

#[derive(Clone)]
pub(super) struct SourceControl {
    pub(super) stop: watch::Receiver<Shutdown>,
    pub(super) decoded_packets: Arc<AtomicU64>,
}

impl ReactorCount {
    pub(super) fn from_env(ingress_only: bool) -> Result<Self> {
        let count = read_env_usize("RUSTIFLOW_EXPERIMENT_SOURCE_REACTORS", 0);
        // Separate ingress and egress rings can carry the same biflow. The
        // experiment relies on capture at one hook for ring-local ordering.
        ensure!(
            ingress_only || count == 0,
            "dedicated source reactors require --ingress-only"
        );
        Ok(Self(count))
    }
}

pub(super) struct RingSource {
    pub(super) index: usize,
    pub(super) ring: RingBuf<MapData>,
    pub(super) decoder: EventDecoder,
    pub(super) stats: Option<Arc<RealtimeSourceStats>>,
}

/// The classifiers hash both directions of a flow to the same ring index.
/// Assign each ring a smaller set of workers. Ingress and egress must use
/// the same sets and the same hash seed within a set.
pub(super) struct RingRouting {
    rings: usize,
    shards: usize,
    selector: ShardSelector,
}

/// Select a local index in a source's slice of workers.
pub(super) struct SourceSelector {
    selector: ShardSelector,
    offset: usize,
    shift: u32,
}

impl SourceSelector {
    pub(super) fn all(selector: ShardSelector) -> Self {
        Self {
            selector,
            offset: 0,
            shift: 0,
        }
    }

    fn local_index(&self, slot: usize) -> usize {
        (self.offset + slot) >> self.shift
    }

    #[inline(always)]
    pub(super) fn shard_index(&self, packet: &PacketFeatures) -> usize {
        self.local_index(self.selector.shard_index(packet))
    }
}

impl RingRouting {
    pub(super) fn from_env(shards: NonZeroUsize) -> Self {
        let rings =
            if std::env::var_os("RUSTIFLOW_EXPERIMENT_SHARD_BY_RING").is_some_and(|s| s == "1") {
                common::REALTIME_EVENT_QUEUE_COUNT
            } else {
                1
            };
        Self::new(shards, rings)
    }

    fn new(shards: NonZeroUsize, rings: usize) -> Self {
        assert!(rings.is_power_of_two());
        Self {
            rings,
            shards: shards.get(),
            selector: ShardSelector::new(shards),
        }
    }

    /// Divide a line of rings × shards slots into contiguous ranges. Each
    /// ring owns `shards` slots and each worker receives `rings` slots. With
    /// 8 rings and 12 workers, ring 0 splits 8:4 between workers 0 and 1
    /// and ring 1 splits 4:8 between workers 1 and 2.
    fn route(&self, index: usize) -> (Range<usize>, SourceSelector) {
        let start = (index % self.rings) * self.shards;
        let workers = start / self.rings..(start + self.shards).div_ceil(self.rings);
        // No hashing is needed if this ring fits inside a single worker.
        let selector = if workers.len() == 1 {
            ShardSelector::new(NonZeroUsize::MIN)
        } else {
            self.selector.clone()
        };
        let route = SourceSelector {
            selector,
            offset: start % self.rings,
            shift: self.rings.trailing_zeros(),
        };
        (workers, route)
    }
}

pub(super) struct RingSourcePipeline {
    pub(super) shard_senders: Vec<super::ShardBatchSender>,
    pub(super) routing: RingRouting,
    pub(super) drain_policy: DrainPolicy,
    pub(super) settings: PipelineSettings,
    pub(super) packet_graph: Option<PacketGraphState>,
    pub(super) realtime_offset_us: i64,
}

impl RingSourcePipeline {
    pub(super) async fn start(
        self,
        count: ReactorCount,
        shared_tasks: &mut JoinSet<Result<()>>,
        sources: Vec<RingSource>,
    ) -> Result<SourceReactors> {
        let count = count.0.min(sources.len());
        let (stop, _) = watch::channel(Shutdown::Running);
        let control = SourceControl {
            stop: stop.subscribe(),
            decoded_packets: Arc::new(AtomicU64::new(0)),
        };
        let mut reactors = SourceReactors {
            stop,
            workers: JoinSet::new(),
            decoded_packets: Arc::clone(&control.decoded_packets),
        };
        if count == 0 {
            self.spawn_sources(shared_tasks, sources, &control)?;
            return Ok(reactors);
        }

        // Each ring and its dispatcher stay together on one reactor. The
        // assignment is static so a busy source never has concurrent readers.
        let mut groups: Vec<_> = (0..count).map(|_| Vec::new()).collect();
        for (index, source) in sources.into_iter().enumerate() {
            groups[index % count].push(source);
        }

        let pipeline = Arc::new(self);
        let mut ready = Vec::with_capacity(count);
        for (index, sources) in groups.into_iter().enumerate() {
            let pipeline = Arc::clone(&pipeline);
            let mut control = control.clone();
            let (started, startup) = oneshot::channel();
            ready.push(startup);
            // Each blocking thread drives one current-thread I/O reactor.
            // Dropping the owner closes the watch channel and wakes every reactor.
            reactors.workers.spawn_blocking(move || {
                let runtime = Builder::new_current_thread()
                    .enable_io()
                    .build()
                    .with_context(|| format!("building source reactor {index}"))?;
                runtime.block_on(async {
                    let mut tasks = JoinSet::new();
                    pipeline
                        .spawn_sources(&mut tasks, sources, &control)
                        .with_context(|| format!("starting source reactor {index}"))?;
                    drop(pipeline);
                    let _ = started.send(());

                    tokio::select! {
                        biased;
                        _ = control.stop.changed() => {
                            let shutdown = *control.stop.borrow();
                            finish_sources(&mut tasks, shutdown).await
                        }
                        result = tasks.join_next() => {
                            Err(unexpected_source_exit(result))
                                .with_context(|| format!("source reactor {index}"))
                        }
                    }
                })
            });
        }
        for startup in ready {
            if startup.await.is_err() {
                let error = reactors.unexpected_exit().await;
                if let Err(shutdown_error) = reactors.shutdown(Shutdown::Abort, shared_tasks).await
                {
                    log::error!(
                        "Stopping the remaining source reactors failed: {shutdown_error:#}"
                    );
                }
                return Err(error);
            }
        }
        log::info!("Started {count} dedicated source reactors");
        Ok(reactors)
    }

    fn spawn_sources(
        &self,
        tasks: &mut JoinSet<Result<()>>,
        sources: Vec<RingSource>,
        control: &SourceControl,
    ) -> Result<()> {
        for RingSource {
            index,
            ring,
            decoder,
            stats,
        } in sources
        {
            // SAFETY: the ring owns its map descriptor and always reports the
            // same open descriptor until it is dropped with the AsyncFd.
            let ring = unsafe { AsyncFd::register(ring) }
                .map_err(|error| error.into_parts().1)
                .context("registering event ring")?;
            let (workers, selector) = self.routing.route(index);
            let batcher = SourceBatcher::new(
                tasks,
                &self.shard_senders[workers],
                selector,
                &self.settings,
                stats,
            );
            tasks.spawn(self.drain_policy.run(
                ring,
                batcher,
                self.packet_graph.clone(),
                decoder,
                self.realtime_offset_us,
                control.clone(),
            ));
        }
        Ok(())
    }
}

pub(super) struct SourceReactors {
    stop: watch::Sender<Shutdown>,
    workers: JoinSet<Result<()>>,
    decoded_packets: Arc<AtomicU64>,
}

impl SourceReactors {
    /// Reports a worker failure during capture. The shared runtime needs no
    /// dedicated workers, so in that case this future stays pending.
    pub(super) async fn unexpected_exit(&mut self) -> anyhow::Error {
        match self.workers.join_next().await {
            Some(Ok(Ok(()))) => anyhow!("source reactor stopped during capture"),
            Some(Ok(Err(error))) => error,
            Some(Err(error)) => anyhow::Error::new(error).context("source reactor thread failed"),
            None => future::pending().await,
        }
    }

    pub(super) async fn shutdown(
        mut self,
        shutdown: Shutdown,
        shared_tasks: &mut JoinSet<Result<()>>,
    ) -> Result<u64> {
        self.stop.send_replace(shutdown);
        let (shared, dedicated) =
            tokio::join!(finish_sources(shared_tasks, shutdown), self.join_workers());
        shared?;
        dedicated?;
        Ok(self.decoded_packets.load(Ordering::Relaxed))
    }

    async fn join_workers(&mut self) -> Result<()> {
        let mut failure = None;
        while let Some(result) = self.workers.join_next().await {
            if let Err(error) = result
                .context("joining source reactor")
                .and_then(|inner| inner)
            {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

pub(super) async fn finish_sources(
    tasks: &mut JoinSet<Result<()>>,
    shutdown: Shutdown,
) -> Result<()> {
    if shutdown != Shutdown::Drain {
        tasks.shutdown().await;
        return Ok(());
    }
    let mut failure = None;
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result
            .context("joining realtime source")
            .and_then(|inner| inner)
        {
            failure.get_or_insert(error);
        }
    }
    failure.map_or(Ok(()), Err)
}

pub(super) fn unexpected_source_exit(
    result: Option<Result<Result<()>, tokio::task::JoinError>>,
) -> anyhow::Error {
    match result {
        Some(Ok(Err(error))) => error,
        Some(Err(error)) => anyhow::Error::new(error).context("realtime source task failed"),
        _ => anyhow!("realtime source task finished unexpectedly"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_groups_cover_every_worker_equally_and_keep_both_directions_together() {
        let forward = PacketFeatures {
            source_ip: "2001:db8::1".parse().unwrap(),
            source_port: 51000,
            destination_ip: "2001:db8::2".parse().unwrap(),
            destination_port: 443,
            protocol: 6,
            ..Default::default()
        };
        let reverse = PacketFeatures {
            source_ip: forward.destination_ip,
            source_port: forward.destination_port,
            destination_ip: forward.source_ip,
            destination_port: forward.source_port,
            protocol: forward.protocol,
            ..Default::default()
        };

        let rings = common::REALTIME_EVENT_QUEUE_COUNT;
        for shards in 1..=usize::from(u8::MAX) {
            let count = NonZeroUsize::new(shards).unwrap();
            let all = RingRouting::new(count, 1);
            let routing = RingRouting::new(count, rings);
            let mut visits = vec![0; shards];
            let mut destinations = 0;
            for index in 0..rings {
                let (full, selector) = all.route(index);
                assert_eq!(full, 0..shards);
                assert_eq!(
                    selector.shard_index(&forward),
                    all.selector.shard_index(&forward)
                );

                let (workers, ingress) = routing.route(index);
                let (same, egress) = routing.route(index);
                assert_eq!(workers, same);
                assert!(workers.end <= shards && !workers.is_empty());
                destinations += workers.len();
                assert_eq!(ingress.shard_index(&forward), egress.shard_index(&reverse));
                for slot in 0..shards {
                    let local = ingress.local_index(slot);
                    assert!(local < workers.len());
                    visits[workers.start + local] += 1;
                }
            }
            assert_eq!(visits, vec![rings; shards]);
            // Each worker boundary inside a ring adds just one destination.
            let shared = (1..shards)
                .filter(|n| !(n * rings).is_multiple_of(shards))
                .count();
            assert_eq!(destinations, rings + shared);
        }
    }
}

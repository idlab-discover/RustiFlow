mod attachments;
mod batch_pool;
mod ebpf_objects;
mod latency;
mod promiscuous;
mod replay;
mod ring_drain;
mod ring_sizes;
mod ring_sources;
#[cfg(feature = "verbs-ingress")]
mod verbs;

pub use replay::replay_bench;

use std::collections::VecDeque;
use std::io;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::args::{
    Backend, Domain, ExportConfig, ExportMethodType, FlowType, OutputConfig, RealtimeArgs,
};
use crate::debug;
use crate::flow_tui::launch_packet_tui;
use crate::output::{spawn_output_writer, FlowSink};
use crate::realtime_mode::{packet_graph_mode, PacketGraphMode, PromiscuousMode};
use crate::{
    flow_key::ShardSelector,
    flow_table::{finish_shard_workers, BatchCanonicalizer, FlowTable},
    flows::flow::Flow,
    packet_features::PacketFeatures,
};
use anyhow::Context;
use attachments::Capture;
use batch_pool::BatchPool;
use common::{EbpfEventIpv4, EbpfEventIpv6};
use latency::CaptureLatency;
use log::{error, info};
use promiscuous::PromiscuousMembership;
use ring_drain::RingStats;
use ring_sources::{
    unexpected_source_exit, RingRouting, RingSource, RingSourcePipeline, Shutdown, SourceSelector,
};
use tokio::sync::watch;
use tokio::{
    signal::unix::{signal, SignalKind},
    sync::mpsc::{self, Receiver, Sender},
    task::JoinSet,
    time::MissedTickBehavior,
};

use zerocopy::FromBytes;

#[derive(Default)]
struct RealtimeSourceStats {
    ring: Option<RingStats>,
    events: AtomicU64,
    ring_age_us_log2: [AtomicU64; 32],
    decode_and_shard_ns: AtomicU64,
    dispatch_enqueue_ns: AtomicU64,
    shard_send_wait_ns: AtomicU64,
    total_event_ns: AtomicU64,
    send_errors: AtomicU64,
}

impl RealtimeSourceStats {
    fn add_decode_and_shard_ns(&self, value: u64) {
        self.decode_and_shard_ns.fetch_add(value, Ordering::Relaxed);
    }

    fn add_dispatch_enqueue_ns(&self, value: u64) {
        self.dispatch_enqueue_ns.fetch_add(value, Ordering::Relaxed);
    }

    fn add_shard_send_wait_ns(&self, value: u64) {
        self.shard_send_wait_ns.fetch_add(value, Ordering::Relaxed);
    }

    fn add_total_event_ns(&self, value: u64) {
        self.total_event_ns.fetch_add(value, Ordering::Relaxed);
    }

    fn sample_ring_age(&self, event: &[u8]) {
        if !self.events.load(Ordering::Relaxed).is_multiple_of(64) {
            return;
        }
        // Both event ABIs start with a native-endian CLOCK_MONOTONIC timestamp.
        let Some(timestamp) = event.first_chunk::<8>() else {
            return;
        };
        if let Ok(now_us) = read_clock_us(libc::CLOCK_MONOTONIC) {
            let age_us = (now_us as u64).saturating_sub(u64::from_ne_bytes(*timestamp) / 1_000);
            let bucket = age_us.max(1).ilog2().min(31) as usize;
            self.ring_age_us_log2[bucket].fetch_add(1, Ordering::Relaxed);
        }
    }

    fn increment_events(&self) {
        self.events.fetch_add(1, Ordering::Relaxed);
    }

    fn increment_send_errors(&self) {
        self.send_errors.fetch_add(1, Ordering::Relaxed);
    }
}

fn elapsed_ns(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u64::MAX as u128) as u64
}

fn log_source_stats(label: &str, stats: &RealtimeSourceStats) {
    if let Some(ring) = &stats.ring {
        ring.log(label);
    }
    let events = stats.events.load(Ordering::Relaxed);
    let decode_and_shard_ns = stats.decode_and_shard_ns.load(Ordering::Relaxed);
    let dispatch_enqueue_ns = stats.dispatch_enqueue_ns.load(Ordering::Relaxed);
    let shard_send_wait_ns = stats.shard_send_wait_ns.load(Ordering::Relaxed);
    let total_event_ns = stats.total_event_ns.load(Ordering::Relaxed);
    let send_errors = stats.send_errors.load(Ordering::Relaxed);

    if events == 0 {
        info!("Realtime source {}: no events drained", label);
        return;
    }

    info!(
        "Realtime source {}: events={} total_ms={:.3} decode_ms={:.3} enqueue_wait_ms={:.3} shard_send_wait_ms={:.3} avg_event_us={:.3} avg_enqueue_wait_us={:.3} avg_shard_send_wait_us={:.3} send_errors={}",
        label,
        events,
        total_event_ns as f64 / 1_000_000.0,
        decode_and_shard_ns as f64 / 1_000_000.0,
        dispatch_enqueue_ns as f64 / 1_000_000.0,
        shard_send_wait_ns as f64 / 1_000_000.0,
        total_event_ns as f64 / events as f64 / 1_000.0,
        dispatch_enqueue_ns as f64 / events as f64 / 1_000.0,
        shard_send_wait_ns as f64 / events as f64 / 1_000.0,
        send_errors,
    );
    let ring_age = stats
        .ring_age_us_log2
        .each_ref()
        .map(|bucket| bucket.load(Ordering::Relaxed));
    if ring_age.iter().any(|&count| count != 0) {
        info!("Realtime source {label}: ring_age_us_log2={ring_age:?}");
    }
}

const DEFAULT_SHARD_BATCH_SIZE: usize = 512;
const DEFAULT_SHARD_QUEUE_CAPACITY: usize = 512;
const DEFAULT_SOURCE_DISPATCH_QUEUE_CAPACITY: usize = 1024;

enum PipelineMode {
    Capture,
    Replay(FlowType),
}

struct PipelineSettings {
    shard_batch_size: usize,
    shard_queue_capacity: usize,
    source_dispatch_queue_capacity: usize,
    recycle_shard_batches: bool,
    simd_keys: bool,
}

impl PipelineSettings {
    fn from_env(mode: PipelineMode) -> Self {
        let basic_replay = matches!(mode, PipelineMode::Replay(FlowType::Basic));
        let recycle = matches!(
            mode,
            PipelineMode::Capture | PipelineMode::Replay(FlowType::Basic | FlowType::Rustiflow)
        );
        Self {
            shard_batch_size: read_env_usize(
                "RUSTIFLOW_REALTIME_SHARD_BATCH_SIZE",
                DEFAULT_SHARD_BATCH_SIZE,
            ),
            shard_queue_capacity: read_env_usize(
                "RUSTIFLOW_REALTIME_SHARD_QUEUE_CAPACITY",
                DEFAULT_SHARD_QUEUE_CAPACITY,
            ),
            source_dispatch_queue_capacity: read_env_usize(
                "RUSTIFLOW_REALTIME_SOURCE_DISPATCH_QUEUE_CAPACITY",
                DEFAULT_SOURCE_DISPATCH_QUEUE_CAPACITY,
            ),
            recycle_shard_batches: std::env::var_os("RUSTIFLOW_EXPERIMENT_RECYCLE_SHARD_BATCHES")
                .map_or(recycle, |value| value == "1"),
            simd_keys: std::env::var_os("RUSTIFLOW_EXPERIMENT_SIMD_FLOW_KEYS")
                .map_or(basic_replay, |value| value != "0"),
        }
    }
}

struct FlowTableSettings {
    active_timeout: u64,
    idle_timeout: u64,
    early_export: Option<NonZeroU64>,
    expiration_check_interval: u64,
}

struct ShardBatchSender {
    sender: Sender<Vec<PacketFeatures>>,
    batch_pool: Option<Arc<BatchPool>>,
}

fn spawn_shard_workers<T: Flow>(
    shard_count: NonZeroUsize,
    settings: &PipelineSettings,
    flow_table_settings: &FlowTableSettings,
    exporter: &impl FlowSink<T>,
    latency: Option<&Arc<CaptureLatency>>,
) -> (Vec<ShardBatchSender>, JoinSet<u64>) {
    debug!("Creating {} sharded FlowTables...", shard_count);
    let mut workers = JoinSet::new();
    let shard_senders = (0..shard_count.get())
        .map(|index| {
            let latency = latency.cloned();
            let (sender, mut rx) =
                mpsc::channel::<Vec<PacketFeatures>>(settings.shard_queue_capacity);
            let batch_pool = settings
                .recycle_shard_batches
                .then(|| Arc::new(BatchPool::new()));
            let worker_pool = batch_pool.clone();
            let mut canonicalizer = BatchCanonicalizer::new(settings.simd_keys);
            let mut flow_table = FlowTable::new(
                flow_table_settings.active_timeout,
                flow_table_settings.idle_timeout,
                flow_table_settings.early_export,
                exporter.shard_output(),
                flow_table_settings.expiration_check_interval,
            );

            workers.spawn(async move {
                let mut last_timestamp = None;
                let mut processed = 0;
                while let Some(packet_batch) = rx.recv().await {
                    flow_table
                        .process_batch(&packet_batch, &mut canonicalizer)
                        .await;
                    if let Some(stats) = &latency {
                        stats.record(index, processed, &packet_batch);
                    }
                    processed += packet_batch.len() as u64;
                    if let Some(packet) = packet_batch.last() {
                        last_timestamp = Some(packet.timestamp_us);
                    }
                    if let Some(pool) = &worker_pool {
                        pool.recycle(packet_batch);
                    }
                }
                debug!("Shard finished processing packets");
                if let Some(timestamp) = last_timestamp {
                    flow_table.export_all_flows(timestamp).await;
                }
                processed
            });
            ShardBatchSender { sender, batch_pool }
        })
        .collect();
    debug!("Sharded FlowTables created");
    (shard_senders, workers)
}

#[derive(Clone, Copy)]
enum EventDecoder {
    Ipv4,
    Ipv6,
}

impl EventDecoder {
    #[inline(always)]
    fn decode(self, bytes: &[u8], realtime_offset_us: i64) -> Option<PacketFeatures> {
        Some(match self {
            Self::Ipv4 => PacketFeatures::from_ebpf_event_ipv4(
                EbpfEventIpv4::ref_from_bytes(bytes).ok()?,
                realtime_offset_us,
            ),
            Self::Ipv6 => PacketFeatures::from_ebpf_event_ipv6(
                EbpfEventIpv6::ref_from_bytes(bytes).ok()?,
                realtime_offset_us,
            ),
        })
    }
}

// Each ring dispatches through its own queue so shard backpressure is indirect.
struct SourceBatcher {
    shard_selector: SourceSelector,
    shard_batch_size: usize,
    pending_batches: Vec<PendingShardBatch>,
    dispatch_sender: Sender<ShardDispatchBatch>,
    stats: Option<Arc<RealtimeSourceStats>>,
}

struct PendingShardBatch {
    packets: Vec<PacketFeatures>,
    batch_pool: Option<Arc<BatchPool>>,
}

#[must_use]
enum BatchProgress<F> {
    Invalid,
    Buffered,
    Full(F),
}

impl SourceBatcher {
    fn new(
        handle_set: &mut JoinSet<anyhow::Result<()>>,
        shard_senders: &[ShardBatchSender],
        shard_selector: SourceSelector,
        settings: &PipelineSettings,
        stats: Option<Arc<RealtimeSourceStats>>,
    ) -> Self {
        let dispatch_sender = spawn_source_dispatcher(
            handle_set,
            shard_senders
                .iter()
                .map(|shard| shard.sender.clone())
                .collect(),
            settings.source_dispatch_queue_capacity,
            stats.clone(),
        );
        Self {
            shard_selector,
            shard_batch_size: settings.shard_batch_size,
            pending_batches: shard_senders
                .iter()
                .map(|shard| PendingShardBatch {
                    packets: Vec::with_capacity(settings.shard_batch_size),
                    batch_pool: shard.batch_pool.clone(),
                })
                .collect(),
            dispatch_sender,
            stats,
        }
    }

    /// Only a full batch can block.
    fn push_event(
        &mut self,
        decode: impl FnOnce() -> Option<PacketFeatures>,
    ) -> BatchProgress<impl std::future::Future<Output = ()> + '_> {
        let event_start = self.stats.is_some().then(Instant::now);
        let Some(packet_features) = decode() else {
            return BatchProgress::Invalid;
        };
        let shard_index = self.shard_selector.shard_index(&packet_features);
        if let (Some(stats), Some(event_start)) = (&self.stats, event_start) {
            stats.add_decode_and_shard_ns(elapsed_ns(event_start));
        }

        let pending_batch = &mut self.pending_batches[shard_index];
        pending_batch.packets.push(packet_features);
        if pending_batch.packets.len() >= self.shard_batch_size {
            return BatchProgress::Full(self.dispatch_full(shard_index, event_start));
        }
        self.record_event(event_start);
        BatchProgress::Buffered
    }

    async fn dispatch_full(&mut self, shard_index: usize, event_start: Option<Instant>) {
        enqueue_shard_batch(
            &self.dispatch_sender,
            &mut self.pending_batches[shard_index],
            self.stats.as_ref(),
            shard_index,
        )
        .await;
        self.record_event(event_start);
    }

    fn record_event(&self, event_start: Option<Instant>) {
        if let (Some(stats), Some(event_start)) = (&self.stats, event_start) {
            stats.increment_events();
            stats.add_total_event_ns(elapsed_ns(event_start));
        }
    }

    async fn flush(&mut self) {
        for (shard_index, pending_batch) in self.pending_batches.iter_mut().enumerate() {
            enqueue_shard_batch(
                &self.dispatch_sender,
                pending_batch,
                self.stats.as_ref(),
                shard_index,
            )
            .await;
        }
    }
}

fn stop_signals() -> anyhow::Result<impl std::future::Future<Output = anyhow::Result<()>>> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(async move {
        let stopping = async {
            tokio::select! {
                signal = interrupt.recv() => signal,
                signal = terminate.recv() => signal,
            }
            .context("stop signal stream closed")
        };
        #[cfg(feature = "gpu-fold")]
        return tokio::select! {
            result = stopping => result,
            () = crate::gpu::failure() => anyhow::bail!("GPU worker unavailable"),
        };
        #[cfg(not(feature = "gpu-fold"))]
        stopping.await
    })
}

enum Source {
    Kernel(attachments::Ingress),
    Verbs,
}

impl Source {
    fn select(
        args: &RealtimeArgs,
        output: &OutputConfig,
        experiment: Option<&std::ffi::OsStr>,
    ) -> anyhow::Result<Self> {
        use attachments::EXPERIMENT_ENV;
        if args.domain.is_some() || !args.additional.is_empty() {
            anyhow::ensure!(
                !args.additional.is_empty(),
                "--domain needs at least two interfaces"
            );
            anyhow::ensure!(
                args.domain.is_some(),
                "specify --domain for multiple interfaces"
            );
            anyhow::ensure!(
                args.backend == Some(Backend::Verbs),
                "multiple interfaces require explicit --backend verbs on isolated links"
            );
            let mut names = std::collections::HashSet::from([&args.interface]);
            for name in &args.additional {
                anyhow::ensure!(names.insert(name), "duplicate interface {name:?}");
            }
            anyhow::ensure!(
                args.domain != Some(Domain::Independent)
                    || !matches!(output.output, ExportMethodType::Print),
                "independent domains require CSV or Parquet file output"
            );
        }
        let legacy_verbs = experiment.is_some_and(|value| value == "verbs");
        if let Some(backend) = args.backend {
            anyhow::ensure!(
                experiment.is_none() || (backend == Backend::Verbs && legacy_verbs),
                "--backend conflicts with {EXPERIMENT_ENV}. Unset {EXPERIMENT_ENV} to select a backend explicitly"
            );
        }
        if args.backend == Some(Backend::Verbs) || legacy_verbs {
            anyhow::ensure!(
                args.backend.is_some() || args.ingress_only,
                "{EXPERIMENT_ENV}=verbs requires --ingress-only"
            );
            anyhow::ensure!(
                !args.promiscuous && !output.packet_graph,
                "verbs does not support --promiscuous or --packet-graph"
            );
            return Ok(Self::Verbs);
        }
        anyhow::ensure!(!args.verify_rss, "--verify-rss needs --backend verbs");
        Ok(Self::Kernel(attachments::Ingress::select(
            args.ingress_only,
            experiment,
        )?))
    }
}

pub async fn handle_realtime<T: Flow>(
    args: &RealtimeArgs,
    num_threads: u8,
    config: &ExportConfig,
    output: OutputConfig,
) -> anyhow::Result<u64> {
    let table_settings = FlowTableSettings {
        active_timeout: config.active_timeout,
        idle_timeout: config.idle_timeout,
        early_export: config.early_export,
        expiration_check_interval: config.expiration_check_interval,
    };
    let experiment = std::env::var_os(attachments::EXPERIMENT_ENV);
    match Source::select(args, &output, experiment.as_deref())? {
        Source::Verbs => {
            #[cfg(not(feature = "verbs-ingress"))]
            anyhow::bail!("verbs requires a build with --features verbs-ingress");
            #[cfg(feature = "verbs-ingress")]
            {
                let mut threads = usize::from(num_threads);
                if config.threads.is_none() && args.domain == Some(Domain::Independent) {
                    threads = (threads * (1 + args.additional.len())).min(num_cpus::get());
                }
                verbs::run::<T>(args, threads, table_settings, output).await
            }
        }
        Source::Kernel(ingress) => {
            crate::interfaces::lookup(&args.interface)?;
            let graph = packet_graph_mode(&output);
            let (exporter, writer) = spawn_output_writer::<T>(output, None)?;
            let result =
                run_kernel(args, ingress, num_threads, table_settings, graph, exporter).await;
            writer.await??;
            result
        }
    }
}

async fn run_kernel<T: Flow>(
    args: &RealtimeArgs,
    ingress: attachments::Ingress,
    num_threads: u8,
    table_settings: FlowTableSettings,
    packet_graph_mode: PacketGraphMode,
    exporter: impl FlowSink<T>,
) -> anyhow::Result<u64> {
    let interface = args.interface.as_str();
    let promiscuous_mode = PromiscuousMode::from_flag(args.promiscuous);
    let settings = PipelineSettings::from_env(PipelineMode::Capture);
    let shard_count =
        NonZeroUsize::new(usize::from(num_threads)).context("thread count must be at least 1")?;
    info!(
        "Realtime workers={shard_count} batch={} shard_queue={} dispatch_queue={} recycle={}",
        settings.shard_batch_size,
        settings.shard_queue_capacity,
        settings.source_dispatch_queue_capacity,
        settings.recycle_shard_batches
    );
    let routing = RingRouting::from_env(shard_count);

    bump_memlock_rlimit();

    let realtime_offset_us = compute_realtime_offset_us()?;

    // Declaration order keeps membership active through classifier detach.
    let _promiscuous_membership = match promiscuous_mode {
        PromiscuousMode::Enabled => {
            let membership = PromiscuousMembership::join(interface)?;
            info!("Holding {interface} in promiscuous mode until capture stops");
            Some(membership)
        }
        PromiscuousMode::Disabled => None,
    };

    let stopping = stop_signals()?;
    let backend = ingress.name();
    let mut capture = Capture::attach(interface, args.ingress_only, ingress)?;
    let (event_sources_v4, event_sources_v6) = capture.take_sources();

    let stats = std::env::var_os("RUSTIFLOW_REALTIME_STATS");
    let latency = stats
        .as_ref()
        .map(|_| Arc::new(CaptureLatency::new(shard_count.get(), realtime_offset_us)));
    let enable_source_stats = stats.is_some_and(|mode| mode != "latency");
    let mut handle_set = JoinSet::new();
    let mut graph_tasks = JoinSet::new();
    let (packet_graph, packet_rx) = match packet_graph_mode {
        PacketGraphMode::Enabled => {
            let (packet_tx, packet_rx) = watch::channel(Vec::new());
            let packet_graph = PacketGraphState {
                packets_since_tick: Arc::new(AtomicU64::new(0)),
            };
            graph_tasks.spawn(packet_graph.clone().publish_intervals(packet_tx));
            (Some(packet_graph), Some(packet_rx))
        }
        PacketGraphMode::Disabled => (None, None),
    };

    let (shard_senders, workers) = spawn_shard_workers(
        shard_count,
        &settings,
        &table_settings,
        &exporter,
        latency.as_ref(),
    );

    let mut source_stats = Vec::new();
    let sources = event_sources_v4
        .into_iter()
        .map(|(index, label, ring_buf)| (index, label, ring_buf, EventDecoder::Ipv4))
        .chain(
            event_sources_v6
                .into_iter()
                .map(|(index, label, ring_buf)| (index, label, ring_buf, EventDecoder::Ipv6)),
        );
    let sources = sources
        .map(|(index, label, ring, decoder)| {
            let stats = enable_source_stats.then(|| {
                Arc::new(RealtimeSourceStats {
                    ring: Some(RingStats::new(realtime_offset_us)),
                    ..RealtimeSourceStats::default()
                })
            });

            source_stats.push((label, stats.clone()));
            RingSource {
                index,
                ring,
                decoder,
                stats,
            }
        })
        .collect();
    let sources = RingSourcePipeline {
        shard_senders,
        routing,
        settings,
        packet_graph,
        realtime_offset_us,
    }
    .start(&mut handle_set, sources)?;

    let capture_result = async {
        if args.status_json {
            crate::emit_status(
                "ready",
                serde_json::json!({
                    "backend": backend,
                    "inputs": [{"interface": interface}],
                    "workers": shard_count,
                    "ingress_only": args.ingress_only,
                }),
            )?;
        }
        info!("Waiting for Ctrl-C...");

        if let Some(packet_rx) = packet_rx {
            let _ = launch_packet_tui(packet_rx, || exporter.is_closed()).await;
        }

        tokio::select! {
            stop = stopping => stop,
            () = exporter.closed() => Err(anyhow::anyhow!("output writer stopped")),
            result = handle_set.join_next(), if !handle_set.is_empty() => {
                Err(unexpected_source_exit(result))
            }
        }
    }
    .await;
    let before_detach = latency.as_ref().map_or(0, |stats| stats.completed());
    graph_tasks.shutdown().await;

    // Detach first so the source tasks can finish draining finite rings.
    let detach_result = capture.detach();
    let shutdown = if detach_result.is_ok() {
        Shutdown::Drain
    } else {
        Shutdown::Abort
    };
    let drain_result = sources.shutdown(shutdown, &mut handle_set).await;
    let shard_result = finish_shard_workers(workers).await;
    for (label, stats) in &source_stats {
        if let Some(stats) = stats.as_ref() {
            log_source_stats(label, stats);
        }
    }

    capture_result?;
    detach_result?;
    let decoded = drain_result?;
    let processed = shard_result?;
    let totals = capture.log_totals()?;
    if args.status_json {
        crate::emit_status(
            "counters",
            serde_json::json!({
                "submitted_events": totals.submitted,
                "ring_dropped": totals.dropped,
                "decoded": decoded,
                "processed_packets": processed,
                "tc_segments": totals.segments,
            }),
        )?;
    }
    info!("Total dropped packets before exit: {}", totals.dropped);
    anyhow::ensure!(
        decoded == totals.submitted,
        "realtime capture submitted {} events but decoded {decoded}",
        totals.submitted,
    );
    anyhow::ensure!(
        processed == decoded,
        "realtime capture decoded {decoded} packets but flow shards processed {processed}",
    );
    if let Some(stats) = latency {
        stats.log(before_detach);
    }
    Ok(totals.dropped)
}

struct ShardDispatchBatch {
    shard_index: usize,
    batch: Vec<PacketFeatures>,
}

fn spawn_source_dispatcher(
    handle_set: &mut JoinSet<anyhow::Result<()>>,
    shard_senders: Vec<Sender<Vec<PacketFeatures>>>,
    source_dispatch_queue_capacity: usize,
    stats: Option<Arc<RealtimeSourceStats>>,
) -> Sender<ShardDispatchBatch> {
    let (dispatch_sender, mut dispatch_receiver) =
        mpsc::channel::<ShardDispatchBatch>(source_dispatch_queue_capacity);

    handle_set.spawn(async move {
        run_source_dispatcher(&shard_senders, &mut dispatch_receiver, stats.as_ref()).await
    });

    dispatch_sender
}

async fn run_source_dispatcher(
    shard_senders: &[Sender<Vec<PacketFeatures>>],
    dispatch_receiver: &mut Receiver<ShardDispatchBatch>,
    stats: Option<&Arc<RealtimeSourceStats>>,
) -> anyhow::Result<()> {
    while let Some(ShardDispatchBatch { shard_index, batch }) = dispatch_receiver.recv().await {
        let handoff = stats
            .and_then(|stats| stats.ring.as_ref())
            .zip(batch.first())
            .map(|(ring, first)| (ring, batch.len(), first.timestamp_us));
        let send_start = stats.as_ref().map(|_| Instant::now());
        if shard_senders[shard_index].send(batch).await.is_err() {
            if let Some(stats) = stats {
                stats.increment_send_errors();
            }
            anyhow::bail!("packet queue for shard {shard_index} closed during dispatch");
        } else if let Some((ring, records, first_timestamp_us)) = handoff {
            ring.record_handoff(records, first_timestamp_us);
        }
        if let (Some(stats), Some(send_start)) = (stats, send_start) {
            stats.add_shard_send_wait_ns(elapsed_ns(send_start));
        }
    }
    Ok(())
}

async fn enqueue_shard_batch(
    dispatch_sender: &Sender<ShardDispatchBatch>,
    pending_batch: &mut PendingShardBatch,
    stats: Option<&Arc<RealtimeSourceStats>>,
    shard_index: usize,
) {
    if pending_batch.packets.is_empty() {
        return;
    }

    let replacement = pending_batch
        .batch_pool
        .as_ref()
        .and_then(|pool| pool.try_take())
        .unwrap_or_else(|| Vec::with_capacity(pending_batch.packets.capacity()));
    let batch = std::mem::replace(&mut pending_batch.packets, replacement);
    let send_start = stats.as_ref().map(|_| Instant::now());
    if let Err(e) = dispatch_sender
        .send(ShardDispatchBatch { shard_index, batch })
        .await
    {
        if let Some(stats) = stats {
            stats.increment_send_errors();
        }
        error!(
            "Failed to queue packet batch for shard {}: {}",
            shard_index, e
        );
    }
    if let (Some(stats), Some(send_start)) = (stats, send_start) {
        stats.add_dispatch_enqueue_ns(elapsed_ns(send_start));
    }
}

fn read_env_usize(var_name: &str, default_value: usize) -> usize {
    let Some(value) = std::env::var_os(var_name) else {
        return default_value;
    };
    match value.to_str().and_then(|s| s.parse::<NonZeroUsize>().ok()) {
        Some(size) => size.get(),
        None => {
            log::warn!("Invalid {var_name}={value:?}, using {default_value}");
            default_value
        }
    }
}

const PACKET_GRAPH_INTERVAL: Duration = Duration::from_millis(100);
const PACKET_GRAPH_INTERVALS: usize = 100;
// Report progress even when a ring never drains.
const PACKET_GRAPH_RECORD_BATCH: u64 = 1024;

#[derive(Clone)]
struct PacketGraphState {
    packets_since_tick: Arc<AtomicU64>,
}

impl PacketGraphState {
    fn record_packets(&self, packets: u64) {
        self.packets_since_tick
            .fetch_add(packets, Ordering::Relaxed);
    }

    /// Newest interval first, including zeros.
    async fn publish_intervals(self, packet_tx: watch::Sender<Vec<(u64, u64)>>) {
        let mut intervals = VecDeque::with_capacity(PACKET_GRAPH_INTERVALS + 1);
        let mut ticker = tokio::time::interval(PACKET_GRAPH_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let interval_id = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since_epoch| {
                    (since_epoch.as_millis() / PACKET_GRAPH_INTERVAL.as_millis()) as u64
                });
            let packets = self.packets_since_tick.swap(0, Ordering::Relaxed);
            intervals.push_front((interval_id, packets));
            intervals.truncate(PACKET_GRAPH_INTERVALS);
            let _ = packet_tx.send(intervals.iter().copied().collect());
        }
    }
}

fn compute_realtime_offset_us() -> Result<i64, anyhow::Error> {
    let realtime_us = read_clock_us(libc::CLOCK_REALTIME)?;
    let monotonic_us = read_clock_us(libc::CLOCK_MONOTONIC)?;
    Ok(realtime_us - monotonic_us)
}

fn queue_label(label_prefix: &str, index: usize) -> String {
    format!("{label_prefix}-q{index}")
}

fn read_clock_us(clock_id: libc::clockid_t) -> Result<i64, anyhow::Error> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    if unsafe { libc::clock_gettime(clock_id, &mut ts) } != 0 {
        return Err(io::Error::last_os_error().into());
    }

    Ok(ts.tv_sec * 1_000_000 + ts.tv_nsec / 1_000)
}

fn bump_memlock_rlimit() {
    // Older kernels charge BPF allocations against RLIMIT_MEMLOCK.
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {}", ret);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::rusti_flow::RustiFlow;

    #[test]
    fn resolves_only_unambiguous_capture_backends() {
        let output = OutputConfig::default();
        let select = |backend, ingress_only, env: Option<&str>| {
            let args = RealtimeArgs {
                backend,
                ingress_only,
                ..Default::default()
            };
            Source::select(&args, &output, env.map(std::ffi::OsStr::new))
        };
        for backend in [None, Some(Backend::Tc)] {
            assert!(matches!(
                select(backend, false, None),
                Ok(Source::Kernel(attachments::Ingress::SplitTc))
            ));
        }
        for env in ["single-tc", "xdp-driver", "xdp-skb"] {
            assert!(matches!(
                select(None, true, Some(env)),
                Ok(Source::Kernel(attachments::Ingress::Experiment(_)))
            ));
            assert!(select(None, false, Some(env)).is_err());
            assert!(select(Some(Backend::Verbs), true, Some(env)).is_err());
            assert!(select(Some(Backend::Tc), true, Some(env)).is_err());
        }
        assert!(matches!(
            select(Some(Backend::Verbs), false, None),
            Ok(Source::Verbs)
        ));
        assert!(matches!(
            select(None, true, Some("verbs")),
            Ok(Source::Verbs)
        ));
        assert!(select(Some(Backend::Tc), true, Some("verbs")).is_err());
        assert!(select(None, false, Some("verbs")).is_err());
        assert!(select(None, true, Some("typo")).is_err());
    }

    #[tokio::test]
    async fn shard_accounting_counts_packets_including_the_final_partial_batch() {
        let (output, mut exports) = mpsc::channel::<RustiFlow>(8);
        let settings = PipelineSettings {
            shard_batch_size: 2,
            shard_queue_capacity: 1,
            source_dispatch_queue_capacity: 1,
            recycle_shard_batches: true,
            simd_keys: false,
        };
        let count = NonZeroUsize::new(2).unwrap();
        let (senders, workers) = spawn_shard_workers(
            count,
            &settings,
            &FlowTableSettings {
                active_timeout: 60,
                idle_timeout: 60,
                early_export: None,
                expiration_check_interval: 60,
            },
            &output,
            None,
        );
        drop(output);
        let mut sources = JoinSet::new();
        let stats = Arc::new(RealtimeSourceStats::default());
        let mut batcher = SourceBatcher::new(
            &mut sources,
            &senders,
            SourceSelector::all(ShardSelector::new(count)),
            &settings,
            Some(stats.clone()),
        );
        drop(senders);
        for timestamp_us in 1..=5 {
            assert!(matches!(
                batcher.push_event(|| None),
                BatchProgress::Invalid
            ));
            match batcher.push_event(|| {
                Some(PacketFeatures {
                    timestamp_us,
                    protocol: 17,
                    ..Default::default()
                })
            }) {
                BatchProgress::Invalid => panic!("valid packet rejected"),
                BatchProgress::Buffered => assert_eq!(timestamp_us % 2, 1),
                BatchProgress::Full(dispatch) => {
                    assert_eq!(timestamp_us % 2, 0);
                    dispatch.await;
                }
            }
            assert_eq!(stats.events.load(Ordering::Relaxed), timestamp_us as u64);
        }
        batcher.flush().await;
        drop(batcher);
        ring_sources::finish_sources(&mut sources, Shutdown::Drain)
            .await
            .unwrap();
        assert_eq!(finish_shard_workers(workers).await.unwrap(), 5);
        assert_eq!(
            exports.recv().await.unwrap().packet_len_stats.flow_count(),
            5
        );
        assert!(exports.recv().await.is_none());
    }

    #[tokio::test]
    async fn cancelled_shard_invalidates_the_result_but_other_shards_finish() {
        let mut workers = JoinSet::new();
        workers.spawn(std::future::pending::<u64>()).abort();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        workers.spawn(async move {
            tokio::task::yield_now().await;
            sender.send(()).unwrap();
            7
        });
        assert!(finish_shard_workers(workers).await.is_err());
        receiver.await.unwrap();
    }

    #[test]
    fn ring_decoders_require_exactly_one_packed_record() {
        // The producer's IPv4 and IPv6 ABIs use 40 and 72 bytes respectively.
        for (decoder, size) in [(EventDecoder::Ipv4, 40), (EventDecoder::Ipv6, 72)] {
            let mut storage = [0u8; 74];
            let bytes = &mut storage[1..];
            bytes[..8].copy_from_slice(&12_345_u64.to_ne_bytes());
            assert_eq!(
                decoder.decode(&bytes[..size], 100).unwrap().timestamp_us,
                112
            );
            assert!(decoder.decode(&[], 100).is_none());
            assert!(decoder.decode(&bytes[..size - 1], 100).is_none());
            assert!(decoder.decode(&bytes[..size + 1], 100).is_none());
        }
    }
}

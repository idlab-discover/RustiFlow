//! Experimental receive path for isolated Tier 2 links. Each hardware
//! queue has one owner and one flow table, with no cross-thread handoff.
mod affinity;
mod age;
mod clock;
mod device;
mod steering;

use crate::{args::OutputConfig, output::spawn_output_writer};
use anyhow::{ensure, Context};
use log::info;
use std::sync::Arc;
use steering::{Port, Steering};
use tokio::{sync::watch, task::JoinSet};

use super::{
    BatchCanonicalizer, CaptureLatency, Flow, FlowSink, FlowTable, FlowTableSettings,
    PacketFeatures, Shutdown,
};

#[derive(Default)]
struct Totals {
    frames: u64,
    updates: u64,
}

async fn process<T: Flow>(
    index: usize,
    queue: device::Queue,
    mut table: FlowTable<T>,
    control: watch::Receiver<Shutdown>,
    latency: Option<Arc<CaptureLatency>>,
) -> anyhow::Result<Totals> {
    let mut age_bounds = std::env::var_os("RUSTIFLOW_REALTIME_STATS")
        .filter(|value| value == "bounded")
        .map(|_| age::AgeBounds::default());
    let mut poller = queue.into_poller();
    let mut packets = Vec::<PacketFeatures>::with_capacity(device::BATCH);
    let mut canonicalizer = BatchCanonicalizer::new(false);
    let mut totals = Totals::default();
    let mut last = None;
    loop {
        let draining = match control.has_changed() {
            Ok(false) => false,
            Ok(true) if *control.borrow() == Shutdown::Drain => true,
            _ => anyhow::bail!("receive queue {index} aborted"),
        };
        let n = poller.poll(&mut packets)?;
        totals.frames += n as u64;
        if n == 0 && draining {
            break;
        }
        if let Some(packet) = packets.last() {
            last = Some(packet.timestamp_us);
            table.process_batch(&packets, &mut canonicalizer).await;
            if let Some(stats) = &latency {
                stats.record_with_clock(index, totals.updates, &packets, || poller.now_us());
            }
            totals.updates += packets.len() as u64;
        } else if n == 0 {
            std::hint::spin_loop();
        }
        if let Some(ages) = &mut age_bounds {
            ages.observe(&packets, || poller.event_clock_us())?;
        }
        packets.clear();
    }
    if let Some(ages) = &mut age_bounds {
        ages.measure(|| poller.event_clock_us())?;
        ages.log(index, totals.updates)?;
    }
    if let Some(timestamp) = last {
        table.export_all_flows(timestamp).await;
    }
    info!(
        "Verbs queue {index} received={} processed={}",
        totals.frames, totals.updates
    );
    Ok(totals)
}

pub(super) async fn run<T: Flow>(
    interface: &str,
    threads: usize,
    settings: FlowTableSettings,
    output: OutputConfig,
) -> anyhow::Result<u64> {
    let reserve = match std::env::var("RUSTIFLOW_VERBS_RESERVE_PER_QUEUE") {
        Ok(value) => value
            .parse::<usize>()
            .context("invalid RUSTIFLOW_VERBS_RESERVE_PER_QUEUE")?,
        Err(std::env::VarError::NotPresent) => 4096,
        Err(error) => return Err(error.into()),
    };
    log::info!("Direct verbs capture on {interface} diverts traffic from the kernel, queues={threads} reserve_per_queue={reserve}");
    let (receiver, queues) = device::open(interface, threads)
        .with_context(|| format!("preparing direct capture on {interface}"))?;
    receiver.misses()?;
    let (exporter, writer) = spawn_output_writer::<T>(output, None)?;
    let result = run_queues(receiver, queues, reserve, settings, exporter).await;
    writer.await??;
    result
}

async fn run_queues<T: Flow>(
    mut receiver: device::Receiver,
    queues: Vec<device::Queue>,
    reserve: usize,
    settings: FlowTableSettings,
    exporter: impl FlowSink<T>,
) -> anyhow::Result<u64> {
    let stopping = super::stop_signals()?;
    let threads = queues.len();
    let latency = std::env::var_os("RUSTIFLOW_REALTIME_STATS")
        .map(|_| Arc::new(CaptureLatency::new(threads, queues[0].clock.offset_us)));
    let (stop, running) = watch::channel(Shutdown::Running);
    let mut tasks = JoinSet::new();
    let (ready, mut started) = tokio::sync::mpsc::channel(threads);
    for (index, queue) in queues.into_iter().enumerate() {
        let latency = latency.clone();
        let running = running.clone();
        let ready = ready.clone();
        let mut table = FlowTable::new(
            settings.active_timeout,
            settings.idle_timeout,
            settings.early_export,
            exporter.shard_output(),
            settings.expiration_check_interval,
        );
        tasks.spawn_blocking(move || {
            let _cpu = affinity::Affinity::pin(index)?;
            table.reserve_flows(reserve)?;
            ready
                .blocking_send(())
                .context("capture cancelled before startup")?;
            drop(ready);
            tokio::runtime::Handle::current()
                .block_on(process(index, queue, table, running, latency))
        });
    }
    drop(ready);
    drop(running);
    let mut initial = 0;
    let mut before = 0;
    let mut shutdown = Shutdown::Abort;
    let result = async {
        for _ in 0..threads {
            if started.recv().await.is_none() {
                return Err(worker_exit(&mut tasks).await);
            }
        }
        initial = receiver.misses()?;
        let mut active = Steering::start(std::slice::from_mut(&mut receiver))?;
        info!("Waiting for Ctrl-C...");
        let result = tokio::select! {
            stop = stopping => stop,
            () = exporter.closed() => Err(anyhow::anyhow!("output writer stopped")),
            error = worker_exit(&mut tasks) => Err(error),
            status = active.monitor() => status,
        };
        before = latency.as_ref().map_or(0, |stats| stats.completed());
        let detached = active.stop();
        if detached.is_ok() {
            shutdown = Shutdown::Drain;
        }
        result.and(detached)
    }
    .await;
    drop(exporter);
    stop.send_replace(shutdown);
    let mut received = 0;
    let mut processed = 0;
    let mut failure = None;
    while let Some(task) = tasks.join_next().await {
        match task
            .context("joining receive worker")
            .and_then(std::convert::identity)
        {
            Ok(totals) => {
                received += totals.frames;
                processed += totals.updates;
            }
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    result?;
    receiver.check()?;
    if let Some(error) = failure {
        return Err(error);
    }
    ensure!(received >= processed, "more updates than completions");
    if let Some(stats) = latency {
        stats.log(before);
    }
    let misses = receiver
        .misses()?
        .checked_sub(initial)
        .context("hardware counter reset")?;
    info!("Verbs received_frames={received}, processed_packets={processed}, port_buffer_misses={misses}");
    Ok(misses)
}

async fn worker_exit(tasks: &mut JoinSet<anyhow::Result<Totals>>) -> anyhow::Error {
    match tasks.join_next().await {
        Some(Ok(Err(error))) => error,
        Some(Err(error)) => error.into(),
        Some(Ok(Ok(_))) | None => anyhow::anyhow!("receive worker stopped unexpectedly"),
    }
}

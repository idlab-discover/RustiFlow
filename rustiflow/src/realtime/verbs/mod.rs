//! Experimental receive path for isolated Tier 2 links. Each hardware
//! queue has one owner and one flow table, with no cross-thread handoff.
mod affinity;
mod age;
mod clock;
mod device;
mod rss;
mod steering;

use crate::{
    args::{OutputConfig, RealtimeArgs},
    output::{domain_outputs, spawn_output_writer, FlowExporter},
};
use anyhow::{ensure, Context, Result};
use log::info;
use std::{future::Future, sync::Arc, time::Duration};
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
    ready: tokio::sync::mpsc::Sender<()>,
    control: watch::Receiver<Shutdown>,
    latency: Option<Arc<CaptureLatency>>,
) -> anyhow::Result<Totals> {
    let mut age_bounds = std::env::var_os("RUSTIFLOW_REALTIME_STATS")
        .filter(|value| value == "bounded")
        .map(|_| age::AgeBounds::default());
    let mut poller = queue.into_poller(index);
    let mut packets = Vec::<PacketFeatures>::with_capacity(device::BATCH);
    let mut canonicalizer = BatchCanonicalizer::new(false);
    let mut totals = Totals::default();
    let mut last = None;
    ensure!(
        poller.poll(&mut packets)? == 0,
        "queue {index} received traffic before attachment"
    );
    ready
        .send(())
        .await
        .context("capture cancelled before startup")?;
    drop(ready);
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
                stats
                    .record_with_clock(index, totals.updates, &packets, || poller.event_clock_us());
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

fn queue_counts(threads: usize, inputs: usize) -> Result<Vec<usize>> {
    ensure!(
        threads >= inputs,
        "need at least one worker per independent input ({inputs}), got {threads}"
    );
    ensure!(
        threads.div_ceil(inputs) <= 32,
        "verbs supports at most 32 queues per interface"
    );
    Ok((0..inputs)
        .map(|i| threads / inputs + usize::from(i < threads % inputs))
        .collect())
}

pub(super) async fn run<T: Flow>(
    args: &RealtimeArgs,
    threads: usize,
    settings: FlowTableSettings,
    output: OutputConfig,
) -> Result<u64> {
    let reserve = match std::env::var("RUSTIFLOW_VERBS_RESERVE_PER_QUEUE") {
        Ok(value) => value
            .parse::<usize>()
            .context("invalid RUSTIFLOW_VERBS_RESERVE_PER_QUEUE")?,
        Err(std::env::VarError::NotPresent) => 4096,
        Err(error) => return Err(error.into()),
    };
    let names = std::iter::once(&args.interface).chain(&args.additional);
    let counts = queue_counts(threads, 1 + args.additional.len())?;
    let mut receivers = Vec::new();
    let mut queues = Vec::new();
    for (input, (name, count)) in names.zip(counts).enumerate() {
        info!("Direct verbs capture on {name} diverts traffic from the kernel, input={input} queues={count} reserve_per_queue={reserve}");
        let (receiver, mut batch) = device::open(name, count)
            .with_context(|| format!("preparing direct capture on {name}"))?;
        receiver.misses()?;
        if args.verify_rss {
            let table = Arc::new(rss::Table::new(count, receiver.layout.rss_slots)?);
            for queue in &mut batch {
                queue.expected = Some(table.clone());
            }
        }
        receivers.push(receiver);
        queues.extend(batch.into_iter().map(|queue| (input, queue)));
    }
    let configs = domain_outputs(output, receivers.len())?;
    let mut writers = Vec::new();
    let result = async {
        let mut exporters = Vec::new();
        for config in configs {
            let (exporter, writer) = spawn_output_writer::<T>(config, None)?;
            writers.push(writer);
            exporters.push(exporter);
        }
        run_queues(args, receivers, queues, reserve, settings, exporters).await
    }
    .await;
    let mut written = Ok(());
    for (domain, writer) in writers.into_iter().enumerate() {
        let finished = writer
            .await
            .context("joining output worker")
            .and_then(std::convert::identity)
            .with_context(|| format!("finishing domain {domain}"));
        if let Err(error) = &finished {
            log::error!("{error:#}");
        }
        written = written.and(finished);
    }
    let misses = result?;
    written?;
    Ok(misses)
}

type Workers = JoinSet<Result<(usize, Totals)>>;

async fn run_queues<T: Flow>(
    args: &RealtimeArgs,
    mut receivers: Vec<device::Receiver>,
    queues: Vec<(usize, device::Queue)>,
    reserve: usize,
    settings: FlowTableSettings,
    exporters: Vec<FlowExporter<T>>,
) -> Result<u64> {
    let stopping = super::stop_signals()?;
    let threads = queues.len();
    let latency = std::env::var_os("RUSTIFLOW_REALTIME_STATS")
        .map(|_| Arc::new(CaptureLatency::new(threads, 0)));
    let (stop, running) = watch::channel(Shutdown::Running);
    let mut tasks = JoinSet::new();
    let (ready, mut started) = tokio::sync::mpsc::channel(threads);
    for (index, (input, queue)) in queues.into_iter().enumerate() {
        let latency = latency.clone();
        let running = running.clone();
        let ready = ready.clone();
        let mut table = FlowTable::new(
            settings.active_timeout,
            settings.idle_timeout,
            settings.early_export,
            exporters[input].shard_output(),
            settings.expiration_check_interval,
        );
        tasks.spawn_blocking(move || {
            let _cpu = affinity::Affinity::pin(index)?;
            table.reserve_flows(reserve)?;
            tokio::runtime::Handle::current()
                .block_on(process(index, queue, table, ready, running, latency))
                .with_context(|| format!("input {input}, worker {index}"))
                .map(|totals| (input, totals))
        });
    }
    drop(ready);
    drop(running);
    let mut outputs = JoinSet::new();
    for (domain, exporter) in exporters.into_iter().enumerate() {
        outputs.spawn(async move {
            exporter.closed().await;
            domain
        });
    }
    let mut initial = Vec::new();
    let ready_status = args.status_json.then(|| {
        serde_json::json!({
            "backend": "verbs",
            "domain": args.domain,
            "verify_rss": args.verify_rss,
            "workers": threads,
            "reserve_per_queue": reserve,
            "inputs": receivers.iter().map(|receiver| &receiver.layout).collect::<Vec<_>>(),
        })
    });
    let mut before = 0;
    let mut shutdown = Shutdown::Abort;
    let result = async {
        let exit = async {
            tokio::select! {
                biased;
                error = worker_exit(&mut tasks) => Err(error),
                writer = outputs.join_next() => match writer {
                    Some(Ok(domain)) => Err(anyhow::anyhow!("domain {domain} output writer stopped")),
                    Some(Err(error)) => Err(error.into()),
                    None => Err(anyhow::anyhow!("no active outputs")),
                },
                stop = stopping => stop,
            }
        };
        tokio::pin!(exit);
        wait_for_workers(&mut exit, &mut started, threads, Duration::from_secs(30)).await?;
        for receiver in &receivers {
            initial.push(receiver.misses()?);
        }
        let mut active = Steering::arm(&mut receivers, &mut exit).await?;
        if let Some(details) = ready_status {
            crate::emit_status("ready", details)?;
        }
        info!("Waiting for Ctrl-C...");
        let result = tokio::select! {
            result = exit => result,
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
    stop.send_replace(shutdown);
    outputs.shutdown().await;
    let mut totals: Vec<_> = receivers.iter().map(|_| Totals::default()).collect();
    let mut failure = None;
    while let Some(task) = tasks.join_next().await {
        match task
            .context("joining receive worker")
            .and_then(std::convert::identity)
        {
            Ok((input, counts)) => {
                totals[input].frames += counts.frames;
                totals[input].updates += counts.updates;
            }
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    result?;
    if let Some(error) = failure {
        return Err(error);
    }
    if let Some(stats) = latency {
        stats.log(before);
    }
    let mut inputs = Vec::new();
    let (mut received, mut processed, mut misses) = (0, 0, 0_u64);
    for (input, receiver) in receivers.iter().enumerate() {
        receiver.check()?;
        let count = receiver
            .misses()?
            .checked_sub(initial[input])
            .context("hardware counter reset")?;
        let Totals { frames, updates } = totals[input];
        ensure!(
            frames >= updates,
            "more updates than completions on input {input}"
        );
        if args.status_json {
            inputs.push(serde_json::json!({
                "input": input,
                "received_frames": frames,
                "processed_packets": updates,
                "port_buffer_misses": count,
            }));
        }
        if receivers.len() > 1 {
            info!("Verbs input={input} received_frames={frames}, processed_packets={updates}, port_buffer_misses={count}");
        }
        received += frames;
        processed += updates;
        misses = misses
            .checked_add(count)
            .context("hardware counter overflow")?;
    }
    if args.status_json {
        crate::emit_status(
            "counters",
            serde_json::json!({
                "inputs": inputs,
                "received_frames": received,
                "processed_packets": processed,
                "port_buffer_misses": misses,
            }),
        )?;
    }
    info!("Verbs received_frames={received}, processed_packets={processed}, port_buffer_misses={misses}");
    ensure!(
        receivers.len() == 1 || misses == 0,
        "capture incomplete, {misses} port buffer misses"
    );
    Ok(misses)
}

async fn check_startup(
    exit: &mut (impl Future<Output = Result<()>> + Unpin),
    setup: impl Future<Output = ()>,
) -> Result<()> {
    tokio::select! {
        biased;
        result = exit => {
            result?;
            anyhow::bail!("capture cancelled before readiness")
        }
        () = setup => Ok(()),
    }
}

async fn wait_for_workers(
    exit: &mut (impl Future<Output = Result<()>> + Unpin),
    started: &mut tokio::sync::mpsc::Receiver<()>,
    threads: usize,
    limit: Duration,
) -> Result<()> {
    let ready = async {
        for _ in 0..threads {
            if started.recv().await.is_none() {
                // A failed worker drops its sender before its join result is visible.
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::time::timeout(limit, check_startup(exit, ready))
        .await
        .context("timed out waiting for receive workers")?
}

async fn worker_exit(tasks: &mut Workers) -> anyhow::Error {
    match tasks.join_next().await {
        Some(Ok(Err(error))) => error,
        Some(Err(error)) => error.into(),
        Some(Ok(Ok(_))) | None => anyhow::anyhow!("receive worker stopped unexpectedly"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancellation_and_failure_take_priority_over_queued_readiness() {
        let (ready, mut started) = tokio::sync::mpsc::channel(1);
        ready.send(()).await.unwrap();
        for (result, expected) in [
            (Ok(()), "capture cancelled before readiness"),
            (Err(anyhow::anyhow!("poll failed")), "poll failed"),
            (Err(anyhow::anyhow!("writer stopped")), "writer stopped"),
        ] {
            let error = wait_for_workers(
                &mut std::future::ready(result),
                &mut started,
                1,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
        assert_eq!(started.len(), 1);
        let mut exit = std::future::pending();
        wait_for_workers(&mut exit, &mut started, 1, Duration::from_secs(1))
            .await
            .unwrap();
        let error = wait_for_workers(&mut exit, &mut started, 1, Duration::ZERO)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "timed out waiting for receive workers");
    }

    #[tokio::test]
    async fn reports_join_error_after_sender_drops() {
        let (ready, mut started) = tokio::sync::mpsc::channel(1);
        drop(ready);
        let mut tasks = Workers::new();
        tasks.spawn(async { anyhow::bail!("first poll failed") });
        let exit = async { Err(worker_exit(&mut tasks).await) };
        tokio::pin!(exit);
        let error = wait_for_workers(&mut exit, &mut started, 1, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "first poll failed");
    }

    #[test]
    fn splits_a_total_budget_without_oversubscribing_or_skipping_ports() {
        assert_eq!(queue_counts(12, 1).unwrap(), [12]);
        assert_eq!(queue_counts(28, 2).unwrap(), [14, 14]);
        assert_eq!(queue_counts(10, 3).unwrap(), [4, 3, 3]);
        assert_eq!(queue_counts(3, 3).unwrap(), [1, 1, 1]);
        assert!(queue_counts(1, 2).is_err());
        assert!(queue_counts(65, 2).is_err());
    }
}

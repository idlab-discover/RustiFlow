use std::ffi::{CStr, CString};

use anyhow::{bail, ensure, Context};
use aya::{
    maps::{MapData, PerCpuArray, RingBuf},
    programs::{
        tc,
        tc::{NlOptions, TcAttach},
        Program, SchedClassifier, TcAttachType, Xdp, XdpMode,
    },
    Ebpf, EbpfLoader,
};
use aya_log::EbpfLogger;
use common::REALTIME_EVENT_QUEUE_COUNT;
use log::{debug, error, info, warn};
use tokio::{io::unix::AsyncFd, task::JoinSet};

use super::{
    ebpf_objects::{ebpf_object_path, INGRESS_EXPERIMENT_OBJECT},
    queue_label,
};

pub(super) const EXPERIMENT_ENV: &str = "RUSTIFLOW_EXPERIMENT_INGRESS";

pub(super) enum Ingress {
    SplitTc,
    Experiment(ExperimentHook),
}

pub(super) enum ExperimentHook {
    SingleTc,
    Xdp(XdpMode),
}

impl Ingress {
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::SplitTc => "tc",
            Self::Experiment(ExperimentHook::SingleTc) => "single-tc",
            Self::Experiment(ExperimentHook::Xdp(mode)) => match mode {
                XdpMode::Skb => "xdp-skb",
                XdpMode::Driver => "xdp-driver",
                XdpMode::Default => "xdp",
                XdpMode::Hardware => "xdp-hardware",
            },
        }
    }

    pub(super) fn select(
        ingress_only: bool,
        experiment: Option<&std::ffi::OsStr>,
    ) -> anyhow::Result<Self> {
        let Some(value) = experiment else {
            return Ok(Self::SplitTc);
        };
        let mode = match value.to_str() {
            Some("single-tc") => ExperimentHook::SingleTc,
            Some("xdp-driver") => ExperimentHook::Xdp(XdpMode::Driver),
            Some("xdp-skb") => ExperimentHook::Xdp(XdpMode::Skb),
            _ => bail!("{EXPERIMENT_ENV} expects verbs, single-tc, xdp-driver, or xdp-skb"),
        };
        ensure!(ingress_only, "{EXPERIMENT_ENV} requires --ingress-only");
        Ok(Self::Experiment(mode))
    }
}

type Sources = Vec<(usize, String, RingBuf<MapData>)>;

#[derive(Default)]
pub(super) struct Capture {
    // Dropping an object detaches its programs.
    programs: Vec<Ebpf>,
    logger_tasks: JoinSet<()>,
    ipv4: Sources,
    ipv6: Sources,
    counters: Vec<RealtimeEbpfCounters>,
}

impl Capture {
    pub(super) fn attach(
        interface: &str,
        ingress_only: bool,
        ingress: Ingress,
    ) -> anyhow::Result<Self> {
        let interface_name = CString::new(interface)
            .with_context(|| format!("interface name {interface:?} contains a NUL byte"))?;
        let overrides = super::ring_sizes::map_overrides(ingress_only)?;
        let mut capture = Self::default();
        match ingress {
            Ingress::SplitTc => {
                capture.add_split_tc(&interface_name, TcAttachType::Ingress, &overrides)?;
                if !ingress_only {
                    capture.add_split_tc(&interface_name, TcAttachType::Egress, &overrides)?;
                }
            }
            Ingress::Experiment(hook) => {
                let mut bpf = load_object(INGRESS_EXPERIMENT_OBJECT, &overrides)?;
                let labels = &["ingress-ipv4", "ingress-ipv6"];
                let counters = match hook {
                    ExperimentHook::SingleTc => {
                        attach_tc(
                            &mut bpf,
                            &interface_name,
                            "dual-stack",
                            TcAttachType::Ingress,
                        )?;
                        RealtimeEbpfCounters::take_tc(&mut bpf, labels)?
                    }
                    ExperimentHook::Xdp(mode) => {
                        attach_xdp(&mut bpf, &interface_name, mode)?;
                        RealtimeEbpfCounters::take(&mut bpf, labels)?
                    }
                };
                capture.ipv4 = take_sources(&mut bpf, "EVENTS_IPV4", "ingress-ipv4")?;
                capture.ipv6 = take_sources(&mut bpf, "EVENTS_IPV6", "ingress-ipv6")?;
                capture.counters.push(counters);
                capture.programs.push(bpf);
            }
        }
        for program in &mut capture.programs {
            spawn_ebpf_logger(program, &mut capture.logger_tasks);
        }
        Ok(capture)
    }

    fn add_split_tc(
        &mut self,
        interface: &CStr,
        attach_type: TcAttachType,
        overrides: &[(String, u32)],
    ) -> anyhow::Result<()> {
        let (label4, label6) = match attach_type {
            TcAttachType::Ingress => ("ingress-ipv4", "ingress-ipv6"),
            TcAttachType::Egress => ("egress-ipv4", "egress-ipv6"),
        };
        let mut ipv4 = load_object("rustiflow-ebpf-ipv4", overrides)?;
        attach_tc(&mut ipv4, interface, "IPv4", attach_type)?;
        let mut ipv6 = load_object("rustiflow-ebpf-ipv6", overrides)?;
        attach_tc(&mut ipv6, interface, "IPv6", attach_type)?;
        self.ipv4
            .splice(0..0, take_sources(&mut ipv4, "EVENTS_IPV4", label4)?);
        self.ipv6
            .splice(0..0, take_sources(&mut ipv6, "EVENTS_IPV6", label6)?);
        self.counters
            .push(RealtimeEbpfCounters::take_tc(&mut ipv4, &[label4])?);
        self.counters
            .push(RealtimeEbpfCounters::take_tc(&mut ipv6, &[label6])?);
        self.programs.extend([ipv4, ipv6]);
        Ok(())
    }

    pub(super) fn take_sources(&mut self) -> (Sources, Sources) {
        (
            std::mem::take(&mut self.ipv4),
            std::mem::take(&mut self.ipv6),
        )
    }

    /// Stop producers before draining rings and reading counters.
    pub(super) fn detach(&mut self) -> anyhow::Result<()> {
        let mut failure = None;
        for bpf in &mut self.programs {
            for (name, program) in bpf.programs_mut() {
                // The ingress experiment object contains both TC and XDP.
                if program.fd().is_err() {
                    continue;
                }
                let result = match program {
                    Program::SchedClassifier(program) => program.unload(),
                    Program::Xdp(program) => program.unload(),
                    _ => continue,
                };
                if let Err(error) = result.with_context(|| format!("detaching {name}")) {
                    if failure.is_some() {
                        error!("{error:#}");
                    } else {
                        failure = Some(error);
                    }
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    pub(super) fn log_totals(&self) -> anyhow::Result<CaptureTotals> {
        let mut totals = CaptureTotals {
            segments: self
                .counters
                .iter()
                .all(|c| c.skb_groups.is_some())
                .then(TcSegments::default),
            ..Default::default()
        };
        for counters in &self.counters {
            counters.log_totals(&mut totals)?;
        }
        Ok(totals)
    }
}

fn load_object(object: &str, overrides: &[(String, u32)]) -> anyhow::Result<Ebpf> {
    let mut loader = EbpfLoader::new();
    for (name, bytes) in overrides {
        loader.map_max_entries(name, *bytes);
    }
    #[cfg(embedded_ebpf)]
    if let Some(bytes) = super::ebpf_objects::embedded(object) {
        info!("Loading embedded {object}");
        return loader
            .load(bytes)
            .with_context(|| format!("loading embedded {object}"));
    }
    let binary_path = ebpf_object_path(object)?;
    info!("Loading eBPF binary {}", binary_path.display());
    loader
        .load_file(&binary_path)
        .with_context(|| format!("Failed to load eBPF binary from {}", binary_path.display()))
}

fn attach_xdp(bpf: &mut Ebpf, interface: &CStr, mode: XdpMode) -> anyhow::Result<()> {
    let program: &mut Xdp = bpf
        .program_mut("xdp_flow_track")
        .context("missing xdp_flow_track program")?
        .try_into()?;
    program
        .load()
        .context("Failed to load passive XDP program")?;
    program.attach(interface, mode).with_context(|| {
        format!(
            "Failed to attach passive XDP in {mode:?} mode on {}",
            interface.to_string_lossy()
        )
    })?;
    info!(
        "Attached passive XDP in {mode:?} mode on {}",
        interface.to_string_lossy()
    );
    Ok(())
}

struct RealtimeEbpfCounters {
    labels: Vec<&'static str>,
    dropped_packets: PerCpuArray<MapData, u64>,
    submitted_events: PerCpuArray<MapData, u64>,
    skb_groups: Option<PerCpuArray<MapData, [u64; 2]>>,
}

#[derive(Default, serde::Serialize)]
pub(super) struct TcSegments {
    grouped_skbs: u64,
    extra_segments: u64,
}

#[derive(Default)]
pub(super) struct CaptureTotals {
    pub(super) submitted: u64,
    pub(super) dropped: u64,
    pub(super) segments: Option<TcSegments>,
}

impl RealtimeEbpfCounters {
    fn take(bpf: &mut Ebpf, labels: &[&'static str]) -> anyhow::Result<Self> {
        let mut take_counter = |name| {
            PerCpuArray::try_from(
                bpf.take_map(name)
                    .with_context(|| format!("missing eBPF counter map {name}"))?,
            )
            .with_context(|| format!("invalid eBPF counter map {name}"))
        };
        Ok(Self {
            labels: labels.to_vec(),
            dropped_packets: take_counter("DROPPED_PACKETS")?,
            submitted_events: take_counter("SUBMITTED_EVENTS")?,
            skb_groups: None,
        })
    }

    fn take_tc(bpf: &mut Ebpf, labels: &[&'static str]) -> anyhow::Result<Self> {
        let mut counters = Self::take(bpf, labels)?;
        if let Some(map) = bpf.take_map("SKB_GROUPS") {
            counters.skb_groups =
                Some(PerCpuArray::try_from(map).context("invalid SKB_GROUPS map")?);
        } else {
            warn!("TC segment counts unavailable for {labels:?}. Update the eBPF objects to detect grouped packets.");
        }
        Ok(counters)
    }

    fn log_totals(&self, totals: &mut CaptureTotals) -> anyhow::Result<()> {
        for (index, &label) in (0..).zip(&self.labels) {
            let dropped = read_per_cpu_counter(&self.dropped_packets, index, label, "dropped")?;
            let submitted =
                read_per_cpu_counter(&self.submitted_events, index, label, "submitted")?;
            totals.submitted += submitted;
            totals.dropped += dropped;
            let matched = submitted + dropped;
            info!(
                "eBPF counters {label}: matched_packets={matched}, submitted_events={submitted}, dropped_packets={dropped}"
            );
            if let Some(groups) = &self.skb_groups {
                let values = groups
                    .get(&index, 0)
                    .with_context(|| format!("reading TC segment counts for {label}"))?;
                let [grouped, extra] = segment_totals(&values, matched)?;
                if let Some(segments) = &mut totals.segments {
                    segments.grouped_skbs = segments
                        .grouped_skbs
                        .checked_add(grouped)
                        .context("group count overflow")?;
                    segments.extra_segments = segments
                        .extra_segments
                        .checked_add(extra)
                        .context("extra segment count overflow")?;
                }
                info!("TC segments {label} grouped_skbs={grouped} extra_segments={extra}");
                if grouped > 0 {
                    warn!("{label} observed {extra} extra segments in {grouped} grouped packets. Packet counts and features reflect TC events. Use a pre-aggregation capture point for wire packets.");
                }
            }
        }
        Ok(())
    }
}

fn segment_totals(values: &[[u64; 2]], matched: u64) -> anyhow::Result<[u64; 2]> {
    let mut groups = 0u64;
    let mut extra = 0u64;
    for &[count, segments] in values {
        ensure!(
            count <= segments && (count == 0) == (segments == 0),
            "invalid TC segment counts"
        );
        groups = groups
            .checked_add(count)
            .context("TC group count overflow")?;
        extra = extra
            .checked_add(segments)
            .context("TC segment count overflow")?;
    }
    ensure!(groups <= matched, "more TC groups than matched events");
    Ok([groups, extra])
}

fn read_per_cpu_counter(
    counter_array: &PerCpuArray<MapData, u64>,
    index: u32,
    label: &str,
    counter_name: &str,
) -> anyhow::Result<u64> {
    let values = counter_array
        .get(&index, 0)
        .with_context(|| format!("reading {counter_name} counter for {label}"))?;
    Ok(values.iter().sum())
}

fn take_sources(bpf: &mut Ebpf, base_name: &str, label: &str) -> anyhow::Result<Sources> {
    (0..REALTIME_EVENT_QUEUE_COUNT)
        .map(|index| {
            let map_name = format!("{base_name}_{index}");
            let ring = RingBuf::try_from(
                bpf.take_map(&map_name)
                    .with_context(|| format!("missing ring buffer map {map_name}"))?,
            )?;
            Ok((index, queue_label(label, index), ring))
        })
        .collect()
}

fn spawn_ebpf_logger(bpf: &mut Ebpf, tasks: &mut JoinSet<()>) {
    let logger = match EbpfLogger::init(bpf) {
        Ok(logger) => logger,
        Err(e) => {
            debug!("eBPF logger unavailable: {e}");
            return;
        }
    };
    // SAFETY: the logger owns the same map fd throughout its AsyncFd lifetime.
    let mut logger = match unsafe { AsyncFd::register(logger) } {
        Ok(logger) => logger,
        Err(e) => {
            error!("Failed to poll the eBPF logger: {e}");
            return;
        }
    };

    tasks.spawn(async move {
        loop {
            let Ok(mut guard) = logger.readable_mut().await else {
                return;
            };
            guard.get_inner_mut().flush();
            guard.clear_ready();
        }
    });
}

fn tc_attach_type_label(tc_attach_type: TcAttachType) -> &'static str {
    match tc_attach_type {
        TcAttachType::Ingress => "ingress",
        TcAttachType::Egress => "egress",
    }
}

fn attach_tc(
    bpf: &mut Ebpf,
    interface_name: &CStr,
    family: &str,
    attach_type: TcAttachType,
) -> anyhow::Result<()> {
    let attach_label = tc_attach_type_label(attach_type);
    let interface = interface_name.to_string_lossy();
    match tc::qdisc_add_clsact(interface_name) {
        Ok(()) => info!("Ensured clsact qdisc on {interface}"),
        Err(e) => debug!("qdisc_add_clsact({interface}): {e:?}"),
    }

    let program: &mut SchedClassifier = bpf
        .program_mut("tc_flow_track")
        .context("missing tc_flow_track classifier")?
        .try_into()?;
    program
        .load()
        .with_context(|| format!("Failed to load {family} tc classifier"))?;
    program
        .attach(
            interface_name,
            TcAttach::Netlink {
                parent: attach_type.into(),
                options: NlOptions::default(),
            },
        )
        .with_context(|| {
            format!("Failed to attach {family} tc classifier to {attach_label} on {interface}")
        })?;
    info!("Attached {family} tc classifier to {attach_label} on {interface}");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_events_and_extra_segments_are_distinct() {
        assert_eq!(segment_totals(&[[0, 0]], 42).unwrap(), [0, 0]);
        let cpus = [[7, 11], [0, 0], [3, 5]];
        assert_eq!(segment_totals(&cpus, 10).unwrap(), [10, 16]);
        assert!(segment_totals(&cpus, 9).is_err());
        assert!(segment_totals(&[[0, 1], [1, 0]], 2).is_err());
        assert!(segment_totals(&[[2, 1]], 2).is_err());
        assert!(segment_totals(&[[1, u64::MAX], [1, 1]], 2).is_err());
    }
}

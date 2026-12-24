use tokio::task::JoinHandle;

use crate::args::{ExportConfig, OutputConfig, RealtimeArgs, ReplayBenchArgs};
use crate::flows::flow::Flow;
use crate::output::FlowSink;

/// Realtime capture depends on Aya/eBPF and is only available on Linux.
pub async fn handle_realtime<T: Flow>(
    args: &RealtimeArgs,
    _num_threads: u8,
    _config: &ExportConfig,
    _output: OutputConfig,
) -> anyhow::Result<u64> {
    anyhow::bail!(
        "Realtime capture on interface {:?} is only supported on Linux",
        args.interface
    )
}

/// The replay benchmark drives the realtime pipeline and decodes eBPF events,
/// so it is only available on Linux.
pub async fn replay_bench<T: Flow>(
    _replay_args: &ReplayBenchArgs,
    _config: &ExportConfig,
    _num_threads: u8,
    _exporter: impl FlowSink<T>,
    _output_task: JoinHandle<anyhow::Result<()>>,
) -> Result<(), anyhow::Error> {
    Err(anyhow::anyhow!(
        "The replay benchmark is only supported on Linux"
    ))
}

mod args;
mod export_profile;
mod flow_key;
mod flow_table;
#[cfg(target_os = "linux")]
mod flow_tui;
mod flows;
mod output;
mod packet_features;
mod pcap;
#[cfg(target_os = "linux")]
mod profiling;
#[cfg(not(target_os = "linux"))]
#[path = "profiling_stub.rs"]
mod profiling;
#[cfg(target_os = "linux")]
mod realtime;
#[cfg(not(target_os = "linux"))]
#[path = "realtime_stub.rs"]
mod realtime;
mod realtime_mode;
mod tests;
mod tui;

use crate::flows::cic_flow::CicFlow;
#[cfg(feature = "gpu-fold")]
use crate::flows::features::biflow::gpu;
#[cfg(feature = "compact-flow")]
use crate::flows::rusti_flow::compact::CompactFlow as RustiFlow;
#[cfg(not(feature = "compact-flow"))]
use crate::flows::rusti_flow::RustiFlow;
use crate::pcap::read_pcap_file;
use crate::realtime::{handle_realtime, replay_bench};
use args::{
    Cli, CliCommand, Commands, ConfigFile, ExportConfig, FlowType, OutputConfig, ReplayBenchArgs,
};
use clap::Parser;
use flows::{
    basic_flow::BasicFlow, cidds_flow::CiddsFlow, custom_flow::CustomFlow, flow::Flow,
    nf_flow::NfFlow, unsw_nb15_flow::UnswNb15Flow,
};
use log::{debug, error, info};
use output::spawn_output_writer;
use profiling::ProfilingSession;
use realtime_mode::{packet_graph_mode, PromiscuousMode};
use std::time::Instant;

use tui::{launch_tui, Config};

const DEFAULT_OFFLINE_THREADS: u8 = 5;
const DEFAULT_REALTIME_THREADS: u8 = 12;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    if std::env::args().len() == 1 {
        // No arguments provided, launch TUI
        let config = launch_tui().await.unwrap_or_else(|e| {
            error!("Error: {:?}", e);
            std::process::exit(1);
        });

        if let Some(config) = config {
            run_with_config(config).await?;
        } else {
            error!("No configuration provided.");
            std::process::exit(1);
        }
    } else {
        let cli = Cli::parse();

        // If a config file is provided, load it
        let (config, output) = if let Some(config_path) = cli.config_file {
            // Try to load config from file
            match confy::load_path::<ConfigFile>(config_path) {
                Ok(cfg_file) => (cfg_file.config, cfg_file.output),
                Err(e) => {
                    error!("Error loading configuration file: {e:?}");
                    std::process::exit(1);
                }
            }
        } else {
            // No config file: build config from CLI arguments
            (
                ExportConfig {
                    features: cli.features.unwrap(),
                    active_timeout: cli.active_timeout,
                    idle_timeout: cli.idle_timeout,
                    early_export: cli.early_export,
                    threads: cli.threads,
                    expiration_check_interval: cli.expiration_check_interval,
                },
                OutputConfig {
                    output: cli.output,
                    export_path: cli.export_path,
                    rotate_mib: cli.rotate_mib,
                    header: cli.header,
                    drop_contaminant_features: cli.drop_contaminant_features,
                    packet_graph: cli.packet_graph,
                },
            )
        };

        match cli.command {
            CliCommand::Capture(command) => {
                run_with_config(Config {
                    config,
                    output,
                    command,
                })
                .await?
            }
            CliCommand::ReplayBench(replay_args) => {
                run_replay_bench(config, output, replay_args).await?
            }
        }
    }
    Ok(())
}

/// Exits when settings that clap and serde cannot check on their own conflict.
fn exit_on_invalid_export_config(config: &ExportConfig) {
    if let Some(early_export) = config.early_export {
        if early_export.get() >= config.active_timeout {
            error!(
                "Early export interval ({early_export} s) must be smaller than the active timeout ({} s)",
                config.active_timeout
            );
            std::process::exit(1);
        }
    }
}

async fn run_replay_bench(
    config: ExportConfig,
    output: OutputConfig,
    replay_args: ReplayBenchArgs,
) -> anyhow::Result<()> {
    exit_on_invalid_export_config(&config);
    #[cfg(feature = "gpu-fold")]
    let mut gpu = gpu::Session::from_env(config.features)?;
    let result = dispatch_replay(config, output, replay_args).await;
    #[cfg(feature = "gpu-fold")]
    gpu.finish()?;
    result
}

async fn dispatch_replay(
    config: ExportConfig,
    output: OutputConfig,
    replay_args: ReplayBenchArgs,
) -> anyhow::Result<()> {
    macro_rules! execute_replay {
        ($flow_ty:ty) => {{
            let (exporter, output_task) = spawn_output_writer::<$flow_ty>(output, None)?;
            replay_bench::<$flow_ty>(
                &replay_args,
                &config,
                resolve_realtime_threads(config.threads),
                exporter,
                output_task,
            )
            .await?;
        }};
    }

    match config.features {
        FlowType::Basic => execute_replay!(BasicFlow),
        FlowType::CIC => execute_replay!(CicFlow),
        FlowType::CIDDS => execute_replay!(CiddsFlow),
        FlowType::Nfstream => execute_replay!(NfFlow),
        FlowType::UnswNb15 => execute_replay!(UnswNb15Flow),
        FlowType::Rustiflow => execute_replay!(RustiFlow),
        FlowType::Custom => execute_replay!(CustomFlow),
    }
    Ok(())
}

async fn run_with_config(config: Config) -> anyhow::Result<()> {
    exit_on_invalid_export_config(&config.config);
    #[cfg(feature = "gpu-fold")]
    let mut gpu = gpu::Session::from_env(config.config.features)?;
    let result = dispatch_capture(config).await;
    #[cfg(feature = "gpu-fold")]
    gpu.finish()?;
    result
}

async fn dispatch_capture(config: Config) -> anyhow::Result<()> {
    // Start the selected command
    match config.command {
        Commands::Realtime {
            interface,
            ingress_only,
            promiscuous,
        } => {
            macro_rules! execute_realtime {
                ($flow_ty:ty) => {{
                    let packet_graph_mode = packet_graph_mode(&config.output);
                    let (exporter, output_task) =
                        spawn_output_writer::<$flow_ty>(config.output, None)?;

                    debug!("Starting realtime processing...");
                    let start = Instant::now();
                    let profiling_session = match ProfilingSession::start_from_env("realtime") {
                        Ok(session) => session,
                        Err(err) => {
                            error!("Error starting profiler: {:?}", err);
                            None
                        }
                    };
                    let result = handle_realtime::<$flow_ty>(
                        &interface,
                        exporter,
                        resolve_realtime_threads(config.config.threads),
                        config.config.active_timeout,
                        config.config.idle_timeout,
                        config.config.early_export,
                        config.config.expiration_check_interval,
                        ingress_only,
                        PromiscuousMode::from_flag(promiscuous),
                        packet_graph_mode,
                    )
                    .await;

                    // Wait for the output task to finish (flush and close the writer)
                    output_task.await??;

                    if let Some(profiling_session) = profiling_session {
                        if let Err(err) = profiling_session.finish() {
                            error!("Error finishing profiler: {:?}", err);
                        }
                    }

                    export_profile::log_summary("realtime");

                    let end = Instant::now();
                    info!(
                        "Duration: {:.4} seconds",
                        end.duration_since(start).as_secs_f64()
                    );

                    let dropped_packets = result?;
                    info!("Total dropped packets: {dropped_packets}");
                }};
            }

            match config.config.features {
                FlowType::Basic => execute_realtime!(BasicFlow),
                FlowType::CIC => execute_realtime!(CicFlow),
                FlowType::CIDDS => execute_realtime!(CiddsFlow),
                FlowType::Nfstream => execute_realtime!(NfFlow),
                FlowType::UnswNb15 => execute_realtime!(UnswNb15Flow),
                FlowType::Rustiflow => execute_realtime!(RustiFlow),
                FlowType::Custom => execute_realtime!(CustomFlow),
            }
        }
        Commands::Pcap { path } => {
            macro_rules! execute_offline {
                ($flow_ty:ty) => {{
                    let threads = resolve_offline_threads(config.config.threads);
                    let (exporter, output_task) =
                        spawn_output_writer::<$flow_ty>(config.output, Some(threads))?;

                    let start = Instant::now();
                    let profiling_session = match ProfilingSession::start_from_env("offline") {
                        Ok(session) => session,
                        Err(err) => {
                            error!("Error starting profiler: {:?}", err);
                            None
                        }
                    };

                    let result = read_pcap_file::<$flow_ty>(
                        &path,
                        exporter,
                        threads,
                        config.config.active_timeout,
                        config.config.idle_timeout,
                        config.config.early_export,
                        config.config.expiration_check_interval,
                    )
                    .await;

                    // Finish the valid prefix before reporting a read error.
                    output_task.await??;

                    export_profile::log_summary("offline");

                    if let Some(profiling_session) = profiling_session {
                        if let Err(err) = profiling_session.finish() {
                            error!("Error finishing profiler: {:?}", err);
                        }
                    }

                    let end = Instant::now();
                    debug!(
                        "Duration: {:?} milliseconds",
                        end.duration_since(start).as_millis()
                    );
                    result?;
                }};
            }

            match config.config.features {
                FlowType::Basic => execute_offline!(BasicFlow),
                FlowType::CIC => execute_offline!(CicFlow),
                FlowType::CIDDS => execute_offline!(CiddsFlow),
                FlowType::Nfstream => execute_offline!(NfFlow),
                FlowType::UnswNb15 => execute_offline!(UnswNb15Flow),
                FlowType::Rustiflow => execute_offline!(RustiFlow),
                FlowType::Custom => execute_offline!(CustomFlow),
            }
        }
    }
    Ok(())
}

fn capped_shards(requested: u8, logical_cpus: usize) -> u8 {
    requested.min(u8::try_from(logical_cpus).unwrap_or(u8::MAX))
}

fn resolve_realtime_threads(config_threads: Option<u8>) -> u8 {
    capped_shards(
        config_threads.unwrap_or(DEFAULT_REALTIME_THREADS),
        num_cpus::get(),
    )
}

fn resolve_offline_threads(config_threads: Option<u8>) -> u8 {
    capped_shards(
        config_threads.unwrap_or(DEFAULT_OFFLINE_THREADS),
        num_cpus::get(),
    )
}

#[cfg(test)]
mod shard_count_tests {
    use super::*;

    #[test]
    fn logical_cpu_cap_preserves_defaults_and_overrides_on_wide_hosts() {
        for cpus in [255, 256, 257, 512, 1024] {
            for requested in [DEFAULT_OFFLINE_THREADS, DEFAULT_REALTIME_THREADS, 200, 255] {
                assert_eq!(capped_shards(requested, cpus), requested);
            }
        }
        assert_eq!(capped_shards(12, 3), 3);
        assert_eq!(capped_shards(0, 256), 0); // rejected by the ingestion path
    }
}

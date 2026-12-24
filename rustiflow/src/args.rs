use anyhow::Context;
use clap::{ArgGroup, Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    num::{NonZeroU64, NonZeroUsize},
};

const fn default_active_timeout() -> u64 {
    3600
}

const fn default_idle_timeout() -> u64 {
    120
}

const fn default_expiration_check_interval() -> u64 {
    60
}

#[derive(Debug, Parser)]
#[clap(author, version, about)]
#[clap(group(ArgGroup::new("cli_group").multiple(true)))]
pub struct Cli {
    /// Load TOML instead of global flags
    #[clap(long, short = 'c', conflicts_with = "cli_group")]
    pub config_file: Option<String>,

    /// Feature set (required without TOML)
    #[clap(
        long,
        short,
        group = "cli_group",
        required_unless_present = "config_file"
    )]
    pub features: Option<FlowType>,

    /// Flow lifetime limit in seconds
    #[clap(long, default_value_t = default_active_timeout(), group = "cli_group")]
    pub active_timeout: u64,

    /// Inactivity limit in seconds
    #[clap(long, default_value_t = default_idle_timeout(), group = "cli_group")]
    pub idle_timeout: u64,

    /// Packet-triggered cumulative snapshots every N seconds (1 ≤ N < active timeout, cause None)
    #[clap(long, group = "cli_group")]
    pub early_export: Option<NonZeroU64>,

    /// Seconds between expiration scans
    #[clap(long, default_value_t = default_expiration_check_interval(), group = "cli_group")]
    pub expiration_check_interval: u64,

    /// Flow workers (default 5 for pcap, 12 otherwise, capped by available CPUs)
    #[clap(long, group = "cli_group")]
    pub threads: Option<u8>,

    /// Export format
    #[clap(long, short, group = "cli_group", default_value = "parquet")]
    pub output: ExportMethodType,

    /// Output file. Explicit paths can overwrite existing files
    #[clap(long, group = "cli_group")]
    pub export_path: Option<String>,

    /// Numbered files with a soft size limit in MiB
    #[clap(long, group = "cli_group")]
    pub rotate_mib: Option<NonZeroU64>,

    /// Show a realtime packet graph during file export
    #[clap(long = "packet-graph", alias = "performance-mode", group = "cli_group", action = clap::ArgAction::SetTrue)]
    pub packet_graph: bool,

    /// Add CSV or console column names
    #[clap(long, action = clap::ArgAction::SetTrue, group = "cli_group")]
    pub header: bool,

    /// Omit raw identifiers from flow exports
    #[clap(long, action = clap::ArgAction::SetTrue, group = "cli_group")]
    pub drop_contaminant_features: bool,

    #[clap(subcommand)]
    pub command: CliCommand,
}

#[derive(Serialize, Deserialize, Debug, Subcommand, Clone, PartialEq, Eq)]
pub enum Commands {
    /// Capture live traffic
    Realtime {
        /// Capture interface
        interface: String,
        /// Skip egress
        #[clap(long, action = clap::ArgAction::SetTrue)]
        ingress_only: bool,
        /// Join promiscuous mode during capture (requires CAP_NET_RAW)
        #[clap(long, action = clap::ArgAction::SetTrue)]
        #[serde(default)]
        promiscuous: bool,
    },

    /// Process a pcap or pcapng file
    Pcap {
        /// Input capture
        path: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum CliCommand {
    #[clap(flatten)]
    Capture(Commands),

    /// Measure throughput and CPU cost with synthetic events (unprivileged, no capture)
    ReplayBench(ReplayBenchArgs),
}

#[derive(Args, Debug)]
pub struct ReplayBenchArgs {
    /// Events to replay
    #[clap(long, default_value = "10000000")]
    pub packets: NonZeroU64,

    /// Uniformly sampled flow count
    #[clap(long, default_value_t = 100_000, value_parser = clap::value_parser!(u32).range(1..=MAX_REPLAY_FLOWS))]
    pub flows: u32,

    /// Concurrent event sources
    #[clap(long, default_value = "8")]
    pub sources: NonZeroUsize,

    /// Events per source before flushing partial batches
    #[clap(long, default_value = "4096")]
    pub drain_burst: NonZeroUsize,

    /// Transport payload bytes
    #[clap(long, default_value_t = 1400, value_parser = clap::value_parser!(u16).range(0..=9000))]
    pub payload_bytes: u16,

    /// Virtual packets/s for timestamps and expiration
    #[clap(long, default_value = "1000000")]
    pub virtual_pps: NonZeroU64,

    /// Replay IPv6 events
    #[clap(long, action = clap::ArgAction::SetTrue)]
    pub ipv6: bool,
}

/// Each replay flow gets its own client address inside 10.0.0.0/8.
pub const MAX_REPLAY_FLOWS: i64 = 1 << 24;

impl fmt::Display for Commands {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Commands::Realtime {
                interface,
                ingress_only,
                promiscuous,
            } => write!(
                f,
                "Realtime/Interface: {interface}/Ingress only: {ingress_only}/Promiscuous: {promiscuous}"
            ),
            Commands::Pcap { path } => write!(f, "Pcap/Path: {}", path),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct ExportConfig {
    pub features: FlowType,
    #[serde(default = "default_active_timeout")]
    pub active_timeout: u64,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout: u64,
    pub early_export: Option<NonZeroU64>,
    #[serde(default = "default_expiration_check_interval")]
    pub expiration_check_interval: u64,
    pub threads: Option<u8>,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct OutputConfig {
    pub output: ExportMethodType,
    pub export_path: Option<String>,
    pub rotate_mib: Option<NonZeroU64>,
    #[serde(default, alias = "performance_mode")]
    pub packet_graph: bool,
    pub header: bool,
    pub drop_contaminant_features: bool,
    #[serde(skip)]
    pub(crate) inputs: Vec<std::sync::Arc<same_file::Handle>>,
}

#[derive(Serialize, Deserialize, clap::ValueEnum, Clone, Debug, Default)]
pub enum ExportMethodType {
    /// Typed Apache Parquet
    #[default]
    Parquet,

    /// Console
    Print,

    /// CSV file
    Csv,
}

#[allow(clippy::upper_case_acronyms)]
#[derive(Serialize, Deserialize, clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowType {
    /// Flow key, timing and expiration
    Basic,

    /// CICFlowMeter-style (100 columns)
    CIC,

    /// CIDDS-style (10 columns)
    CIDDS,

    /// NFStream-inspired (71 columns)
    Nfstream,

    /// UNSW-NB15-inspired (47 columns)
    #[value(name = "unsw-nb15")]
    UnswNb15,

    /// Full set (203 columns)
    Rustiflow,

    /// User-defined schema
    Custom,
}

impl FlowType {
    /// Configuration UI order
    pub const ALL: [FlowType; 7] = [
        FlowType::Basic,
        FlowType::CIC,
        FlowType::CIDDS,
        FlowType::Nfstream,
        FlowType::UnswNb15,
        FlowType::Rustiflow,
        FlowType::Custom,
    ];

    /// CLI spelling for --features
    pub const fn name(self) -> &'static str {
        match self {
            FlowType::Basic => "basic",
            FlowType::CIC => "cic",
            FlowType::CIDDS => "cidds",
            FlowType::Nfstream => "nfstream",
            FlowType::UnswNb15 => "unsw-nb15",
            FlowType::Rustiflow => "rustiflow",
            FlowType::Custom => "custom",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub config: ExportConfig,
    #[serde(default)]
    pub output: OutputConfig,
}

impl ConfigFile {
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let input = std::fs::File::open(path)
            .and_then(same_file::Handle::from_file)
            .with_context(|| format!("Cannot open configuration {path}"))?;
        let contents = std::io::read_to_string(input.as_file())
            .with_context(|| format!("Cannot read configuration {path}"))?;
        let mut settings: Self =
            toml::from_str(&contents).with_context(|| format!("Invalid configuration {path}"))?;
        settings.output.inputs.push(input.into());
        Ok(settings)
    }

    pub fn save(&self, path: &str) -> anyhow::Result<()> {
        let contents = toml::to_string_pretty(self)?;
        if let Some(parent) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, contents)?;
        Ok(())
    }
}

impl Default for ConfigFile {
    fn default() -> Self {
        ConfigFile {
            config: ExportConfig {
                features: FlowType::Basic,
                active_timeout: default_active_timeout(),
                idle_timeout: default_idle_timeout(),
                expiration_check_interval: default_expiration_check_interval(),
                early_export: None,
                threads: None,
            },
            output: OutputConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cli, CliCommand, Commands, FlowType};
    use clap::{error::ErrorKind, Parser, ValueEnum};
    use serde::Deserialize;

    fn parse_capture_command(args: &[&str]) -> Commands {
        let cli = Cli::try_parse_from(
            ["rustiflow", "-f", "basic", "-o", "print"]
                .iter()
                .chain(args),
        )
        .unwrap();
        match cli.command {
            CliCommand::Capture(command) => command,
            CliCommand::ReplayBench(_) => panic!("expected a capture command"),
        }
    }

    #[test]
    fn realtime_promiscuous_is_opt_in() {
        assert_eq!(
            parse_capture_command(&["realtime", "eth1"]),
            Commands::Realtime {
                interface: "eth1".to_owned(),
                ingress_only: false,
                promiscuous: false,
            }
        );
        assert_eq!(
            parse_capture_command(&["realtime", "--promiscuous", "--ingress-only", "eth1"]),
            Commands::Realtime {
                interface: "eth1".to_owned(),
                ingress_only: true,
                promiscuous: true,
            }
        );
    }

    #[test]
    fn saved_realtime_command_without_promiscuous_loads_as_disabled() {
        #[derive(Deserialize)]
        struct Saved {
            command: Commands,
        }
        let saved: Saved =
            toml::from_str("[command.Realtime]\ninterface = \"eth1\"\ningress_only = true\n")
                .unwrap();
        assert_eq!(
            saved.command,
            Commands::Realtime {
                interface: "eth1".to_owned(),
                ingress_only: true,
                promiscuous: false,
            }
        );
    }

    #[test]
    fn flow_type_names_match_the_cli() {
        let cli_names: Vec<String> = FlowType::value_variants()
            .iter()
            .filter_map(ValueEnum::to_possible_value)
            .map(|value| value.get_name().to_owned())
            .collect();
        let tui_names: Vec<String> = FlowType::ALL
            .into_iter()
            .map(|flow_type| flow_type.name().to_owned())
            .collect();

        assert_eq!(tui_names, cli_names);
    }
    #[test]
    fn configuration_cannot_silently_discard_cli_settings() {
        for option in [
            vec!["--threads", "2"],
            vec!["-f", "basic"],
            vec!["--header"],
            vec!["--rotate-mib", "1"],
        ] {
            let args = ["rustiflow", "-c", "config.toml"]
                .into_iter()
                .chain(option)
                .chain(["pcap", "file"]);
            assert_eq!(
                Cli::try_parse_from(args).unwrap_err().kind(),
                ErrorKind::ArgumentConflict
            );
        }
    }

    #[test]
    fn capture_requires_features_without_config() {
        for args in [
            vec!["rustiflow", "pcap", "input.pcap"],
            vec!["rustiflow", "-o", "print", "pcap", "input.pcap"],
        ] {
            assert_eq!(
                Cli::try_parse_from(args).unwrap_err().kind(),
                ErrorKind::MissingRequiredArgument
            );
        }
        for args in [
            vec!["rustiflow", "-f", "basic", "pcap", "input.pcap"],
            vec!["rustiflow", "-c", "config.toml", "pcap", "input.pcap"],
            vec![
                "rustiflow",
                "-f",
                "basic",
                "-o",
                "print",
                "pcap",
                "input.pcap",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }
    }
}

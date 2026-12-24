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
    /// TOML settings in place of global CLI options
    #[clap(long, short = 'c', conflicts_with = "cli_group")]
    pub config_file: Option<String>,

    /// The feature set to use (required if no config file is provided)
    #[clap(
        long,
        short,
        group = "cli_group",
        required_unless_present = "config_file"
    )]
    pub features: Option<FlowType>,

    /// The maximum time a flow is allowed to last in seconds (optional)
    #[clap(long, default_value_t = default_active_timeout(), group = "cli_group")]
    pub active_timeout: u64,

    /// The maximum time with no packets for a flow in seconds (optional)
    #[clap(long, default_value_t = default_idle_timeout(), group = "cli_group")]
    pub idle_timeout: u64,

    /// Export a cumulative snapshot of each open flow every N seconds after its
    /// first packet (optional; must be at least 1 and smaller than the active timeout).
    /// Snapshots are triggered by packets and have flow_expire_cause None
    #[clap(long, group = "cli_group")]
    pub early_export: Option<NonZeroU64>,

    /// Interval (in seconds) for checking and expiring flows in the flowtable.
    /// This represents how often the flowtable should be scanned to remove inactive flows.
    #[clap(long, default_value_t = default_expiration_check_interval(), group = "cli_group")]
    pub expiration_check_interval: u64,

    /// Flow workers (optional)
    /// (default: realtime and replay use 12, pcap uses 5, all capped at available logical CPUs)
    #[clap(long, group = "cli_group")]
    pub threads: Option<u8>,

    /// Output method (default: parquet)
    #[clap(long, short, group = "cli_group", default_value = "parquet")]
    pub output: ExportMethodType,

    /// Output file path (defaults to output.parquet or output.csv, without overwriting)
    #[clap(long, group = "cli_group")]
    pub export_path: Option<String>,

    /// Rotate CSV or Parquet into numbered files at a soft size target in MiB
    #[clap(long, group = "cli_group")]
    pub rotate_mib: Option<NonZeroU64>,

    /// Enable the realtime packet graph when exporting to a file
    #[clap(long = "packet-graph", alias = "performance-mode", group = "cli_group", action = clap::ArgAction::SetTrue)]
    pub packet_graph: bool,

    /// Include the header in CSV or console output
    #[clap(long, action = clap::ArgAction::SetTrue, group = "cli_group")]
    pub header: bool,

    /// Whether to drop contaminant features
    #[clap(long, action = clap::ArgAction::SetTrue, group = "cli_group")]
    pub drop_contaminant_features: bool,

    /// Subcommands (Real-time, Pcap or the replay benchmark)
    #[clap(subcommand)]
    pub command: CliCommand,
}

#[derive(Serialize, Deserialize, Debug, Subcommand, Clone, PartialEq, Eq)]
pub enum Commands {
    /// Real-time feature extraction
    Realtime {
        /// The network interface to capture packets from
        interface: String,
        /// Whether to capture only ingress packets
        #[clap(long, action = clap::ArgAction::SetTrue)]
        ingress_only: bool,
        /// Hold the interface in promiscuous mode while capturing, for taps,
        /// SPAN/mirror ports and backbone links (needs CAP_NET_RAW)
        #[clap(long, action = clap::ArgAction::SetTrue)]
        #[serde(default)]
        promiscuous: bool,
    },

    /// Feature extraction from a pcap file
    Pcap {
        /// The relative path to the pcap file
        path: String,
    },
}

// Command-line subcommands: the capture modes plus developer benchmarks that
// the TUI and configuration files do not offer. A plain comment, because clap
// would use a doc comment as the program description.
#[derive(Debug, Subcommand)]
pub enum CliCommand {
    #[clap(flatten)]
    Capture(Commands),

    /// Benchmark the realtime userspace pipeline with synthetic eBPF events
    /// (no capture, no root needed). Prints throughput and CPU time per packet
    ReplayBench(ReplayBenchArgs),
}

#[derive(Args, Debug)]
pub struct ReplayBenchArgs {
    /// Number of events to replay
    #[clap(long, default_value = "10000000")]
    pub packets: NonZeroU64,

    /// Number of concurrent flows; each event picks one uniformly at random
    #[clap(long, default_value_t = 100_000, value_parser = clap::value_parser!(u32).range(1..=MAX_REPLAY_FLOWS))]
    pub flows: u32,

    /// Number of event sources drained in parallel, like the per-family rings
    #[clap(long, default_value = "8")]
    pub sources: NonZeroUsize,

    /// Events drained per source before its partial batches are flushed, like
    /// one ring wakeup
    #[clap(long, default_value = "4096")]
    pub drain_burst: NonZeroUsize,

    /// Transport payload bytes per packet
    #[clap(long, default_value_t = 1400, value_parser = clap::value_parser!(u16).range(0..=9000))]
    pub payload_bytes: u16,

    /// Packet rate used to space event timestamps; sets the virtual time seen by
    /// timeouts, expiration checks and early export
    #[clap(long, default_value = "1000000")]
    pub virtual_pps: NonZeroU64,

    /// Generate IPv6 events instead of IPv4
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
    /// Write a typed Apache Parquet file
    #[default]
    Parquet,

    /// The output will be printed to the console
    Print,

    /// The output will be written to a CSV file
    Csv,
}

#[allow(clippy::upper_case_acronyms)]
#[derive(Serialize, Deserialize, clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowType {
    /// A basic flow that stores the basic features of a flow.
    Basic,

    /// Represents the CIC Flow, giving 100 features.
    CIC,

    /// Represents the CIDDS Flow, giving 10 features.
    CIDDS,

    /// Represents a nfstream inspired flow, giving 71 features.
    Nfstream,

    /// UNSW-NB15-inspired features.
    #[value(name = "unsw-nb15")]
    UnswNb15,

    /// Represents the Rusti Flow, giving 203 features.
    Rustiflow,

    /// Represents a flow that you can implement yourself.
    Custom,
}

impl FlowType {
    /// Every flow type, in the order the config TUI lists them.
    pub const ALL: [FlowType; 7] = [
        FlowType::Basic,
        FlowType::CIC,
        FlowType::CIDDS,
        FlowType::Nfstream,
        FlowType::UnswNb15,
        FlowType::Rustiflow,
        FlowType::Custom,
    ];

    /// The name accepted by `--features`, as clap's `ValueEnum` derives it.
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

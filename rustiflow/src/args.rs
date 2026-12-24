use anyhow::Context;
use clap::{error::ErrorKind, ArgGroup, Args, CommandFactory, FromArgMatches, Parser, Subcommand};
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
    #[clap(flatten)]
    pub settings: Settings,
    #[clap(subcommand)]
    pub command: CliCommand,
}

#[derive(Debug, Args)]
pub struct Settings {
    /// Load TOML instead of global flags
    #[clap(long, short = 'c', conflicts_with = "cli_group")]
    config_file: Option<String>,

    /// Feature set for capture or replay (required without TOML)
    #[clap(long, short, group = "cli_group")]
    features: Option<FlowType>,

    /// Flow lifetime limit in seconds
    #[clap(long, default_value_t = default_active_timeout(), group = "cli_group")]
    active_timeout: u64,

    /// Inactivity limit in seconds
    #[clap(long, default_value_t = default_idle_timeout(), group = "cli_group")]
    idle_timeout: u64,

    /// Packet-triggered cumulative snapshots every N seconds (1 ≤ N < active timeout, cause None)
    #[clap(long, group = "cli_group")]
    early_export: Option<NonZeroU64>,

    /// Seconds between expiration scans
    #[clap(long, default_value_t = default_expiration_check_interval(), group = "cli_group")]
    expiration_check_interval: u64,

    /// Total flow workers (default 5 for pcap or 12 per live domain, capped by available CPUs)
    #[clap(long, group = "cli_group")]
    threads: Option<u8>,

    /// Export format
    #[clap(long, short, group = "cli_group", default_value = "parquet")]
    output: ExportMethodType,

    /// Output file or new directory for independent ports. Explicit file paths can overwrite files
    #[clap(long, group = "cli_group")]
    export_path: Option<String>,

    /// Numbered files with a soft size limit in MiB
    #[clap(long, group = "cli_group")]
    rotate_mib: Option<NonZeroU64>,

    /// Show a realtime packet graph during file export
    #[clap(long = "packet-graph", alias = "performance-mode", group = "cli_group", action = clap::ArgAction::SetTrue)]
    packet_graph: bool,

    /// Add CSV or console column names
    #[clap(long, action = clap::ArgAction::SetTrue, group = "cli_group")]
    header: bool,

    /// Omit raw identifiers from flow exports
    #[clap(long, action = clap::ArgAction::SetTrue, group = "cli_group")]
    drop_contaminant_features: bool,
}

impl Settings {
    pub fn load(self) -> anyhow::Result<ConfigFile> {
        if let Some(path) = self.config_file {
            return ConfigFile::load(&path);
        }
        Ok(ConfigFile {
            config: ExportConfig {
                features: self.features.context("missing feature set")?,
                active_timeout: self.active_timeout,
                idle_timeout: self.idle_timeout,
                early_export: self.early_export,
                threads: self.threads,
                expiration_check_interval: self.expiration_check_interval,
            },
            output: OutputConfig {
                output: self.output,
                export_path: self.export_path,
                rotate_mib: self.rotate_mib,
                header: self.header,
                drop_contaminant_features: self.drop_contaminant_features,
                packet_graph: self.packet_graph,
                inputs: Vec::new(),
            },
        })
    }
}

impl Cli {
    pub fn from_args<I, S>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = S>,
        S: Into<std::ffi::OsString> + Clone,
    {
        let mut command = Self::command();
        let mut matches = command.try_get_matches_from_mut(args)?;
        if matches.subcommand_name() == Some("inspect") {
            if matches.contains_id("config_file") || matches.contains_id("cli_group") {
                return Err(command.error(
                    ErrorKind::ArgumentConflict,
                    "inspect does not use capture settings",
                ));
            }
        } else if !matches.contains_id("config_file") && !matches.contains_id("features") {
            return Err(command.error(
                ErrorKind::MissingRequiredArgument,
                "specify --features or --config-file for capture and replay",
            ));
        }
        Self::from_arg_matches_mut(&mut matches)
    }
}

#[derive(Serialize, Deserialize, clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// Linux traffic control (default)
    Tc,
    /// Divert ingress from the kernel on isolated mlx5 links
    Verbs,
}

#[derive(Serialize, Deserialize, clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    /// Separate flows and output files per interface
    Independent,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default, Args)]
pub struct RealtimeArgs {
    /// Capture interface
    pub interface: String,

    /// Emit lifecycle events as JSON lines on stdout (requires file output)
    #[arg(long)]
    #[serde(skip)]
    pub status_json: bool,

    /// Check RSS ownership of each decoded packet on direct verbs
    #[arg(long)]
    #[serde(default)]
    pub verify_rss: bool,

    /// Additional isolated inputs (requires --backend verbs and --domain)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[arg(value_name = "MORE_INTERFACES")]
    pub additional: Vec<String>,

    /// How multiple interfaces share flow state
    #[arg(long)]
    pub domain: Option<Domain>,

    /// Select packet acquisition
    #[arg(long)]
    pub backend: Option<Backend>,

    /// Skip egress (implicit for --backend verbs)
    #[arg(long)]
    pub ingress_only: bool,

    /// Join promiscuous mode during capture (requires CAP_NET_RAW)
    #[arg(long)]
    #[serde(default)]
    pub promiscuous: bool,
}

#[derive(Serialize, Deserialize, Debug, Subcommand, Clone, PartialEq, Eq)]
pub enum Commands {
    /// Capture live traffic
    Realtime(RealtimeArgs),

    /// Process a pcap or pcapng file
    Pcap {
        /// Input capture
        path: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// List Linux interfaces and capture capabilities without starting capture
    Inspect {
        /// Restrict discovery to these interfaces
        interfaces: Vec<String>,
        /// Print machine-readable inventory
        #[arg(long)]
        json: bool,
    },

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
            Commands::Realtime(args) => {
                let RealtimeArgs {
                    interface,
                    ingress_only,
                    promiscuous,
                    backend,
                    additional,
                    domain,
                    ..
                } = args;
                write!(f, "Realtime/Interface: {interface}/Ingress only: {ingress_only}/Promiscuous: {promiscuous}")?;
                if let Some(backend) = backend {
                    write!(f, "/Backend: {backend:?}")?;
                }
                if let Some(domain) = domain {
                    write!(f, "/Domain: {domain:?}/Additional: {additional:?}")?;
                }
                Ok(())
            }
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
    use super::{Backend, Cli, CliCommand, Commands, Domain, FlowType, RealtimeArgs};
    use clap::{error::ErrorKind, ValueEnum};
    use serde::Deserialize;

    fn parse_capture_command(args: &[&str]) -> Commands {
        let cli = Cli::from_args(
            ["rustiflow", "-f", "basic", "-o", "print"]
                .iter()
                .chain(args),
        )
        .unwrap();
        match cli.command {
            CliCommand::Capture(command) => command,
            CliCommand::ReplayBench(_) | CliCommand::Inspect { .. } => {
                panic!("expected a capture command")
            }
        }
    }

    #[test]
    fn realtime_promiscuous_is_opt_in() {
        assert_eq!(
            parse_capture_command(&["realtime", "eth1"]),
            Commands::Realtime(RealtimeArgs {
                interface: "eth1".to_owned(),
                ingress_only: false,
                promiscuous: false,
                ..Default::default()
            })
        );
        assert_eq!(
            parse_capture_command(&["realtime", "--promiscuous", "--ingress-only", "eth1"]),
            Commands::Realtime(RealtimeArgs {
                interface: "eth1".to_owned(),
                ingress_only: true,
                promiscuous: true,
                ..Default::default()
            })
        );
    }

    #[test]
    fn explicit_verbs_selects_the_named_device() {
        assert_eq!(
            parse_capture_command(&["realtime", "--backend", "verbs", "data1"]),
            Commands::Realtime(RealtimeArgs {
                interface: "data1".into(),
                backend: Some(Backend::Verbs),
                ..Default::default()
            })
        );
    }

    #[test]
    fn keeps_declared_port_order() {
        let expected = Commands::Realtime(RealtimeArgs {
            interface: "p2".into(),
            additional: vec!["p0".into(), "p1".into()],
            backend: Some(Backend::Verbs),
            domain: Some(Domain::Independent),
            ..Default::default()
        });
        assert_eq!(
            parse_capture_command(&[
                "realtime",
                "p2",
                "--backend",
                "verbs",
                "--domain",
                "independent",
                "p0",
                "p1"
            ]),
            expected
        );
        let value = toml::to_string(&expected).unwrap();
        assert_eq!(toml::from_str::<Commands>(&value).unwrap(), expected);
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
            Commands::Realtime(RealtimeArgs {
                interface: "eth1".to_owned(),
                ingress_only: true,
                promiscuous: false,
                ..Default::default()
            })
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
                Cli::from_args(args).unwrap_err().kind(),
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
                Cli::from_args(args).unwrap_err().kind(),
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
            assert!(Cli::from_args(args).is_ok());
        }
    }

    #[test]
    fn inspect_takes_only_selection_and_display_options() {
        let cli = Cli::from_args(["rustiflow", "inspect", "p1", "--json", "p0"]).unwrap();
        let CliCommand::Inspect { interfaces, json } = cli.command else {
            panic!("expected inspection")
        };
        assert_eq!(
            (interfaces, json),
            (vec!["p1".to_owned(), "p0".to_owned()], true)
        );
        for flag in [
            vec!["-c", "missing"],
            vec!["-o", "parquet"],
            vec!["--header"],
            vec!["-f", "basic"],
        ] {
            let args = ["rustiflow"].into_iter().chain(flag).chain(["inspect"]);
            assert_eq!(
                Cli::from_args(args).unwrap_err().kind(),
                ErrorKind::ArgumentConflict
            );
        }
    }
}

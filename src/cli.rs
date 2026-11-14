use clap::{Parser, Subcommand, ValueEnum};
use mergen::{model::Profile, scope::Scope};
use serde_json::json;
use std::{fs, num::NonZeroU16, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(version, about = "MERGEN laboratory pilot")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Doctor,
    Setup {
        #[arg(long)]
        yes: bool,
    },
    Scan {
        /// Add this target to the scope file's allow list.
        #[arg(required_unless_present = "scope")]
        target: Option<String>,
        #[arg(long)]
        scope: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "standard")]
        profile: Profile,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        insecure_tls: bool,
        #[arg(long, value_delimiter = ',')]
        ports: Vec<NonZeroU16>,
        #[arg(long)]
        wordlist: Option<PathBuf>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=5))]
        http_rate: Option<u32>,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1800))]
        task_timeout: Option<u32>,
    },
    Scans {
        #[command(subcommand)]
        command: ScansCommand,
    },
    Report {
        scan_id: String,
        #[arg(long, value_enum, default_value = "json")]
        format: Format,
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ScansCommand {
    List,
    Show { scan_id: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Json,
}

pub fn run_cli() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            eprintln!("mergen: {message}");
            ExitCode::from(code)
        }
    }
}

fn run(command: Command) -> Result<(), (u8, String)> {
    let unavailable = |name: &str| (2, format!("{name} is unavailable in P0"));
    match command {
        Command::Scan {
            target,
            scope,
            profile,
            dry_run,
            insecure_tls,
            mut ports,
            wordlist,
            http_rate,
            task_timeout,
            ..
        } => {
            let scope_toml = scope
                .map(fs::read_to_string)
                .transpose()
                .map_err(|error| (2, format!("cannot read scope file: {error}")))?;
            let scope = Scope::parse(target.as_deref(), scope_toml.as_deref())
                .map_err(|error| (2, error.to_string()))?;
            ports.sort_unstable();
            ports.dedup();
            if let Some(path) = &wordlist {
                let is_file = fs::metadata(path).is_ok_and(|metadata| metadata.is_file());
                if !is_file {
                    return Err((2, "wordlist must refer to a local file".into()));
                }
            }
            if !dry_run {
                return Err(unavailable("scan execution"));
            }
            let mut limits = profile.limits();
            if let Some(rate) = http_rate {
                limits.http_requests_per_second = rate;
            }
            if let Some(timeout) = task_timeout {
                limits.port_discovery_seconds = limits.port_discovery_seconds.min(timeout);
                limits.service_detection_seconds = limits.service_detection_seconds.min(timeout);
                limits.directory_seconds = limits.directory_seconds.min(timeout);
            }
            let preview = json!({
                "stage": "P0",
                "scope": scope,
                "profile": profile,
                "limits": limits,
                "port_override": ports,
                "wordlist_override": wordlist,
                "insecure_tls": insecure_tls,
                "execution_available": false,
                "planned_stages": {
                    "port_discovery": !scope.network.is_empty(),
                    "service_detection": "requires discovered TCP ports",
                    "http_verification": "requires web scope and an authorized web target",
                    "directory_discovery": limits.directory_depth.map(|_| "requires verified HTTP"),
                },
            });
            println!("{preview:#}");
            Ok(())
        }
        Command::Doctor => Err(unavailable("doctor")),
        Command::Setup { .. } => Err(unavailable("setup")),
        Command::Scans { .. } => Err(unavailable("scan history")),
        Command::Report { .. } => Err(unavailable("report export")),
    }
}

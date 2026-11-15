use clap::{Parser, Subcommand, ValueEnum};
use mergen::{
    model::Profile,
    report::{export_json, write_json},
    scope::Scope,
    store::Store,
};
use serde_json::json;
use std::{
    env, fs,
    io::{self, Write},
    num::NonZeroU16,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

type CliError = (u8, String);

#[derive(Parser)]
#[command(version, about = "MERGEN laboratory pilot")]
struct Cli {
    /// Override the local scan history directory.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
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
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            let message: String = message
                .chars()
                .map(|character| {
                    if character.is_control() {
                        ' '
                    } else {
                        character
                    }
                })
                .collect();
            eprintln!("mergen: {message}");
            ExitCode::from(code)
        }
    }
}

fn run(Cli { command, data_dir }: Cli) -> Result<(), CliError> {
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
        Command::Scans {
            command: ScansCommand::List,
        } => {
            let store = open_history(data_dir)?;
            let scans = store.list().map_err(runtime)?;
            let mut stdout = io::stdout().lock();
            serde_json::to_writer_pretty(&mut stdout, &scans).map_err(runtime)?;
            writeln!(stdout).map_err(runtime)
        }
        Command::Scans {
            command: ScansCommand::Show { scan_id },
        } => show_report(data_dir, &scan_id, None),
        Command::Report {
            scan_id, output, ..
        } => show_report(data_dir, &scan_id, output.as_deref()),
    }
}

fn runtime(error: impl std::fmt::Display) -> CliError {
    (1, error.to_string())
}

fn show_report(
    data_dir: Option<PathBuf>,
    scan_id: &str,
    output: Option<&Path>,
) -> Result<(), CliError> {
    if scan_id.trim().is_empty() || scan_id.chars().any(char::is_control) {
        return Err((2, "invalid scan ID".into()));
    }
    let store = open_history(data_dir)?;
    let report = store
        .load(scan_id)
        .map_err(runtime)?
        .ok_or_else(|| (2, format!("scan ID {scan_id:?} was not found")))?;
    match output {
        Some(path) => export_json(&report, path),
        None => write_json(&report, io::stdout().lock()),
    }
    .map_err(runtime)
}

fn open_history(data_dir: Option<PathBuf>) -> Result<Store, CliError> {
    let directory = match data_dir {
        Some(path) => path,
        None => match env::var_os("XDG_DATA_HOME").filter(|path| !path.is_empty()) {
            Some(path) => absolute_env_path(path, "XDG_DATA_HOME")?.join("mergen"),
            None => {
                let home = env::var_os("HOME")
                    .ok_or_else(|| (2, "set HOME, XDG_DATA_HOME, or --data-dir".into()))?;
                absolute_env_path(home, "HOME")?.join(".local/share/mergen")
            }
        },
    };
    if let Some(parent) = directory
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(runtime)?;
    }
    let mut store = Store::open(&directory)
        .map_err(|error| (1, format!("cannot open scan history: {error}")))?;
    let now = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(runtime)?;
    store.recover_interrupted(&now).map_err(runtime)?;
    Ok(store)
}

fn absolute_env_path(path: std::ffi::OsString, name: &str) -> Result<PathBuf, CliError> {
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err((2, format!("{name} must be an absolute path")));
    }
    Ok(path)
}

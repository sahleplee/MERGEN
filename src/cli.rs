use clap::{Parser, Subcommand, ValueEnum};
use mergen::{
    doctor,
    model::Profile,
    report::{export_json, write_json},
    scan::{self, ScanOptions},
    scope::Scope,
    setup::{self, SetupOptions},
    store::Store,
};
use serde_json::json;
use std::{
    env, fs,
    io::{self, IsTerminal, Write},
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
        #[arg(long)]
        dry_run: bool,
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
            yes,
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
            let mut limits = profile.limits();
            if let Some(rate) = http_rate {
                limits.http_requests_per_second = rate;
            }
            if let Some(timeout) = task_timeout {
                limits.port_discovery_seconds = limits.port_discovery_seconds.min(timeout);
                limits.service_detection_seconds = limits.service_detection_seconds.min(timeout);
                limits.directory_seconds = limits.directory_seconds.min(timeout);
            }
            if !dry_run {
                let data_directory = history_directory(data_dir)?;
                let options = ScanOptions {
                    scope,
                    profile,
                    ports: ports.iter().map(|port| port.get()).collect(),
                    timeout: std::time::Duration::from_secs(u64::from(
                        task_timeout.unwrap_or(limits.port_discovery_seconds),
                    )),
                    insecure_tls,
                    http_rate: limits.http_requests_per_second,
                    wordlist: wordlist.clone(),
                    data_directory: data_directory.clone(),
                };
                scan::validate(&options).map_err(|error| (2, error))?;
                println!(
                    "Approved scope: {}",
                    serde_json::to_string(&options.scope).map_err(runtime)?
                );
                if matches!(profile, Profile::Standard) {
                    println!(
                        "Directory wordlist: {} (captured once after confirmation, then filtered per task by scope and depth)",
                        options.wordlist.as_ref().map_or_else(
                            || "bundled pinned SecLists list".into(),
                            |path| path.display().to_string()
                        )
                    );
                }
                println!(
                    "P3 scan: IPv4 targets={}, web identities={}, profile={:?}, origin budget={}s, native HTTP rate={}/s, active network tasks=1; scoped DNS pins, TLS verification={}, redirects/proxies=off. Standard uses Feroxbuster: one normal base GET plus two user-approved additional startup control GETs per directory task, then selected word rate {}/s; native recursion depth <=2; one-second phase barriers.",
                    options.scope.network.len(),
                    options.scope.web.len(),
                    profile,
                    options.timeout.as_secs().min(1800),
                    options.http_rate,
                    !insecure_tls,
                    options.http_rate,
                );
                if !yes {
                    if !io::stdin().is_terminal() {
                        return Err((2, "non-interactive scans require --yes".into()));
                    }
                    print!("Start this scan? [y/N] ");
                    io::stdout().flush().map_err(runtime)?;
                    let mut answer = String::new();
                    io::stdin().read_line(&mut answer).map_err(runtime)?;
                    if !matches!(answer.trim(), "y" | "Y" | "yes" | "YES") {
                        return Err((130, "scan declined".into()));
                    }
                }
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .map_err(runtime)?;
                return match runtime.block_on(scan::execute(options)) {
                    Ok(0) => Ok(()),
                    Ok(code) => Err((code, "scan ended with a non-success status".into())),
                    Err(error) => Err(error),
                };
            }
            let execution_available = (!scope.network.is_empty() || ports.is_empty())
                && (!matches!(profile, Profile::Quick) || wordlist.is_none());
            let mut available_modules = Vec::new();
            if !scope.network.is_empty() {
                available_modules.extend(["rustscan_port_discovery", "nmap_service_detection"]);
            }
            available_modules.extend(["dns_preparation", "http_verification"]);
            if matches!(profile, Profile::Standard) {
                available_modules.push("directory_discovery");
            }
            let effective_ports =
                scan::discovery_ports(profile, &ports.iter().map(|port| port.get()).collect());
            let preview_argv: Vec<_> = scope
                .network
                .iter()
                .map(|target| scan::preview_args(*target, &effective_ports))
                .collect();
            let preview = json!({
                "stage": "P3 scoped discovery",
                "scope": scope,
                "profile": profile,
                "limits": limits,
                "port_override": ports,
                "wordlist_override": wordlist,
                "insecure_tls": insecure_tls,
                "discovery_port_count": effective_ports.len(),
                "active_network_tasks": 1,
                "execution_available": execution_available,
                "available_modules": available_modules,
                "execution_limit": "IPv4 discovery and probed-service HTTP verification; explicit URL/hostname scope grants only web requests, never TCP discovery",
                "runtime_checks": "Tool versions, DNS IPv4 pins and required isolation are checked only after confirmation; dry-run makes no connections",
                "argv_preview": preview_argv,
                "planned_stages": {
                    "port_discovery": !scope.network.is_empty(),
                    "service_detection": "requires discovered TCP ports",
                    "http_verification": "explicit web targets or HTTP(S) services supported by Nmap probed evidence",
                    "directory_discovery": matches!(profile, Profile::Standard),
                    "ferox_startup": "one normal base GET plus two additional startup control GETs per task; subsequent words use selected rate",
                    "http_budget": "one origin deadline, native request pacing, one-second barriers before and after Ferox, depth at most two subdirectory levels",
                },
            });
            println!("{preview:#}");
            Ok(())
        }
        Command::Doctor => {
            let data_directory = history_directory(data_dir)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(runtime)?;
            let report = rt.block_on(doctor::run(&data_directory)).map_err(runtime)?;
            let mut stdout = io::stdout().lock();
            serde_json::to_writer_pretty(&mut stdout, &report).map_err(runtime)?;
            writeln!(stdout).map_err(runtime)?;
            if report.ok {
                Ok(())
            } else {
                Err((2, "doctor found missing or invalid prerequisites".into()))
            }
        }
        Command::Setup { yes, dry_run } => {
            let data_directory = history_directory(data_dir)?;
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(runtime)?;
            match rt.block_on(setup::execute(SetupOptions {
                data_directory,
                yes,
                dry_run,
            })) {
                Ok(0) => Ok(()),
                Ok(code) => Err((code, "setup did not complete cleanly".into())),
                Err(error) => Err(error),
            }
        }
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
    let directory = history_directory(data_dir)?;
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

fn history_directory(data_dir: Option<PathBuf>) -> Result<PathBuf, CliError> {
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
    Ok(directory)
}

fn absolute_env_path(path: std::ffi::OsString, name: &str) -> Result<PathBuf, CliError> {
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return Err((2, format!("{name} must be an absolute path")));
    }
    Ok(path)
}

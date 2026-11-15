use crate::{
    adapters::nmap::parse_nmap_xml,
    model::{
        Evidence, ExecutionMetadata, Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus,
        Task, TaskStatus,
    },
    runner::{self, RunSpec, Termination},
    scope::Scope,
    store::Store,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    fs, io,
    net::Ipv4Addr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::Builder;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const OUTPUT_LIMIT: u64 = 8 * 1024 * 1024;
const VERSION_LIMIT: u64 = 64 * 1024;
const MODULE: &str = "nmap_service_detection";
const REASON: &str =
    "explicit-port Nmap service detection only; port/web discovery not yet available";
type ScanError = (u8, String);

pub struct ScanOptions {
    pub scope: Scope,
    pub profile: Profile,
    pub ports: BTreeSet<u16>,
    pub timeout: Duration,
    pub insecure_tls: bool,
    pub data_directory: PathBuf,
}

pub fn validate(options: &ScanOptions) -> Result<Ipv4Addr, String> {
    if !options.scope.web.is_empty() || options.scope.network.len() != 1 {
        return Err("live P1 scans require exactly one IPv4 target and no web target".into());
    }
    if options.ports.is_empty() || options.ports.contains(&0) {
        return Err("live P1 scans require explicit TCP ports".into());
    }
    Ok(*options
        .scope
        .network
        .iter()
        .next()
        .expect("one target checked"))
}

pub fn preview_program() -> String {
    find_nmap().map_or_else(|| "nmap".into(), |path| path.display().to_string())
}

pub fn preview_args(target: Ipv4Addr, ports: &BTreeSet<u16>) -> Vec<String> {
    nmap_args(target, ports)
        .into_iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

pub async fn execute(options: ScanOptions) -> Result<u8, ScanError> {
    let target = validate(&options).map_err(|error| (2, error))?;
    let program = find_nmap().ok_or_else(|| (2, "nmap was not found on PATH".to_owned()))?;
    let mut store = open_store(&options.data_directory).map_err(|error| (1, error))?;
    let version_dir = tempfile::tempdir().map_err(|error| {
        (
            1,
            format!("cannot create temporary version directory: {error}"),
        )
    })?;
    let version = run_capture(
        &program,
        vec![OsString::from("--version")],
        version_dir.path(),
        "version",
        Duration::from_secs(10),
        VERSION_LIMIT,
        tokio::sync::watch::channel(false).1,
    )
    .await
    .map_err(|error| (1, format!("cannot run nmap --version: {error}")))?;
    if version.termination != Termination::Exited
        || !version.exit_status.is_some_and(|status| status.success())
    {
        return Err((1, "nmap --version failed or exceeded its bound".into()));
    }
    let version_text = fs::read(&version.stdout.path)
        .map_err(|error| (1, format!("cannot read nmap version: {error}")))?;
    let tool_version = parse_version(&version_text)
        .filter(|version| nmap_development_versions().contains(version))
        .ok_or_else(|| {
            (
                2,
                "unsupported Nmap version; no target scan was started".to_owned(),
            )
        })?;

    drop(version_dir);
    let artifact_tempdir = Builder::new()
        .prefix("scan-")
        .tempdir_in(&options.data_directory)
        .map_err(|error| {
            (
                1,
                format!("cannot create private artifact directory: {error}"),
            )
        })?;
    let artifact_dir = artifact_tempdir.path().to_owned();
    let id = artifact_dir
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let now = timestamp().map_err(|error| (1, error))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|error| (1, format!("cannot register SIGINT handler: {error}")))?;
    let task_id = format!("{id}-nmap-1");
    let mut limits = options.profile.limits();
    let timeout = u32::try_from(options.timeout.as_secs()).unwrap_or(u32::MAX);
    limits.service_detection_seconds = limits.service_detection_seconds.min(timeout);
    limits.port_discovery_seconds = limits.port_discovery_seconds.min(timeout);
    limits.directory_seconds = limits.directory_seconds.min(timeout);
    let mut report = Report {
        schema_version: REPORT_SCHEMA_VERSION,
        scan: Scan {
            id: id.clone(),
            modules: vec![MODULE.into()],
            scope: options.scope,
            profile: options.profile,
            limits,
            insecure_tls: options.insecure_tls,
            status: ScanStatus::Running,
            started_at: now.clone(),
            finished_at: None,
        },
        tasks: vec![Task {
            id: task_id.clone(),
            module: MODULE.into(),
            target: target.to_string(),
            dependencies: vec![],
            reason: REASON.into(),
            source_evidence_ids: vec![],
            status: TaskStatus::Running,
            detail: None,
            started_at: Some(now),
            finished_at: None,
            execution: Some(ExecutionMetadata {
                executable: program.clone(),
                args: nmap_args(target, &options.ports)
                    .into_iter()
                    .map(|arg| arg.to_string_lossy().into_owned())
                    .collect(),
                tool_version: tool_version.clone(),
                adapter_version: env!("CARGO_PKG_VERSION").into(),
            }),
        }],
        observations: vec![],
        evidence: ["nmap.stdout", "nmap.stderr"]
            .into_iter()
            .map(|name| pending_evidence(&id, &task_id, name))
            .collect(),
    };
    store
        .save(&report)
        .map_err(|error| (1, format!("cannot save running scan: {error}")))?;
    let _ = artifact_tempdir.keep();

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let signal = tokio::spawn(async move {
        if sigint.recv().await.is_some() {
            let _ = cancel_tx.send(true);
        }
    });
    let outcome = run_capture(
        &program,
        nmap_args(target, &options.ports),
        &artifact_dir,
        "nmap",
        options.timeout,
        OUTPUT_LIMIT,
        cancel_rx,
    )
    .await;
    signal.abort();
    let (status, code, detail) = match outcome {
        Ok(outcome) => {
            let incomplete = matches!(
                outcome.termination,
                Termination::TimedOut | Termination::Cancelled | Termination::OutputLimit
            );
            let mut stdout_evidence = evidence(&id, &task_id, &outcome.stdout);
            let mut stderr_evidence = evidence(&id, &task_id, &outcome.stderr);
            if incomplete {
                stdout_evidence.truncated = true;
                stderr_evidence.truncated = true;
            }
            let stdout_evidence_id = stdout_evidence.id.clone();
            replace_evidence(&mut report.evidence, stdout_evidence);
            replace_evidence(&mut report.evidence, stderr_evidence);
            if outcome.termination == Termination::Cancelled {
                (TaskStatus::Cancelled, 130, "cancelled".to_owned())
            } else if matches!(
                outcome.termination,
                Termination::TimedOut | Termination::OutputLimit
            ) {
                (
                    TaskStatus::Failed,
                    3,
                    format!("partial: {:?}", outcome.termination),
                )
            } else if !outcome.exit_status.is_some_and(|status| status.success()) {
                (TaskStatus::Failed, 1, "Nmap exited unsuccessfully".into())
            } else {
                match fs::read(&outcome.stdout.path) {
                    Ok(xml) => {
                        match parse_nmap_xml(&xml, target, &options.ports, &stdout_evidence_id) {
                            Ok(parsed) if parsed.tool_version == tool_version => {
                                report.observations = parsed.observations;
                                (TaskStatus::Succeeded, 0, "completed".into())
                            }
                            Ok(_) => (
                                TaskStatus::Failed,
                                1,
                                "Nmap XML version did not match --version".into(),
                            ),
                            Err(error) => {
                                (TaskStatus::Failed, 1, format!("invalid Nmap XML: {error}"))
                            }
                        }
                    }
                    Err(error) => (
                        TaskStatus::Failed,
                        1,
                        format!("cannot read retained Nmap XML: {error}"),
                    ),
                }
            }
        }
        Err(error) => {
            for path in [
                artifact_dir.join("nmap.stdout"),
                artifact_dir.join("nmap.stderr"),
            ] {
                if let Some(evidence) = file_evidence(&id, &task_id, &path) {
                    replace_evidence(&mut report.evidence, evidence);
                }
            }
            (
                TaskStatus::Failed,
                1,
                format!("Nmap runner failed: {error}"),
            )
        }
    };
    let finished = timestamp().map_err(|error| (1, error))?;
    report.tasks[0].status = status;
    report.tasks[0].detail = Some(detail.clone());
    report.tasks[0].finished_at = Some(finished.clone());
    report.scan.status = match code {
        0 => ScanStatus::Completed,
        3 => ScanStatus::Partial,
        130 => ScanStatus::Cancelled,
        _ => ScanStatus::Failed,
    };
    report.scan.finished_at = Some(finished);
    store
        .save(&report)
        .map_err(|error| (1, format!("cannot save final scan: {error}")))?;
    println!(
        "scan {}: {} ({})",
        report.scan.id,
        sanitize(&detail),
        report.observations.len()
    );
    Ok(code)
}

fn nmap_args(target: Ipv4Addr, ports: &BTreeSet<u16>) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["-sT", "-Pn", "-n", "-sV", "--version-light", "-p"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
            .into(),
    );
    args.push("-oX".into());
    args.push("-".into());
    args.push(target.to_string().into());
    args
}

fn find_nmap() -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .map(|dir| dir.join("nmap"))
        .find(|path| path.is_file())
}

fn parse_version(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.lines().find_map(|line| {
        let (_, version) = line.split_once("Nmap version ")?;
        let version = version.split_whitespace().next()?;
        Some(version.to_owned())
    })
}

fn nmap_development_versions() -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Manifest {
        tools: Vec<Tool>,
    }
    #[derive(serde::Deserialize)]
    struct Tool {
        name: String,
        #[serde(default)]
        development_versions: Vec<String>,
    }
    toml::from_str::<Manifest>(include_str!("../config/tool-compatibility.toml"))
        .ok()
        .and_then(|manifest| manifest.tools.into_iter().find(|tool| tool.name == "nmap"))
        .map(|tool| tool.development_versions)
        .unwrap_or_default()
}

async fn run_capture(
    program: &Path,
    args: Vec<OsString>,
    directory: &Path,
    label: &str,
    timeout: Duration,
    output_limit: u64,
    cancel: tokio::sync::watch::Receiver<bool>,
) -> io::Result<runner::RunOutcome> {
    runner::run(
        RunSpec {
            program: program.to_owned(),
            args,
            stdout_path: directory.join(format!("{label}.stdout")),
            stderr_path: directory.join(format!("{label}.stderr")),
            timeout,
            output_limit,
        },
        cancel,
    )
    .await
}

fn pending_evidence(scan_id: &str, task_id: &str, name: &str) -> Evidence {
    Evidence {
        id: format!("{task_id}-{name}"),
        task_id: task_id.into(),
        path: PathBuf::from(scan_id).join(name),
        sha256: None,
        location: None,
        truncated: true,
    }
}

fn evidence(scan_id: &str, task_id: &str, artifact: &runner::Artifact) -> Evidence {
    Evidence {
        id: format!(
            "{task_id}-{}",
            artifact.path.file_name().unwrap().to_string_lossy()
        ),
        task_id: task_id.into(),
        path: PathBuf::from(scan_id).join(artifact.path.file_name().unwrap()),
        sha256: Some(artifact.sha256.clone()),
        location: None,
        truncated: artifact.truncated,
    }
}

fn file_evidence(scan_id: &str, task_id: &str, path: &Path) -> Option<Evidence> {
    let bytes = fs::read(path).ok()?;
    let sha256 = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(Evidence {
        id: format!("{task_id}-{}", path.file_name()?.to_string_lossy()),
        task_id: task_id.into(),
        path: PathBuf::from(scan_id).join(path.file_name()?),
        sha256: Some(sha256),
        location: None,
        truncated: true,
    })
}

fn replace_evidence(evidence: &mut [Evidence], replacement: Evidence) {
    if let Some(existing) = evidence.iter_mut().find(|item| item.id == replacement.id) {
        *existing = replacement;
    }
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn timestamp() -> Result<String, String> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|error| error.to_string())
}

fn open_store(directory: &Path) -> Result<Store, String> {
    if let Some(parent) = directory
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| error.to_string())?;
    }
    let mut store = Store::open(directory).map_err(|error| error.to_string())?;
    store
        .recover_interrupted(&timestamp()?)
        .map_err(|error| error.to_string())?;
    Ok(store)
}

use crate::{
    adapters::{nmap::parse_nmap_xml, rustscan},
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
    fs,
    io::Read,
    net::Ipv4Addr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use tempfile::Builder;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::{mpsc, watch};

const OUTPUT_LIMIT: u64 = 8 * 1024 * 1024;
pub(crate) type ScanError = (u8, String);

#[derive(Clone, Debug)]
pub enum ScanEvent {
    TaskStarted {
        label: String,
        module: String,
        target: String,
    },
    TaskFinished {
        label: String,
        elapsed_secs: f64,
        observations: usize,
        code: u8,
    },
    TaskSkipped {
        label: String,
        reason: String,
    },
    Finished {
        scan_id: String,
        status_label: String,
        observations: usize,
        evidence: usize,
        code: u8,
    },
}

static EVENT_SINK: OnceLock<Mutex<Option<mpsc::UnboundedSender<ScanEvent>>>> = OnceLock::new();

fn sink_cell() -> &'static Mutex<Option<mpsc::UnboundedSender<ScanEvent>>> {
    EVENT_SINK.get_or_init(|| Mutex::new(None))
}

fn emit_event(event: ScanEvent) -> bool {
    let Ok(guard) = sink_cell().lock() else {
        return false;
    };
    if let Some(sender) = guard.as_ref() {
        let _ = sender.send(event);
        true
    } else {
        false
    }
}

struct SinkGuard;

impl SinkGuard {
    fn install(sender: mpsc::UnboundedSender<ScanEvent>) -> Self {
        if let Ok(mut guard) = sink_cell().lock() {
            *guard = Some(sender);
        }
        Self
    }
}

impl Drop for SinkGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = sink_cell().lock() {
            *guard = None;
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub scope: Scope,
    pub profile: Profile,
    pub ports: BTreeSet<u16>,
    pub timeout: Duration,
    pub insecure_tls: bool,
    pub passive_scripts: bool,
    pub resume_scan_id: Option<String>,
    pub http_rate: u32,
    pub batch_size: u16,
    pub wordlist: Option<PathBuf>,
    pub data_directory: PathBuf,
}

/// Returns network targets whose discovery (and Nmap service detection, if any open ports were found)
/// already finished with `TaskStatus::Succeeded`.
pub fn completed_network_targets(report: &Report) -> BTreeSet<Ipv4Addr> {
    let mut completed = BTreeSet::new();
    for &target in &report.scan.scope.network {
        let target_str = target.to_string();
        let disc_ok = report
            .tasks
            .iter()
            .filter(|t| t.module == "rustscan_port_discovery" && t.target == target_str)
            .any(|t| matches!(t.status, TaskStatus::Succeeded));
        if !disc_ok {
            continue;
        }
        let has_open_ports = report.observations.iter().any(|o| {
            matches!(
                o,
                crate::model::Observation::OpenTcpPort { address, .. } if *address == target
            )
        });
        if !has_open_ports {
            completed.insert(target);
            continue;
        }
        let nmap_tasks: Vec<_> = report
            .tasks
            .iter()
            .filter(|t| t.module == "nmap_service_detection" && t.target == target_str)
            .collect();
        if !nmap_tasks.is_empty()
            && nmap_tasks
                .iter()
                .all(|t| matches!(t.status, TaskStatus::Succeeded))
        {
            completed.insert(target);
        }
    }
    completed
}

fn prune_incomplete_targets(report: &mut Report, completed: &BTreeSet<Ipv4Addr>, data_dir: &Path) {
    let completed_strs: BTreeSet<String> = completed.iter().map(|ip| ip.to_string()).collect();
    let mut pruned_task_ids = BTreeSet::new();
    report.tasks.retain(|t| {
        if matches!(
            t.module.as_str(),
            "rustscan_port_discovery" | "nmap_service_detection"
        ) && !completed_strs.contains(&t.target)
        {
            pruned_task_ids.insert(t.id.clone());
            false
        } else {
            true
        }
    });
    if pruned_task_ids.is_empty() {
        return;
    }
    let mut pruned_ev_ids = BTreeSet::new();
    report.evidence.retain(|ev| {
        if pruned_task_ids.contains(&ev.task_id) {
            pruned_ev_ids.insert(ev.id.clone());
            let _ = fs::remove_file(data_dir.join(&ev.path));
            false
        } else {
            true
        }
    });
    report.observations.retain(|obs| {
        let ev = match obs {
            crate::model::Observation::OpenTcpPort { evidence_id, .. }
            | crate::model::Observation::Service { evidence_id, .. }
            | crate::model::Observation::DnsResolution { evidence_id, .. }
            | crate::model::Observation::HttpResponse { evidence_id, .. }
            | crate::model::Observation::DirectoryCandidate { evidence_id, .. } => evidence_id,
        };
        !pruned_ev_ids.contains(ev)
    });
}

pub fn validate(options: &ScanOptions) -> Result<(), String> {
    if options.scope.web.is_empty() && options.scope.network.is_empty() {
        return Err("scan scope has no permitted targets".into());
    }
    if options.scope.network.len() > 256
        || options.ports.contains(&0)
        || !(1..=50).contains(&options.http_rate)
        || !(rustscan::MIN_BATCH_SIZE..=rustscan::MAX_BATCH_SIZE).contains(&options.batch_size)
    {
        return Err("invalid IPv4 target count, TCP port, HTTP rate or RustScan batch size".into());
    }
    if options.scope.network.is_empty() && !options.ports.is_empty() {
        return Err("--ports requires an explicitly permitted IPv4 network target".into());
    }
    if matches!(options.profile, Profile::Quick) && options.wordlist.is_some() {
        return Err("--wordlist requires the standard directory-discovery profile".into());
    }
    Ok(())
}

pub fn preview_program() -> String {
    find_program("rustscan").map_or_else(|| "rustscan".into(), |path| path.display().to_string())
}

pub fn preview_args(target: Ipv4Addr, ports: &BTreeSet<u16>, batch_size: u16) -> Vec<String> {
    rustscan::args(target, ports, batch_size)
        .into_iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

pub fn discovery_ports(profile: Profile, ports: &BTreeSet<u16>) -> BTreeSet<u16> {
    rustscan::ports(profile, ports)
}

pub async fn execute(options: ScanOptions) -> Result<u8, ScanError> {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|error| (1, error.to_string()))?;
    let signal = tokio::spawn(async move {
        if sigint.recv().await.is_some() {
            let _ = cancel_tx.send(true);
        }
    });
    let result = execute_inner(options, cancel_rx).await;
    signal.abort();
    result
}

pub async fn execute_with_events(
    options: ScanOptions,
    cancel: watch::Receiver<bool>,
    events: mpsc::UnboundedSender<ScanEvent>,
) -> Result<u8, ScanError> {
    let _guard = SinkGuard::install(events);
    execute_inner(options, cancel).await
}

async fn execute_inner(
    options: ScanOptions,
    cancel_rx: watch::Receiver<bool>,
) -> Result<u8, ScanError> {
    validate(&options).map_err(|message| (2, message))?;
    let settings = crate::web_scan::Settings::load(&options)?;
    if options.scope.network.is_empty() {
        return execute_url(options, settings, cancel_rx).await;
    }
    let rustscan_program = find_program("rustscan").ok_or_else(|| {
        (
            2,
            "rustscan is missing; install the supported Kali package before scanning".into(),
        )
    })?;
    let rustscan_program = fs::canonicalize(rustscan_program)
        .map_err(|error| (2, format!("cannot resolve rustscan executable: {error}")))?;
    let nmap_program =
        find_program("nmap").ok_or_else(|| (2, "nmap was not found on PATH".into()))?;
    let mut store = open_store(&options.data_directory).map_err(|error| (1, error))?;
    execute_confirmed(
        options,
        &mut store,
        rustscan_program,
        nmap_program,
        cancel_rx,
        settings,
    )
    .await
}

async fn execute_confirmed(
    options: ScanOptions,
    store: &mut Store,
    rustscan_program: PathBuf,
    nmap_program: PathBuf,
    cancel: tokio::sync::watch::Receiver<bool>,
    settings: crate::web_scan::Settings,
) -> Result<u8, ScanError> {
    let rustscan_version = tool_version(&rustscan_program, cancel.clone(), &["--version"]).await?;
    let rustscan_version = rustscan::parse_version(&rustscan_version).ok_or_else(|| {
        (
            2,
            "unsupported RustScan version; no target scan was started".into(),
        )
    })?;
    let rustscan_sha256 = if rustscan_version == rustscan::QUALIFIED_KALI_REPORTED_VERSION {
        Some(executable_hash(&rustscan_program).map_err(|error| {
            (
                2,
                format!("cannot verify RustScan executable identity: {error}"),
            )
        })?)
    } else {
        None
    };
    if !rustscan::validate_binary(&rustscan_version, rustscan_sha256.as_deref()) {
        return Err((
            2,
            "unsupported RustScan version; no target scan was started".into(),
        ));
    }
    let nmap_version = tool_version(&nmap_program, cancel.clone(), &["--version"]).await?;
    let nmap_version = parse_nmap_version(&nmap_version)
        .filter(|version| nmap_development_versions().contains(version))
        .ok_or_else(|| {
            (
                2,
                "unsupported Nmap version; no target scan was started".to_owned(),
            )
        })?;
    let (mut report, id, artifact_dir, completed_targets) =
        if let Some(resume_id) = options.resume_scan_id.as_deref() {
            let mut prev = store
                .load(resume_id)
                .map_err(storage_error)?
                .ok_or_else(|| (2, format!("scan ID {resume_id:?} was not found")))?;
            if matches!(prev.scan.status, ScanStatus::Completed) {
                return Err((2, format!("scan {resume_id:?} is already completed")));
            }
            let completed = completed_network_targets(&prev);
            prune_incomplete_targets(&mut prev, &completed, &options.data_directory);
            prev.scan.status = ScanStatus::Running;
            prev.scan.finished_at = None;
            let dir = options.data_directory.join(resume_id);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .map_err(|e| (1, e.to_string()))?;
            store.save(&prev).map_err(storage_error)?;
            (prev, resume_id.to_owned(), dir, completed)
        } else {
            let artifact_tempdir = Builder::new()
                .prefix("scan-")
                .tempdir_in(&options.data_directory)
                .map_err(|error| (1, error.to_string()))?;
            let artifact_dir = artifact_tempdir.path().to_owned();
            let id = artifact_dir
                .file_name()
                .expect("temporary directory basename")
                .to_string_lossy()
                .into_owned();
            let mut limits = options.profile.limits();
            let timeout = u32::try_from(options.timeout.as_secs()).unwrap_or(u32::MAX);
            limits.port_discovery_seconds = limits.port_discovery_seconds.min(timeout);
            limits.service_detection_seconds = limits.service_detection_seconds.min(timeout);
            limits.rustscan_connections = options.batch_size;
            limits.http_requests_per_second = options.http_rate;
            limits.directory_seconds = limits.directory_seconds.min(timeout);
            let report = Report {
                schema_version: REPORT_SCHEMA_VERSION,
                scan: Scan {
                    id: id.clone(),
                    modules: vec![
                        "rustscan_port_discovery".into(),
                        "nmap_service_detection".into(),
                    ],
                    scope: options.scope.clone(),
                    profile: options.profile,
                    limits,
                    insecure_tls: options.insecure_tls,
                    status: ScanStatus::Running,
                    started_at: timestamp()?,
                    finished_at: None,
                },
                tasks: vec![],
                observations: vec![],
                evidence: vec![],
                findings: vec![],
            };
            store.save(&report).map_err(storage_error)?;
            let _ = artifact_tempdir.keep();
            (report, id, artifact_dir, BTreeSet::new())
        };
    let timeout = u32::try_from(options.timeout.as_secs()).unwrap_or(u32::MAX);
    let _ = &id;
    let discovery_ports = discovery_ports(options.profile, &options.ports);
    let targets: Vec<_> = report.scan.scope.network.iter().copied().collect();
    let result: Result<Vec<u8>, ScanError> = async {
    let mut codes = Vec::new();
    'targets: for target in targets {
        if completed_targets.contains(&target) {
            continue;
        }
        if *cancel.borrow() {
            codes.push(130);
            break;
        }
        let discovery_label = format!("{target}-rustscan");
        let discovery = run_stage(
            &mut report,
            store,
            &artifact_dir,
            Stage {
                program: &rustscan_program,
                args: rustscan::args(target, &discovery_ports, options.batch_size),
                version: &rustscan_version,
                target: target.to_string(),
                label: &discovery_label,
                module: "rustscan_port_discovery",
                parents: vec![],
                deadline: Instant::now()
                    + Duration::from_secs(u64::from(
                        options.profile.limits().port_discovery_seconds.min(timeout),
                    )),
            },
            cancel.clone(),
        )
        .await?;
        let index = discovery.index;
        let discovery_evidence = format!("{}-{discovery_label}.stdout", report.tasks[index].id);
        let parsed = discovery.bytes.as_deref().map(|bytes| {
            rustscan::parse_output(bytes, target, &discovery_ports, &discovery_evidence)
        });
        let mut discovered = BTreeSet::new();
        let code = match parsed {
            Some(Ok(observations)) => {
                for observation in &observations {
                    if let crate::model::Observation::OpenTcpPort { port, .. } = observation {
                        discovered.insert(port.get());
                    }
                }
                report.observations.extend(observations);
                0
            }
            Some(Err(error)) => {
                report.tasks[index].detail = Some(format!("invalid RustScan output: {error}"));
                1
            }
            None => discovery.code,
        };
        finish_task(&mut report, index, code)?;
        report_task_finished(
            &discovery.label,
            discovery.elapsed_secs,
            report.observations.len(),
            code,
        );
        if let Some(hash) = &rustscan_sha256 {
            let detail = report.tasks[index].detail.get_or_insert_default();
            detail.push_str(&format!("; qualified Kali package 2.4.1-0kali1 identity: reported {rustscan_version}, executable SHA-256 {hash}"));
        }
        store.save(&report).map_err(storage_error)?;
        codes.push(code);
        if code == 130 {
            break;
        }
        if code != 0 || discovered.is_empty() {
            continue;
        }
        if *cancel.borrow() {
            codes.push(130);
            break;
        }
        let dependency = report.tasks[index].id.clone();
        let batches = service_batches(&discovered);
        let service_deadline = Instant::now()
            + Duration::from_secs(u64::from(report.scan.limits.service_detection_seconds));
        for (batch_index, ports) in batches.iter().enumerate() {
            if *cancel.borrow() {
                codes.push(130);
                break 'targets;
            }
            let nmap_label = if batches.len() == 1 {
                format!("{target}-nmap")
            } else {
                format!("{target}-nmap-{}", batch_index + 1)
            };
            let service = run_stage(
                &mut report,
                store,
                &artifact_dir,
                Stage {
                    program: &nmap_program,
                    args: nmap_args(target, ports, options.passive_scripts),
                    version: &nmap_version,
                    target: target.to_string(),
                    label: &nmap_label,
                    module: "nmap_service_detection",
                    parents: vec![(dependency.clone(), discovery_evidence.clone())],
                    deadline: service_deadline,
                },
                cancel.clone(),
            )
            .await?;
            let index = service.index;
            let evidence_id = format!("{}-{nmap_label}.stdout", report.tasks[index].id);
            let parsed = service
                .bytes
                .as_deref()
                .map(|bytes| parse_nmap_xml(bytes, target, ports, &evidence_id));
            let code = match parsed {
                Some(Ok(parsed)) if parsed.tool_version == nmap_version => {
                    report.observations.extend(parsed.observations);
                    0
                }
                Some(Ok(_)) => {
                    report.tasks[index].detail =
                        Some("Nmap XML version did not match --version".into());
                    1
                }
                Some(Err(error)) => {
                    report.tasks[index].detail = Some(format!("invalid Nmap XML: {error}"));
                    1
                }
                None => service.code,
            };
            finish_task(&mut report, index, code)?;
            report_task_finished(
                &service.label,
                service.elapsed_secs,
                report.observations.len(),
                code,
            );
            store.save(&report).map_err(storage_error)?;
            codes.push(code);
            if code == 130 {
                break 'targets;
            }
        }
    }
    if !*cancel.borrow() {
        codes.extend(
            crate::web_scan::run(&mut report, store, &artifact_dir, settings, cancel.clone())
                .await?,
        );
    }
    report.findings =
        crate::cve::match_observations(&report.observations, Some(&options.data_directory));
        Ok(codes)
    }.await;
    finalize_report(&mut report, store, result)
}

async fn execute_url(
    options: ScanOptions,
    settings: crate::web_scan::Settings,
    cancel_rx: watch::Receiver<bool>,
) -> Result<u8, ScanError> {
    let curl = find_program("curl")
        .and_then(|path| fs::canonicalize(path).ok())
        .ok_or_else(|| (2, "curl is required for explicit URL verification".into()))?;
    if !fs::metadata(crate::web::CA_BUNDLE).is_ok_and(|metadata| metadata.is_file()) {
        return Err((2, "the system TLS CA bundle is missing".into()));
    }
    let mut store = open_store(&options.data_directory).map_err(|error| (1, error))?;
    execute_url_confirmed(options, &mut store, &curl, cancel_rx, settings).await
}

async fn execute_url_confirmed(
    options: ScanOptions,
    store: &mut Store,
    _curl: &Path,
    cancel: tokio::sync::watch::Receiver<bool>,
    settings: crate::web_scan::Settings,
) -> Result<u8, ScanError> {
    crate::web_scan::execute(options, settings, store, cancel).await
}

pub(crate) fn finalize_report(
    report: &mut Report,
    store: &mut Store,
    result: Result<Vec<u8>, ScanError>,
) -> Result<u8, ScanError> {
    let (code, failure) = match result {
        Ok(codes) => (
            if !codes.is_empty() && codes.iter().all(|code| *code == 2) {
                2
            } else {
                aggregate_code(&codes)
            },
            None,
        ),
        Err((code, detail)) => {
            let code = if code == 130 {
                130
            } else if report.observations.iter().any(|observation| {
                !matches!(observation, crate::model::Observation::DnsResolution { .. })
            }) {
                3
            } else {
                code
            };
            (code, Some(detail))
        }
    };
    let finished = timestamp()?;
    if let Some(detail) = &failure {
        for task in &mut report.tasks {
            if matches!(task.status, TaskStatus::Running | TaskStatus::Pending) {
                task.status = if code == 130 {
                    TaskStatus::Cancelled
                } else {
                    TaskStatus::Failed
                };
                task.finished_at = Some(finished.clone());
                task.detail
                    .get_or_insert_default()
                    .push_str(&format!("; scan stopped: {detail}"));
            }
        }
    }
    report.scan.status = match code {
        0 => ScanStatus::Completed,
        3 => ScanStatus::Partial,
        130 => ScanStatus::Cancelled,
        _ => ScanStatus::Failed,
    };
    report.scan.finished_at = Some(finished);
    store.save(report).map_err(|error| (1, format!("could not persist final scan status: {error}; retained artifacts may be incomplete; do not treat this scan as completed")))?;
    let lang = crate::display::Lang::active();
    let emitted = emit_event(ScanEvent::Finished {
        scan_id: report.scan.id.clone(),
        status_label: crate::display::scan_status_label(&report.scan.status, lang).to_owned(),
        observations: report.observations.len(),
        evidence: report.evidence.len(),
        code,
    });
    if !emitted {
        print!("{}", crate::display::render_scan_summary(report, lang));
    }
    match failure {
        Some(detail) => Err((code, detail)),
        None => Ok(code),
    }
}

pub(crate) struct StageResult {
    pub(crate) index: usize,
    pub(crate) label: String,
    pub(crate) bytes: Option<Vec<u8>>,
    pub(crate) code: u8,
    pub(crate) elapsed_secs: f64,
}

pub(crate) struct Stage<'a> {
    pub(crate) program: &'a Path,
    pub(crate) args: Vec<OsString>,
    pub(crate) version: &'a str,
    pub(crate) target: String,
    pub(crate) label: &'a str,
    pub(crate) module: &'a str,
    pub(crate) parents: Vec<(String, String)>,
    pub(crate) deadline: Instant,
}

pub(crate) async fn run_stage(
    report: &mut Report,
    store: &mut Store,
    directory: &Path,
    stage: Stage<'_>,
    cancel: tokio::sync::watch::Receiver<bool>,
) -> Result<StageResult, ScanError> {
    let Stage {
        program,
        args,
        version,
        target,
        label,
        module,
        parents,
        deadline,
    } = stage;
    let task_id = format!("{}-{label}", report.scan.id);
    let (dependencies, source_evidence_ids) = parents.into_iter().unzip();
    let index = report.tasks.len();
    report.tasks.push(Task {
        id: task_id.clone(),
        module: module.into(),
        target: target.to_string(),
        dependencies,
        source_evidence_ids,
        reason: match module {
            "rustscan_port_discovery" => "discover TCP ports in the approved target and port set",
            "dns_preparation" => "snapshot system resolver IPv4 addresses for an approved web identity and pin one permitted address",
            "http_verification" => "verify one scoped HTTP URL at its pinned IPv4 without following redirects",
            "ferox_preflight" => "exercise the real Bubblewrap namespace, mount view and isolated Feroxbuster version before directory requests",
            "directory_discovery" => "discover scope-approved GET paths: one normal base GET plus two user-approved additional startup control GETs, then selected word rate; native tool recursion disabled",
            _ => "identify services only on TCP ports observed by RustScan",
        }.into(),
        status: TaskStatus::Running,
        detail: None,
        started_at: Some(timestamp()?),
        finished_at: None,
        execution: Some(ExecutionMetadata {
            executable: program.into(),
            args: args
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
            tool_version: version.into(),
            adapter_version: env!("CARGO_PKG_VERSION").into(),
        }),
    });
    if remaining_timeout(deadline, Instant::now()).is_none() {
        return skip_stage(report, store, index, label);
    }
    for stream in ["stdout", "stderr"] {
        let filename = format!("{label}.{stream}");
        report.evidence.push(Evidence {
            id: format!("{task_id}-{filename}"),
            task_id: task_id.clone(),
            path: PathBuf::from(&report.scan.id).join(filename),
            sha256: None,
            location: None,
            truncated: true,
        });
    }
    store.save(report).map_err(storage_error)?;
    let Some(timeout) = remaining_timeout(deadline, Instant::now()) else {
        report
            .evidence
            .retain(|evidence| evidence.task_id != task_id);
        return skip_stage(report, store, index, label);
    };
    let emitted_start = emit_event(ScanEvent::TaskStarted {
        label: label.to_owned(),
        module: module.to_owned(),
        target: target.clone(),
    });
    if !emitted_start {
        if crate::display::Lang::active().is_tr() {
            println!("{} {label}", crate::display::style_warn("[ÇALIŞIYOR]"));
        } else {
            println!("{}   {label}", crate::display::style_warn("[RUNNING]"));
        }
    }
    let started = std::time::Instant::now();
    let result = runner::run(
        RunSpec {
            program: program.into(),
            args,
            stdout_path: directory.join(format!("{label}.stdout")),
            stderr_path: directory.join(format!("{label}.stderr")),
            timeout,
            output_limit: OUTPUT_LIMIT,
        },
        cancel,
    )
    .await;
    let mut bytes = None;
    let (code, detail) = match result {
        Ok(outcome) => {
            let incomplete = outcome.termination != Termination::Exited
                || outcome.stdout.truncated
                || outcome.stderr.truncated
                || (module == "http_verification"
                    && outcome
                        .exit_status
                        .is_some_and(|status| status.code() == Some(28)));
            for artifact in [&outcome.stdout, &outcome.stderr] {
                let filename = artifact.path.file_name().expect("artifact basename");
                let id = format!("{task_id}-{}", filename.to_string_lossy());
                let evidence = report
                    .evidence
                    .iter_mut()
                    .find(|item| item.id == id)
                    .expect("pending evidence");
                evidence.sha256 = Some(artifact.sha256.clone());
                evidence.truncated = incomplete || artifact.truncated;
            }
            match outcome.termination {
                Termination::Cancelled => (130, "cancelled".into()),
                Termination::TimedOut | Termination::OutputLimit => {
                    (3, format!("partial: {:?}", outcome.termination))
                }
                Termination::Exited
                    if module == "http_verification"
                        && outcome
                            .exit_status
                            .is_some_and(|status| status.code() == Some(28)) =>
                {
                    (3, "partial: curl request timeout".into())
                }
                Termination::Exited if incomplete => (3, "partial: truncated output".into()),
                Termination::Exited
                    if module == "rustscan_port_discovery" && outcome.stderr.bytes_written != 0 =>
                {
                    (
                        1,
                        "RustScan stderr was nonempty; discovery is unverified".into(),
                    )
                }
                Termination::Exited
                    if outcome.exit_status.is_some_and(|status| status.success()) =>
                {
                    match fs::read(&outcome.stdout.path) {
                        Ok(output) => {
                            bytes = Some(output);
                            (0, "completed".into())
                        }
                        Err(error) => (1, format!("cannot read retained output: {error}")),
                    }
                }
                _ => (1, "tool exited unsuccessfully".into()),
            }
        }
        Err(error) => {
            for evidence in report
                .evidence
                .iter_mut()
                .filter(|item| item.task_id == task_id)
            {
                evidence.sha256 = evidence
                    .path
                    .file_name()
                    .and_then(|name| retained_hash(&directory.join(name)));
            }
            (1, format!("runner failed: {error}"))
        }
    };
    let elapsed = started.elapsed().as_secs_f64();
    report.tasks[index].detail = Some(detail);
    Ok(StageResult {
        index,
        label: label.to_owned(),
        bytes,
        code,
        elapsed_secs: elapsed,
    })
}

pub(crate) fn report_task_finished(label: &str, elapsed_secs: f64, observations: usize, code: u8) {
    let emitted_end = emit_event(ScanEvent::TaskFinished {
        label: label.to_owned(),
        elapsed_secs,
        observations,
        code,
    });
    if !emitted_end {
        let tag = if code == 0 {
            crate::display::style_ok(if crate::display::Lang::active().is_tr() {
                "[TAMAM]"
            } else {
                "[DONE]"
            })
        } else if code == 130 {
            crate::display::style_warn(if crate::display::Lang::active().is_tr() {
                "[İPTAL]"
            } else {
                "[CANCEL]"
            })
        } else {
            crate::display::style_err(if crate::display::Lang::active().is_tr() {
                "[HATA]"
            } else {
                "[FAIL]"
            })
        };
        if crate::display::Lang::active().is_tr() {
            println!("{tag}     {label} ({elapsed_secs:.1} sn, toplam {observations} gözlem)");
        } else {
            println!("{tag}      {label} ({elapsed_secs:.1}s, {observations} observations)");
        }
    }
}

fn skip_stage(
    report: &mut Report,
    store: &mut Store,
    index: usize,
    label: &str,
) -> Result<StageResult, ScanError> {
    let task = &mut report.tasks[index];
    task.status = TaskStatus::Skipped;
    task.started_at = None;
    task.finished_at = Some(timestamp()?);
    task.detail = Some("per-target time budget exhausted before this batch started".into());
    store.save(report).map_err(storage_error)?;
    let reason = if crate::display::Lang::active().is_tr() {
        "hedef süre bütçesi doldu"
    } else {
        "per-target time budget exhausted"
    };
    if !emit_event(ScanEvent::TaskSkipped {
        label: label.to_owned(),
        reason: reason.to_owned(),
    }) {
        let tag = crate::display::style_dim(if crate::display::Lang::active().is_tr() {
            "[ATLANDI]"
        } else {
            "[SKIPPED]"
        });
        println!("{tag}   {label} ({reason})");
    }
    Ok(StageResult {
        index,
        label: label.to_owned(),
        bytes: None,
        code: 3,
        elapsed_secs: 0.0,
    })
}

pub(crate) fn retained_hash(path: &Path) -> Option<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > OUTPUT_LIMIT {
        return None;
    }
    Some(
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

fn executable_hash(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        digest.update(&buffer[..size]);
    }
    Ok(digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

pub(crate) fn finish_task(report: &mut Report, index: usize, code: u8) -> Result<(), ScanError> {
    if matches!(report.tasks[index].status, TaskStatus::Skipped) {
        return Ok(());
    }
    report.tasks[index].status = match code {
        0 => TaskStatus::Succeeded,
        130 => TaskStatus::Cancelled,
        _ => TaskStatus::Failed,
    };
    report.tasks[index].finished_at = Some(timestamp()?);
    Ok(())
}

fn remaining_timeout(deadline: Instant, now: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|remaining| !remaining.is_zero())
}

pub(crate) fn aggregate_code(codes: &[u8]) -> u8 {
    if codes.contains(&130) {
        130
    } else if codes.iter().all(|code| *code == 0) {
        0
    } else if codes.contains(&3) || codes.contains(&0) {
        3
    } else {
        1
    }
}

pub(crate) async fn tool_version(
    program: &Path,
    cancel: tokio::sync::watch::Receiver<bool>,
    args: &[&str],
) -> Result<Vec<u8>, ScanError> {
    let directory = tempfile::tempdir().map_err(|error| (1, error.to_string()))?;
    let outcome = runner::run(
        RunSpec {
            program: program.into(),
            args: args.iter().map(OsString::from).collect(),
            stdout_path: directory.path().join("version.stdout"),
            stderr_path: directory.path().join("version.stderr"),
            timeout: Duration::from_secs(10),
            output_limit: 64 * 1024,
        },
        cancel,
    )
    .await
    .map_err(|error| (1, error.to_string()))?;
    if outcome.termination == Termination::Cancelled {
        return Err((130, "cancelled".into()));
    }
    if outcome.termination != Termination::Exited
        || !outcome.exit_status.is_some_and(|status| status.success())
    {
        return Err((1, "tool --version failed or exceeded its bound".into()));
    }
    fs::read(outcome.stdout.path).map_err(|error| (1, error.to_string()))
}

fn nmap_args(target: Ipv4Addr, ports: &BTreeSet<u16>, passive_scripts: bool) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["-sT", "-Pn", "-n", "-sV", "-p"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(rustscan::port_ranges(ports).into());
    if passive_scripts {
        args.push(OsString::from(
            "--script=http-title,ssl-cert,ssh2-enum-algos",
        ));
    }
    args.extend([
        OsString::from("-oX"),
        OsString::from("-"),
        target.to_string().into(),
    ]);
    args
}

fn service_batches(ports: &BTreeSet<u16>) -> Vec<BTreeSet<u16>> {
    // Keep each argument below Linux's 128 KiB single-argument limit.
    if rustscan::port_ranges(ports).len() <= 60_000 {
        return vec![ports.clone()];
    }
    ports
        .iter()
        .copied()
        .collect::<Vec<_>>()
        .chunks(1000)
        .map(|chunk| chunk.iter().copied().collect())
        .collect()
}

fn find_program(name: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

fn parse_nmap_version(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok()?.lines().find_map(|line| {
        let (_, version) = line.split_once("Nmap version ")?;
        Some(version.split_whitespace().next()?.to_owned())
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

pub(crate) fn timestamp() -> Result<String, ScanError> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|error| (1, error.to_string()))
}

fn storage_error(error: impl std::fmt::Display) -> ScanError {
    (1, format!("cannot save scan: {error}"))
}

fn open_store(directory: &Path) -> Result<Store, String> {
    if let Some(parent) = directory
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|error| error.to_string())?;
    }
    let mut store = Store::open(directory).map_err(|error| error.to_string())?;
    store
        .recover_interrupted(&timestamp().map_err(|(_, message)| message)?)
        .map_err(|error| error.to_string())?;
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::{aggregate_code, executable_hash, remaining_timeout, service_batches};
    use crate::adapters::rustscan::port_ranges;
    use std::{
        collections::BTreeSet,
        time::{Duration, Instant},
    };

    #[test]
    fn shared_finalizer_persists_partial_and_cancelled_failures() {
        use crate::{
            model::{Observation, Profile, Report, Scan, ScanStatus, Task, TaskStatus},
            scope::Scope,
            store::Store,
        };
        let directory = tempfile::tempdir().unwrap();
        let mut store = Store::open(&directory.path().join("history")).unwrap();
        let mut report = Report {
            schema_version: 1,
            scan: Scan {
                id: "scan-finalizer".into(),
                modules: vec![],
                scope: Scope::parse(Some("127.0.0.1"), None).unwrap(),
                profile: Profile::Quick,
                limits: Profile::Quick.limits(),
                insecure_tls: false,
                status: ScanStatus::Running,
                started_at: "2026-11-19T00:00:00Z".into(),
                finished_at: None,
            },
            tasks: vec![Task {
                id: "pending-http".into(),
                module: "http_verification".into(),
                target: "http://127.0.0.1/".into(),
                dependencies: vec![],
                reason: "test pending work".into(),
                source_evidence_ids: vec![],
                status: TaskStatus::Running,
                detail: None,
                started_at: Some("2026-11-19T00:00:00Z".into()),
                finished_at: None,
                execution: None,
            }],
            observations: vec![Observation::OpenTcpPort {
                address: std::net::Ipv4Addr::LOCALHOST,
                port: std::num::NonZeroU16::new(80).unwrap(),
                evidence_id: "retained".into(),
            }],
            evidence: vec![],
            findings: vec![],
        };
        let result = super::finalize_report(
            &mut report,
            &mut store,
            Err((1, "late tool precondition failed".into())),
        );
        assert_eq!(result.unwrap_err().0, 3);
        let saved = store.load("scan-finalizer").unwrap().unwrap();
        assert!(matches!(saved.scan.status, ScanStatus::Partial));
        assert!(matches!(saved.tasks[0].status, TaskStatus::Failed));
        assert_eq!(saved.observations.len(), 1);
        report.scan.status = ScanStatus::Running;
        report.tasks[0].status = TaskStatus::Running;
        assert_eq!(
            super::finalize_report(&mut report, &mut store, Err((130, "cancelled".into())))
                .unwrap_err()
                .0,
            130
        );
        let saved = store.load("scan-finalizer").unwrap().unwrap();
        assert!(matches!(saved.scan.status, ScanStatus::Cancelled));
        assert!(matches!(saved.tasks[0].status, TaskStatus::Cancelled));
        assert_eq!(saved.observations.len(), 1);
    }

    #[test]
    fn executable_identity_hash_streams_the_complete_file() {
        use sha2::{Digest, Sha256};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("executable");
        let bytes = vec![0x42; 2 * 64 * 1024 + 1];
        std::fs::write(&path, &bytes).unwrap();
        let expected: String = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(executable_hash(&path).unwrap(), expected);
        assert!(executable_hash(&directory.path().join("missing")).is_err());
    }

    #[test]
    fn service_batches_share_one_deadline() {
        let started = Instant::now();
        let budget = Duration::from_secs(600);
        let deadline = started + budget;
        assert_eq!(remaining_timeout(deadline, started), Some(budget));
        assert_eq!(
            remaining_timeout(deadline, started + Duration::from_secs(599)),
            Some(Duration::from_secs(1))
        );
        assert_eq!(remaining_timeout(deadline, deadline), None);
        assert_eq!(
            remaining_timeout(deadline, deadline + Duration::from_nanos(1)),
            None
        );
    }
    #[test]
    fn aggregate_keeps_partial_and_cancelled_results() {
        assert_eq!(aggregate_code(&[0, 0]), 0);
        assert_eq!(aggregate_code(&[1, 1]), 1);
        assert_eq!(aggregate_code(&[1, 0]), 3);
        assert_eq!(aggregate_code(&[0, 130]), 130);
        assert_eq!(aggregate_code(&[3]), 3);
    }

    #[test]
    fn sparse_service_ports_split_only_above_the_argument_budget() {
        let mut ports = BTreeSet::new();
        let mut csv_length = 0;
        for port in (1..=u16::MAX).step_by(2) {
            csv_length += port.to_string().len() + usize::from(!ports.is_empty());
            ports.insert(port);
            if csv_length > 60_000 {
                assert!(port_ranges(&ports).len() > 60_000);
                let batches = service_batches(&ports);
                assert!(batches.len() > 1);
                assert!(batches.iter().all(|batch| batch.len() <= 1000));
                assert_eq!(
                    batches.into_iter().flatten().collect::<BTreeSet<_>>(),
                    ports
                );
                ports.remove(&port);
                assert_eq!(service_batches(&ports).len(), 1);
                break;
            }
        }
        let all_ports = (1..=u16::MAX).collect();
        assert_eq!(service_batches(&all_ports).len(), 1);
    }

    #[test]
    fn nmap_args_adds_passive_scripts_only_when_requested() {
        let mut ports = BTreeSet::new();
        ports.insert(443);
        let default_args: Vec<_> = super::nmap_args(std::net::Ipv4Addr::LOCALHOST, &ports, false)
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect();
        assert!(default_args.iter().any(|a| a == "-sV"));
        assert!(!default_args.iter().any(|a| a == "--version-light"));
        assert!(!default_args.iter().any(|a| a.starts_with("--script")));
        let script_args: Vec<_> = super::nmap_args(std::net::Ipv4Addr::LOCALHOST, &ports, true)
            .into_iter()
            .map(|a| a.into_string().unwrap())
            .collect();
        assert!(
            script_args
                .iter()
                .any(|a| a == "--script=http-title,ssl-cert,ssh2-enum-algos")
        );
    }

    #[test]
    fn completed_network_targets_skips_only_finished_targets() {
        use crate::{
            model::{Observation, Profile, Report, Scan, ScanStatus, Task, TaskStatus},
            scope::Scope,
        };
        let ip1: std::net::Ipv4Addr = "192.0.2.10".parse().unwrap();
        let ip2: std::net::Ipv4Addr = "192.0.2.11".parse().unwrap();
        let scope = Scope::parse(None, Some("allow = [\"192.0.2.10\", \"192.0.2.11\"]")).unwrap();
        let report = Report {
            schema_version: 1,
            scan: Scan {
                id: "scan-res".into(),
                modules: vec![],
                scope,
                profile: Profile::Quick,
                limits: Profile::Quick.limits(),
                insecure_tls: false,
                status: ScanStatus::Partial,
                started_at: "2026-12-24T00:00:00Z".into(),
                finished_at: None,
            },
            tasks: vec![
                Task {
                    id: "t1".into(),
                    module: "rustscan_port_discovery".into(),
                    target: "192.0.2.10".into(),
                    dependencies: vec![],
                    reason: "".into(),
                    source_evidence_ids: vec![],
                    status: TaskStatus::Succeeded,
                    detail: None,
                    started_at: None,
                    finished_at: None,
                    execution: None,
                },
                Task {
                    id: "t2".into(),
                    module: "nmap_service_detection".into(),
                    target: "192.0.2.10".into(),
                    dependencies: vec![],
                    reason: "".into(),
                    source_evidence_ids: vec![],
                    status: TaskStatus::Succeeded,
                    detail: None,
                    started_at: None,
                    finished_at: None,
                    execution: None,
                },
                Task {
                    id: "t3".into(),
                    module: "rustscan_port_discovery".into(),
                    target: "192.0.2.11".into(),
                    dependencies: vec![],
                    reason: "".into(),
                    source_evidence_ids: vec![],
                    status: TaskStatus::Failed,
                    detail: None,
                    started_at: None,
                    finished_at: None,
                    execution: None,
                },
            ],
            observations: vec![Observation::OpenTcpPort {
                address: ip1,
                port: std::num::NonZeroU16::new(22).unwrap(),
                evidence_id: "e1".into(),
            }],
            evidence: vec![],
            findings: vec![],
        };
        let done = super::completed_network_targets(&report);
        assert!(done.contains(&ip1));
        assert!(!done.contains(&ip2));
    }
}

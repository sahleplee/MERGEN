use crate::{
    adapters::{nmap::parse_nmap_xml, rustscan},
    model::{
        Evidence, ExecutionMetadata, Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus,
        Task, TaskStatus,
    },
    runner::{self, RunSpec, Termination},
    scope::{Scope, WebTarget},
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
    time::{Duration, Instant},
};
use tempfile::Builder;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const OUTPUT_LIMIT: u64 = 8 * 1024 * 1024;
type ScanError = (u8, String);

pub struct ScanOptions {
    pub scope: Scope,
    pub profile: Profile,
    pub ports: BTreeSet<u16>,
    pub timeout: Duration,
    pub insecure_tls: bool,
    pub data_directory: PathBuf,
}

pub fn validate(options: &ScanOptions) -> Result<(), String> {
    if !options.scope.web.is_empty() {
        if !options.scope.network.is_empty()
            || options.scope.web.len() != 1
            || !matches!(options.scope.web.first(), Some(WebTarget::Url(_)))
            || !options.ports.is_empty()
        {
            return Err("URL verification requires exactly one explicit HTTP(S) URL, without network targets or --ports".into());
        }
        return Ok(());
    }
    if !options.scope.web.is_empty() || options.scope.network.is_empty() {
        return Err("P2 scans require IPv4 network scope without web targets".into());
    }
    if options.scope.network.len() > 256 || options.ports.contains(&0) {
        return Err("invalid IPv4 target count or TCP port".into());
    }
    Ok(())
}

pub fn preview_program() -> String {
    find_program("rustscan").map_or_else(|| "rustscan".into(), |path| path.display().to_string())
}

pub fn preview_args(target: Ipv4Addr, ports: &BTreeSet<u16>) -> Vec<String> {
    rustscan::args(target, ports)
        .into_iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect()
}

pub fn discovery_ports(profile: Profile, ports: &BTreeSet<u16>) -> BTreeSet<u16> {
    rustscan::ports(profile, ports)
}

pub async fn execute(options: ScanOptions) -> Result<u8, ScanError> {
    validate(&options).map_err(|message| (2, message))?;
    if !options.scope.web.is_empty() {
        return execute_url(options).await;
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
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|error| (1, error.to_string()))?;
    let signal = tokio::spawn(async move {
        if sigint.recv().await.is_some() {
            let _ = cancel_tx.send(true);
        }
    });
    let result = execute_confirmed(
        options,
        &mut store,
        rustscan_program,
        nmap_program,
        cancel_rx,
    )
    .await;
    signal.abort();
    result
}

async fn execute_confirmed(
    options: ScanOptions,
    store: &mut Store,
    rustscan_program: PathBuf,
    nmap_program: PathBuf,
    cancel: tokio::sync::watch::Receiver<bool>,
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
    let discovery_ports = discovery_ports(options.profile, &options.ports);
    let targets: Vec<_> = options.scope.network.iter().copied().collect();
    let mut report = Report {
        schema_version: REPORT_SCHEMA_VERSION,
        scan: Scan {
            id: id.clone(),
            modules: vec![
                "rustscan_port_discovery".into(),
                "nmap_service_detection".into(),
            ],
            scope: options.scope,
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
    };
    store.save(&report).map_err(storage_error)?;
    let _ = artifact_tempdir.keep();
    let mut codes = Vec::new();
    'targets: for target in targets {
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
                args: rustscan::args(target, &discovery_ports),
                version: &rustscan_version,
                target: target.to_string(),
                label: &discovery_label,
                module: "rustscan_port_discovery",
                dependency: None,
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
                    args: nmap_args(target, ports),
                    version: &nmap_version,
                    target: target.to_string(),
                    label: &nmap_label,
                    module: "nmap_service_detection",
                    dependency: Some((dependency.clone(), discovery_evidence.clone())),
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
            store.save(&report).map_err(storage_error)?;
            codes.push(code);
            if code == 130 {
                break 'targets;
            }
        }
    }
    let code = aggregate_code(&codes);
    report.scan.status = match code {
        0 => ScanStatus::Completed,
        130 => ScanStatus::Cancelled,
        3 => ScanStatus::Partial,
        _ => ScanStatus::Failed,
    };
    report.scan.finished_at = Some(timestamp()?);
    store.save(&report).map_err(storage_error)?;
    println!(
        "scan {}: {:?} ({})",
        id,
        report.scan.status,
        report.observations.len()
    );
    Ok(code)
}

async fn execute_url(options: ScanOptions) -> Result<u8, ScanError> {
    let curl = find_program("curl")
        .and_then(|path| fs::canonicalize(path).ok())
        .ok_or_else(|| (2, "curl is required for explicit URL verification".into()))?;
    if !fs::metadata(crate::web::CA_BUNDLE).is_ok_and(|metadata| metadata.is_file()) {
        return Err((2, "the system TLS CA bundle is missing".into()));
    }
    let mut store = open_store(&options.data_directory).map_err(|error| (1, error))?;
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|error| (1, error.to_string()))?;
    let signal = tokio::spawn(async move {
        if sigint.recv().await.is_some() {
            let _ = cancel_tx.send(true);
        }
    });
    let result = execute_url_confirmed(options, &mut store, &curl, cancel_rx).await;
    signal.abort();
    result
}

async fn execute_url_confirmed(
    options: ScanOptions,
    store: &mut Store,
    curl: &Path,
    cancel: tokio::sync::watch::Receiver<bool>,
) -> Result<u8, ScanError> {
    let curl_version = tool_version(curl, cancel.clone(), &["-q", "--version"]).await?;
    let curl_version = std::str::from_utf8(&curl_version)
        .ok()
        .and_then(|text| text.lines().next())
        .filter(|line| line.starts_with("curl 8.22.0 "))
        .ok_or_else(|| {
            (
                2,
                "unsupported curl build; URL verification currently supports curl 8.22.0".into(),
            )
        })?
        .to_owned();
    let WebTarget::Url(value) = options.scope.web.first().expect("validated URL scope") else {
        unreachable!()
    };
    let url = url::Url::parse(value).expect("validated URL");
    let host = url.host_str().expect("validated URL host").to_owned();
    let getent = if matches!(url.host(), Some(url::Host::Domain(_))) {
        let program = find_program("getent")
            .and_then(|path| fs::canonicalize(path).ok())
            .ok_or_else(|| {
                (
                    2,
                    "getent is required to prepare an IPv4 address for a hostname URL".into(),
                )
            })?;
        let version = tool_version(&program, cancel.clone(), &["--version"]).await?;
        let version = std::str::from_utf8(&version)
            .ok()
            .and_then(|text| text.lines().next())
            .filter(|line| line.starts_with("getent "))
            .ok_or_else(|| (2, "unrecognized system getent version".into()))?
            .to_owned();
        Some((program, version))
    } else {
        None
    };
    let directory = Builder::new()
        .prefix("scan-")
        .tempdir_in(&options.data_directory)
        .map_err(|error| (1, error.to_string()))?;
    let id = directory
        .path()
        .file_name()
        .expect("scan basename")
        .to_string_lossy()
        .into_owned();
    let mut limits = options.profile.limits();
    limits.http_concurrency = 1;
    limits.directory_seconds = limits
        .directory_seconds
        .min(u32::try_from(options.timeout.as_secs()).unwrap_or(u32::MAX));
    let mut modules = vec!["dns_preparation".into(), "http_verification".into()];
    if matches!(options.profile, Profile::Standard) {
        modules.push("directory_discovery".into());
    }
    let mut report = Report {
        schema_version: REPORT_SCHEMA_VERSION,
        scan: Scan {
            id: id.clone(),
            modules,
            scope: options.scope,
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
    };
    store.save(&report).map_err(storage_error)?;
    let path = directory.keep();
    let deadline = Instant::now() + options.timeout.min(Duration::from_secs(30));
    let mut codes = Vec::new();
    let mut addresses = BTreeSet::new();
    let mut dns_code = 0;
    if let Some((getent, version)) = getent {
        let result = run_stage(
            &mut report,
            store,
            &path,
            Stage {
                program: &getent,
                args: vec!["ahostsv4".into(), host.clone().into()],
                version: &version,
                target: host.clone(),
                label: "web-dns",
                module: "dns_preparation",
                dependency: None,
                deadline,
            },
            cancel.clone(),
        )
        .await?;
        dns_code = result.code;
        if let Some(bytes) = result.bytes {
            match crate::web::parse_addresses(&bytes) {
                Ok(parsed) => addresses = parsed,
                Err(error) => {
                    dns_code = 1;
                    report.tasks[0].detail = Some(error);
                }
            }
        }
    } else {
        if let Some(url::Host::Ipv4(ip)) = url.host() {
            addresses.insert(ip);
        }
        report.tasks.push(Task {
            id: format!("{id}-web-dns"),
            module: "dns_preparation".into(),
            target: host.clone(),
            dependencies: vec![],
            source_evidence_ids: vec![],
            reason: "prepare the literal IPv4 address in the explicitly approved URL".into(),
            status: TaskStatus::Running,
            detail: Some("literal IPv4; no DNS lookup performed".into()),
            started_at: Some(timestamp()?),
            finished_at: None,
            execution: None,
        });
    }
    let selected = addresses
        .iter()
        .copied()
        .find(|address| report.scan.scope.permits_explicit_url(&url, *address));
    if dns_code == 0 && selected.is_none() {
        dns_code = 2;
        report.tasks[0].detail = Some(
            "no resolved IPv4 address is permitted by the stored URL scope and exclusions".into(),
        );
    }
    let resolver = if matches!(url.host(), Some(url::Host::Domain(_))) {
        "system glibc NSS via getent ahostsv4"
    } else {
        "literal IPv4 (no DNS resolution)"
    };
    let resolved_at = timestamp()?;
    let metadata = serde_json::to_vec_pretty(&serde_json::json!({
        "hostname": host, "addresses": addresses, "selected_address": selected,
        "resolved_at": resolved_at, "resolver": resolver,
        "resolv_conf": resolver_config("/etc/resolv.conf"),
        "nsswitch_conf": resolver_config("/etc/nsswitch.conf"),
    }))
    .map_err(|error| (1, error.to_string()))?;
    let metadata_path = path.join("web-dns.json");
    let dns_evidence = format!("{id}-web-dns-metadata");
    let metadata_index = report.evidence.len();
    report.evidence.push(Evidence {
        id: dns_evidence.clone(),
        task_id: report.tasks[0].id.clone(),
        path: PathBuf::from(&id).join("web-dns.json"),
        sha256: None,
        location: None,
        truncated: true,
    });
    store.save(&report).map_err(storage_error)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&metadata_path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, &metadata))
        .map_err(|error| (1, error.to_string()))?;
    report.evidence[metadata_index].sha256 = Some(
        retained_hash(&metadata_path)
            .ok_or_else(|| (1, "cannot hash retained DNS metadata".into()))?,
    );
    report.evidence[metadata_index].truncated = false;
    if dns_code == 0
        && let Some(address) = selected
    {
        report
            .observations
            .push(crate::model::Observation::DnsResolution {
                hostname: host,
                addresses: addresses.into_iter().collect(),
                selected_address: address,
                resolved_at,
                resolver: resolver.into(),
                evidence_id: dns_evidence.clone(),
            });
    }
    finish_task(&mut report, 0, dns_code)?;
    store.save(&report).map_err(storage_error)?;
    if dns_code != 0 {
        codes.push(dns_code);
    }
    if dns_code == 0
        && let Some(address) = selected
    {
        if !report.scan.scope.permits_explicit_url(&url, address) {
            return Err((2, "URL address no longer permitted".into()));
        }
        let dependency = report.tasks[0].id.clone();
        let result = run_stage(
            &mut report,
            store,
            &path,
            Stage {
                program: curl,
                args: crate::web::curl_args(
                    &url,
                    address,
                    options.timeout.min(Duration::from_secs(30)),
                    options.insecure_tls,
                ),
                version: &curl_version,
                target: url.as_str().into(),
                label: "web-http",
                module: "http_verification",
                dependency: Some((dependency, dns_evidence)),
                deadline,
            },
            cancel.clone(),
        )
        .await?;
        let index = result.index;
        let mut code = result.code;
        if let Ok(headers) = fs::read(path.join("web-http.stderr")) {
            match crate::web::parse_headers(&headers) {
                Ok((status, location)) => {
                    report
                        .observations
                        .push(crate::model::Observation::HttpResponse {
                            url: url.as_str().into(),
                            address,
                            status,
                            location,
                            body_sha256: if code == 0 {
                                retained_hash(&path.join("web-http.stdout"))
                            } else {
                                None
                            },
                            body_complete: code == 0,
                            classification: "unclassified".into(),
                            reference_evidence_ids: vec![],
                            evidence_id: format!("{}-web-http.stderr", report.tasks[index].id),
                        })
                }
                Err(error) if code == 0 => {
                    code = 1;
                    report.tasks[index].detail = Some(error);
                }
                Err(_) => {}
            }
        } else if code == 0 {
            code = 1;
            report.tasks[index].detail = Some("cannot read retained HTTP headers".into());
        }
        finish_task(&mut report, index, code)?;
        codes.push(code);
        if matches!(options.profile, Profile::Standard) && code != 130 {
            report.tasks.push(Task { id: format!("{id}-web-directory"), module: "directory_discovery".into(),
                target: url.as_str().into(), dependencies: vec![report.tasks[index].id.clone()],
                source_evidence_ids: vec![], reason: "standard profile directory discovery is outside this explicit-URL-only delivery".into(),
                status: TaskStatus::Skipped, detail: Some("not implemented in this delivery; no wordlist, Feroxbuster, recursion or extra URLs were requested".into()),
                started_at: None, finished_at: Some(timestamp()?), execution: None });
            codes.push(3);
        }
    }
    let code = if codes.contains(&2) {
        2
    } else {
        aggregate_code(&codes)
    };
    report.scan.status = match code {
        0 => ScanStatus::Completed,
        3 => ScanStatus::Partial,
        130 => ScanStatus::Cancelled,
        _ => ScanStatus::Failed,
    };
    report.scan.finished_at = Some(timestamp()?);
    store.save(&report).map_err(storage_error)?;
    println!(
        "scan {}: {:?} ({})",
        id,
        report.scan.status,
        report.observations.len()
    );
    Ok(code)
}

fn resolver_config(path: &str) -> Option<String> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(64 * 1024)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

struct StageResult {
    index: usize,
    bytes: Option<Vec<u8>>,
    code: u8,
}

struct Stage<'a> {
    program: &'a Path,
    args: Vec<OsString>,
    version: &'a str,
    target: String,
    label: &'a str,
    module: &'a str,
    dependency: Option<(String, String)>,
    deadline: Instant,
}

async fn run_stage(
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
        dependency,
        deadline,
    } = stage;
    let task_id = format!("{}-{label}", report.scan.id);
    let (dependencies, source_evidence_ids) = dependency
        .map(|(task, evidence)| (vec![task], vec![evidence]))
        .unwrap_or_default();
    let index = report.tasks.len();
    report.tasks.push(Task {
        id: task_id.clone(),
        module: module.into(),
        target: target.to_string(),
        dependencies,
        source_evidence_ids,
        reason: match module {
            "rustscan_port_discovery" => "discover TCP ports in the approved target and port set",
            "dns_preparation" => "resolve the explicitly approved URL once to IPv4 before pinning one permitted address",
            "http_verification" => "send one GET only to the explicitly approved URL and pinned IPv4; do not follow redirects",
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
    println!("task {label}: running");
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
    println!(
        "task {label}: captured after {:.1}s, observations={}",
        started.elapsed().as_secs_f64(),
        report.observations.len()
    );
    report.tasks[index].detail = Some(detail);
    Ok(StageResult { index, bytes, code })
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
    println!("task {label}: skipped (per-target time budget exhausted)");
    Ok(StageResult {
        index,
        bytes: None,
        code: 3,
    })
}

fn retained_hash(path: &Path) -> Option<String> {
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

fn finish_task(report: &mut Report, index: usize, code: u8) -> Result<(), ScanError> {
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

fn aggregate_code(codes: &[u8]) -> u8 {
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

async fn tool_version(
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

fn nmap_args(target: Ipv4Addr, ports: &BTreeSet<u16>) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["-sT", "-Pn", "-n", "-sV", "--version-light", "-p"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(rustscan::port_ranges(ports).into());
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

fn timestamp() -> Result<String, ScanError> {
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
}

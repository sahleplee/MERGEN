use crate::{
    adapters::feroxbuster::{self, FeroxSpec},
    model::{
        Evidence, Observation, Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus,
        ServiceMethod, Task, TaskStatus,
    },
    scan::{
        ScanError, ScanOptions, Stage, finish_task, retained_hash, run_stage, timestamp,
        tool_version,
    },
    scope::{WebTarget, child_url},
    soft404::{self, ResponseFingerprint},
    store::Store,
    web::{self, OriginBudget},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    io::{Read, Write},
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::sync::watch;
use url::Url;

type Parent = (String, String);

pub(crate) struct Settings {
    timeout: Duration,
    rate: u32,
    words: Vec<String>,
    source_hash: String,
}

impl Settings {
    pub(crate) fn load(options: &ScanOptions) -> Result<Self, ScanError> {
        let bytes = if matches!(options.profile, Profile::Standard) {
            match &options.wordlist {
                Some(path) => {
                    let mut bytes = Vec::new();
                    fs::File::open(path)
                        .and_then(|file| file.take(1_048_577).read_to_end(&mut bytes))
                        .map_err(|error| (2, format!("cannot read wordlist: {error}")))?;
                    if bytes.is_empty() || bytes.len() > 1_048_576 {
                        return Err((2, "wordlist must contain 1..1048576 bytes".into()));
                    }
                    bytes
                }
                None => feroxbuster::DEFAULT_WORDLIST.to_vec(),
            }
        } else {
            vec![]
        };
        let base = Url::parse("http://wordlist.invalid/").expect("constant URL");
        let mut words = BTreeSet::new();
        for word in std::str::from_utf8(&bytes)
            .map_err(|_| (2, "wordlist must be UTF-8".into()))?
            .lines()
            .map(str::trim)
        {
            if word.is_empty() || word.starts_with('#') {
                continue;
            }
            child_url(&base, word).map_err(|error| (2, error.to_string()))?;
            words.insert(word.to_owned());
        }
        if matches!(options.profile, Profile::Standard) && words.is_empty() {
            return Err((2, "wordlist has no usable relative paths".into()));
        }
        Ok(Self {
            timeout: options.timeout.min(Duration::from_secs(1800)),
            rate: options.http_rate,
            words: words.into_iter().collect(),
            source_hash: hex(&bytes),
        })
    }
}

#[derive(Clone)]
struct Seed {
    url: Url,
    address: Option<Ipv4Addr>,
    parent: Option<Parent>,
}

#[derive(Clone)]
struct Checked {
    code: u8,
    status: Option<u16>,
    hash: Option<String>,
    task: usize,
    evidence: String,
    observation: Option<usize>,
}

impl Checked {
    fn fingerprint(&self) -> Option<ResponseFingerprint> {
        if self.code != 0 {
            return None;
        }
        Some(ResponseFingerprint {
            status: self.status?,
            body_sha256: self.hash.clone()?,
        })
    }
}

struct Words {
    path: PathBuf,
    parent: Parent,
    allowed: BTreeSet<String>,
    count: usize,
}

struct WebRun<'a> {
    report: &'a mut Report,
    store: &'a mut Store,
    path: &'a Path,
    settings: Settings,
    curl: PathBuf,
    version: String,
    cancel: watch::Receiver<bool>,
    dns: BTreeMap<String, (Vec<Ipv4Addr>, Parent)>,
    checked: BTreeMap<(String, Ipv4Addr), Checked>,
    directories: BTreeSet<(String, Ipv4Addr)>,
    codes: Vec<u8>,
}

pub(crate) async fn execute(
    options: ScanOptions,
    settings: Settings,
    store: &mut Store,
    cancel: watch::Receiver<bool>,
) -> Result<u8, ScanError> {
    let directory = tempfile::Builder::new()
        .prefix("scan-")
        .tempdir_in(&options.data_directory)
        .map_err(error)?;
    let id = directory
        .path()
        .file_name()
        .expect("scan basename")
        .to_string_lossy()
        .into_owned();
    let mut limits = options.profile.limits();
    limits.http_requests_per_second = settings.rate;
    limits.http_concurrency = 1;
    limits.directory_seconds = u32::try_from(settings.timeout.as_secs()).unwrap_or(1800);
    let mut report = Report {
        schema_version: REPORT_SCHEMA_VERSION,
        scan: Scan {
            id: id.clone(),
            modules: vec![],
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
        findings: vec![],
    };
    store.save(&report).map_err(error)?;
    let path = directory.keep();
    let result = run(&mut report, store, &path, settings, cancel).await;
    crate::scan::finalize_report(&mut report, store, result)
}

pub(crate) async fn run(
    report: &mut Report,
    store: &mut Store,
    path: &Path,
    settings: Settings,
    cancel: watch::Receiver<bool>,
) -> Result<Vec<u8>, ScanError> {
    let seeds = seeds(report);
    if seeds.is_empty() {
        return Ok(vec![]);
    }
    for module in ["dns_preparation", "http_verification"] {
        if !report.scan.modules.iter().any(|value| value == module) {
            report.scan.modules.push(module.into());
        }
    }
    if matches!(report.scan.profile, Profile::Standard) {
        report.scan.modules.push("directory_discovery".into());
    }
    let curl = program("curl");
    let version = if let Some(curl) = &curl {
        match tool_version(curl, cancel.clone(), &["-q", "--version"]).await {
            Ok(bytes) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| text.lines().next())
                .filter(|line| line.starts_with("curl 8.22.0 "))
                .map(str::to_owned)
                .ok_or_else(|| (3, "HTTP verification supports curl 8.22.0".into())),
            Err(error) => Err(error),
        }
    } else {
        Err((3, "curl is required for HTTP verification".into()))
    };
    let setup_error = version.as_ref().err().cloned();
    let mut run = WebRun {
        report,
        store,
        path,
        settings,
        curl: curl.unwrap_or_default(),
        version: version.unwrap_or_default(),
        cancel,
        dns: BTreeMap::new(),
        checked: BTreeMap::new(),
        directories: BTreeSet::new(),
        codes: vec![],
    };
    if let Some((code, detail)) = setup_error {
        for seed in seeds {
            run.skip(
                "http_verification",
                seed.url.as_str(),
                &format!("HTTP prerequisite unavailable: {detail}; earlier results are retained"),
                seed.parent.into_iter().collect(),
                if code == 130 { 130 } else { 3 },
            )?;
            if code == 130 {
                break;
            }
        }
        return Ok(run.codes);
    }
    let mut budgets = BTreeMap::new();
    for (index, seed) in seeds.into_iter().enumerate() {
        if *run.cancel.borrow() {
            run.codes.push(130);
            break;
        }
        let budget = budgets
            .entry(seed.url.origin().ascii_serialization())
            .or_insert_with(|| {
                OriginBudget::new(run.settings.timeout, run.settings.rate).expect("validated rate")
            });
        if index != 0
            && let Err(code) = budget.before_external(&mut run.cancel).await
        {
            run.skip(
                "http_verification",
                seed.url.as_str(),
                "origin time budget exhausted before the next approved endpoint",
                seed.parent.into_iter().collect(),
                code,
            )?;
            if code == 130 {
                break;
            }
            continue;
        }
        run.seed(seed, budget).await?;
        if run.codes.contains(&130) {
            break;
        }
    }
    Ok(run.codes)
}

fn seeds(report: &Report) -> Vec<Seed> {
    let mut seeds = BTreeMap::new();
    for target in &report.scan.scope.web {
        let urls = match target {
            WebTarget::Url(value) => vec![Url::parse(value).expect("validated URL")],
            WebTarget::Hostname(host) => ["http", "https"]
                .into_iter()
                .map(|scheme| {
                    Url::parse(&format!("{scheme}://{host}/")).expect("validated hostname")
                })
                .collect(),
        };
        for url in urls {
            let address = match url.host() {
                Some(url::Host::Ipv4(ip)) => Some(ip),
                _ => None,
            };
            seeds.insert(
                (url.as_str().to_owned(), address),
                Seed {
                    url,
                    address,
                    parent: None,
                },
            );
        }
    }
    for observation in &report.observations {
        let Observation::Service {
            address,
            port,
            name,
            method: ServiceMethod::Probed,
            tls,
            evidence_id,
            ..
        } = observation
        else {
            continue;
        };
        if !matches!(
            name.as_str(),
            "http" | "http-alt" | "http-proxy" | "https" | "https-alt" | "https-proxy" | "ssl/http"
        ) {
            continue;
        }
        let scheme = if *tls || name.starts_with("https") || name.starts_with("ssl/") {
            "https"
        } else {
            "http"
        };
        let url =
            Url::parse(&format!("{scheme}://{address}:{port}/")).expect("validated service URL");
        if !report.scan.scope.permits_web(&url, *address) {
            continue;
        }
        let Some(evidence) = report.evidence.iter().find(|item| item.id == *evidence_id) else {
            continue;
        };
        seeds
            .entry((url.as_str().to_owned(), Some(*address)))
            .or_insert_with(|| Seed {
                url,
                address: Some(*address),
                parent: Some((evidence.task_id.clone(), evidence.id.clone())),
            });
    }
    let mut seeds: Vec<_> = seeds.into_values().collect();
    seeds.sort_by_key(|seed| {
        (
            seed.url.origin().ascii_serialization(),
            seed.url.as_str().to_owned(),
        )
    });
    seeds
}

impl WebRun<'_> {
    fn label(&self, suffix: &str) -> Result<String, ScanError> {
        let number = u16::try_from(self.report.tasks.len() + 1).map_err(|_| {
            (
                1,
                "P3 task limit reached; retained results are preserved".into(),
            )
        })?;
        Ok(format!("web-{number}-{suffix}"))
    }

    fn save(&mut self) -> Result<(), ScanError> {
        self.store.save(self.report).map_err(error)
    }

    fn native_task(
        &mut self,
        module: &str,
        target: &str,
        label: &str,
        reason: &str,
        parents: Vec<Parent>,
    ) -> Result<usize, ScanError> {
        let (dependencies, source_evidence_ids) = parents.into_iter().unzip();
        let index = self.report.tasks.len();
        self.report.tasks.push(Task {
            id: format!("{}-{label}", self.report.scan.id),
            module: module.into(),
            target: target.into(),
            dependencies,
            source_evidence_ids,
            reason: reason.into(),
            status: TaskStatus::Running,
            detail: None,
            started_at: Some(timestamp()?),
            finished_at: None,
            execution: None,
        });
        Ok(index)
    }

    fn file(&mut self, task: usize, name: &str, bytes: &[u8]) -> Result<String, ScanError> {
        let id = format!("{}-{name}", self.report.tasks[task].id);
        let index = self.report.evidence.len();
        self.report.evidence.push(Evidence {
            id: id.clone(),
            task_id: self.report.tasks[task].id.clone(),
            path: PathBuf::from(&self.report.scan.id).join(name),
            sha256: None,
            location: None,
            truncated: true,
        });
        self.save()?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join(name))
            .and_then(|mut file| file.write_all(bytes))
            .map_err(error)?;
        self.report.evidence[index].sha256 = Some(
            retained_hash(&self.path.join(name))
                .ok_or_else(|| (1, "cannot hash retained P3 artifact".into()))?,
        );
        self.report.evidence[index].truncated = false;
        self.save()?;
        Ok(id)
    }

    fn skip(
        &mut self,
        module: &str,
        target: &str,
        detail: &str,
        parents: Vec<Parent>,
        code: u8,
    ) -> Result<usize, ScanError> {
        let label = self.label("http")?;
        let index = self.native_task(module, target, &label, detail, parents)?;
        self.report.tasks[index].status = if code == 130 {
            TaskStatus::Cancelled
        } else {
            TaskStatus::Skipped
        };
        self.report.tasks[index].detail = Some(detail.into());
        self.report.tasks[index].started_at = None;
        self.report.tasks[index].finished_at = Some(timestamp()?);
        self.codes.push(code);
        self.save()?;
        Ok(index)
    }

    async fn seed(&mut self, seed: Seed, budget: &mut OriginBudget) -> Result<(), ScanError> {
        let Some((address, parent)) = self.resolve(&seed, budget).await? else {
            return Ok(());
        };
        let words = if matches!(self.report.scan.profile, Profile::Standard) {
            Some(self.words(&seed.url, &seed.url, address, vec![parent.clone()])?)
        } else {
            None
        };
        let checked = self
            .request(&seed.url, address, vec![parent], budget)
            .await?;
        if checked.code != 0 {
            return Ok(());
        }
        if let Some(words) = words {
            let mut pending = VecDeque::from([(seed.url.clone(), checked, Some(words))]);
            while let Some((base, parent, words)) = pending.pop_front() {
                if !self.directories.insert((base.as_str().to_owned(), address)) {
                    continue;
                }
                if *self.cancel.borrow() {
                    self.codes.push(130);
                    break;
                }
                if budget.remaining().is_none() {
                    self.skip(
                        "directory_discovery",
                        base.as_str(),
                        "shared origin time budget exhausted",
                        vec![self.parent(&parent)],
                        3,
                    )?;
                    break;
                }
                let words = match words {
                    Some(words) => words,
                    None => self.words(&seed.url, &base, address, vec![self.parent(&parent)])?,
                };
                if words.count == 0 {
                    self.skip(
                        "directory_discovery",
                        base.as_str(),
                        "no approved words remain within scope and the two-directory-level limit",
                        vec![words.parent],
                        0,
                    )?;
                    continue;
                }
                let mut references = Vec::new();
                for index in 0..3 {
                    let word = format!(
                        "__mergen_missing_{}_{}_{}",
                        self.report.scan.id,
                        self.report.tasks.len(),
                        index
                    );
                    let url = child_url(&base, &word).map_err(|error| (2, error.to_string()))?;
                    let reference = self
                        .request(&url, address, vec![self.parent(&parent)], budget)
                        .await?;
                    if reference.code == 130 || budget.remaining().is_none() {
                        return Ok(());
                    }
                    references.push(reference);
                }
                let responses = self
                    .discover(&base, address, &parent, words, budget)
                    .await?;
                for (response, source) in responses {
                    let checked = self
                        .request(&response.url, address, vec![source], budget)
                        .await?;
                    let fingerprints: Vec<_> =
                        references.iter().filter_map(Checked::fingerprint).collect();
                    let fingerprint = checked.fingerprint();
                    let classification = soft404::classify(&fingerprints, fingerprint.as_ref());
                    let classification = match classification {
                        soft404::Classification::Matched => "matched",
                        soft404::Classification::Distinct => "distinct",
                        soft404::Classification::Unknown => "unknown",
                    };
                    if let Some(index) = checked.observation
                        && let Observation::HttpResponse {
                            classification: value,
                            reference_evidence_ids,
                            ..
                        } = &mut self.report.observations[index]
                    {
                        *value = classification.into();
                        *reference_evidence_ids = references
                            .iter()
                            .map(|reference| reference.evidence.clone())
                            .collect();
                    }
                    self.save()?;
                    if checked.code == 130 || budget.remaining().is_none() {
                        return Ok(());
                    }
                    if checked.code == 0
                        && checked
                            .status
                            .is_some_and(|status| (200..300).contains(&status))
                        && response.url.path().ends_with('/')
                        && classification != "matched"
                        && web::directory_depth(&seed.url, &response.url)
                            .is_some_and(|depth| (1..=2).contains(&depth))
                        && !self
                            .directories
                            .contains(&(response.url.as_str().to_owned(), address))
                    {
                        pending.push_back((response.url, checked, None));
                    }
                }
            }
        }
        Ok(())
    }

    fn parent(&self, checked: &Checked) -> Parent {
        (
            self.report.tasks[checked.task].id.clone(),
            checked.evidence.clone(),
        )
    }

    async fn resolve(
        &mut self,
        seed: &Seed,
        budget: &OriginBudget,
    ) -> Result<Option<(Ipv4Addr, Parent)>, ScanError> {
        if let (Some(address), Some(parent)) = (seed.address, &seed.parent) {
            return Ok(self
                .report
                .scan
                .scope
                .permits_web(&seed.url, address)
                .then(|| (address, parent.clone())));
        }
        let host = seed.url.host_str().expect("approved URL").to_owned();
        if let Some((addresses, parent)) = self.dns.get(&host)
            && let Some(address) = addresses
                .iter()
                .copied()
                .find(|address| self.report.scan.scope.permits_web(&seed.url, *address))
        {
            return Ok(Some((address, parent.clone())));
        }
        let label = self.label("dns")?;
        let mut code = 0;
        let mut addresses = Vec::new();
        let task;
        let mut dns_stage_info: Option<(String, f64)> = None;
        let resolver;
        if let Some(address) = seed.address {
            addresses.push(address);
            resolver = "literal IPv4 (no DNS resolution)";
            task = self.native_task("dns_preparation", &host, &label, resolver, vec![])?;
        } else {
            resolver = "system glibc NSS via getent ahostsv4";
            let Some(getent) = program("getent") else {
                self.skip(
                    "dns_preparation",
                    &host,
                    "getent is unavailable; no HTTP request started",
                    vec![],
                    3,
                )?;
                return Ok(None);
            };
            let version = match tool_version(&getent, self.cancel.clone(), &["--version"]).await {
                Ok(version) => version,
                Err((code, detail)) => {
                    self.skip(
                        "dns_preparation",
                        &host,
                        &format!("system resolver precondition failed: {detail}"),
                        vec![],
                        if code == 130 { 130 } else { 3 },
                    )?;
                    return Ok(None);
                }
            };
            let version = String::from_utf8_lossy(&version)
                .lines()
                .next()
                .unwrap_or("unrecognized getent")
                .to_owned();
            let result = run_stage(
                self.report,
                self.store,
                self.path,
                Stage {
                    program: &getent,
                    args: vec!["ahostsv4".into(), host.clone().into()],
                    version: &version,
                    target: host.clone(),
                    label: &label,
                    module: "dns_preparation",
                    parents: vec![],
                    deadline: budget.deadline,
                },
                self.cancel.clone(),
            )
            .await?;
            task = result.index;
            code = result.code;
            dns_stage_info = Some((result.label, result.elapsed_secs));
            if let Some(bytes) = result.bytes {
                match web::parse_addresses(&bytes) {
                    Ok(parsed) => addresses = parsed.into_iter().collect(),
                    Err(error) => {
                        code = 1;
                        self.report.tasks[task].detail = Some(error);
                    }
                }
            }
        }
        let selected = addresses
            .iter()
            .copied()
            .find(|address| self.report.scan.scope.permits_web(&seed.url, *address));
        if code == 0 && selected.is_none() {
            code = 2;
            self.report.tasks[task].detail =
                Some("all resolved IPv4 addresses are excluded from the approved web scope".into());
        }
        let resolved_at = timestamp()?;
        let metadata = serde_json::to_vec_pretty(&serde_json::json!({"hostname": host, "addresses": addresses, "selected_address": selected,
            "resolved_at": resolved_at, "resolver": resolver, "resolv_conf": config("/etc/resolv.conf"), "nsswitch_conf": config("/etc/nsswitch.conf")})).map_err(error)?;
        let evidence = self.file(task, &format!("{label}.json"), &metadata)?;
        finish_task(self.report, task, code)?;
        if code != 0 {
            self.codes.push(code);
            self.save()?;
            if let Some((stage_label, elapsed)) = dns_stage_info {
                crate::scan::report_task_finished(
                    &stage_label,
                    elapsed,
                    self.report.observations.len(),
                    code,
                );
            }
            return Ok(None);
        }
        let address = selected.expect("permitted address");
        self.report.observations.push(Observation::DnsResolution {
            hostname: host.clone(),
            addresses: addresses.clone(),
            selected_address: address,
            resolved_at,
            resolver: resolver.into(),
            evidence_id: evidence.clone(),
        });
        let parent = (self.report.tasks[task].id.clone(), evidence);
        self.dns.insert(host, (addresses, parent.clone()));
        self.save()?;
        if let Some((stage_label, elapsed)) = dns_stage_info {
            crate::scan::report_task_finished(
                &stage_label,
                elapsed,
                self.report.observations.len(),
                code,
            );
        }
        Ok(Some((address, parent)))
    }

    async fn request(
        &mut self,
        url: &Url,
        address: Ipv4Addr,
        parents: Vec<Parent>,
        budget: &mut OriginBudget,
    ) -> Result<Checked, ScanError> {
        let key = (url.as_str().to_owned(), address);
        if let Some(checked) = self.checked.get(&key) {
            return Ok(checked.clone());
        }
        if !self.report.scan.scope.permits_web(url, address) {
            return Err((2, "HTTP task URL is outside the stored scope".into()));
        }
        if let Err(code) = budget.wait(&mut self.cancel).await {
            let task = self.skip(
                "http_verification",
                url.as_str(),
                "HTTP request not started: shared origin budget exhausted or cancelled",
                parents,
                code,
            )?;
            return Ok(Checked {
                code,
                status: None,
                hash: None,
                task,
                evidence: String::new(),
                observation: None,
            });
        }
        let label = self.label("http")?;
        let timeout = budget
            .remaining()
            .unwrap_or(Duration::ZERO)
            .min(Duration::from_secs(30));
        let args = web::curl_args(url, address, timeout, self.report.scan.insecure_tls);
        let result = run_stage(
            self.report,
            self.store,
            self.path,
            Stage {
                program: &self.curl,
                args,
                version: &self.version,
                target: url.as_str().into(),
                label: &label,
                module: "http_verification",
                parents,
                deadline: budget
                    .deadline
                    .min(Instant::now() + Duration::from_secs(30)),
            },
            self.cancel.clone(),
        )
        .await?;
        let task = result.index;
        let mut code = result.code;
        let evidence = format!("{}-{label}.stderr", self.report.tasks[task].id);
        let mut checked = Checked {
            code,
            status: None,
            hash: None,
            task,
            evidence,
            observation: None,
        };
        let header_bytes = fs::read(self.path.join(format!("{label}.stderr"))).ok();
        match header_bytes
            .as_deref()
            .and_then(|bytes| web::parse_headers(bytes).ok())
        {
            Some((status, location)) => {
                let security_info = header_bytes
                    .as_deref()
                    .and_then(|bytes| web::analyze_http_headers(bytes, url.scheme() == "https"));
                checked.status = Some(status);
                checked.hash = if code == 0 {
                    retained_hash(&self.path.join(format!("{label}.stdout")))
                } else {
                    None
                };
                checked.observation = Some(self.report.observations.len());
                self.report.observations.push(Observation::HttpResponse {
                    url: url.as_str().into(),
                    address,
                    status,
                    location,
                    body_sha256: checked.hash.clone(),
                    body_complete: code == 0,
                    classification: "unclassified".into(),
                    reference_evidence_ids: vec![],
                    security_info,
                    evidence_id: checked.evidence.clone(),
                });
            }
            None if code == 0 => {
                code = 1;
                self.report.tasks[task].detail =
                    Some("incomplete or invalid retained HTTP headers".into());
            }
            None => {}
        }
        checked.code = code;
        finish_task(self.report, task, code)?;
        crate::scan::report_task_finished(
            &result.label,
            result.elapsed_secs,
            self.report.observations.len(),
            code,
        );
        self.codes.push(code);
        self.save()?;
        self.checked.insert(key, checked.clone());
        Ok(checked)
    }

    fn words(
        &mut self,
        root: &Url,
        base: &Url,
        address: Ipv4Addr,
        parents: Vec<Parent>,
    ) -> Result<Words, ScanError> {
        let mut words = Vec::new();
        let mut allowed = BTreeSet::new();
        for word in &self.settings.words {
            let url = child_url(base, word).map_err(|error| (2, error.to_string()))?;
            if self.report.scan.scope.permits_web(&url, address)
                && web::directory_depth(root, &url).is_some_and(|depth| depth <= 2)
            {
                words.push(word.clone());
                allowed.insert(url.to_string());
            }
        }
        for candidate in startup_urls(base) {
            if self.report.scan.scope.permits_web(&candidate, address) {
                allowed.insert(candidate.to_string());
            }
        }
        let label = self.label("wordlist")?;
        let task = self.native_task("wordlist_preparation", base.as_str(), &label, "filter the immutable approved wordlist before HTTP requests, preserving scope and directory depth", parents)?;
        let bytes = if words.is_empty() {
            vec![]
        } else {
            format!("{}\n", words.join("\n")).into_bytes()
        };
        let name = format!("{label}.txt");
        let evidence = self.file(task, &name, &bytes)?;
        self.report.tasks[task].detail = Some(format!(
            "approved source SHA-256 {}; filtered snapshot SHA-256 {}; {} words; maximum two directory levels",
            self.settings.source_hash,
            hex(&bytes),
            words.len()
        ));
        finish_task(self.report, task, 0)?;
        self.save()?;
        Ok(Words {
            path: self.path.join(name),
            parent: (self.report.tasks[task].id.clone(), evidence),
            allowed,
            count: words.len(),
        })
    }

    async fn discover(
        &mut self,
        base: &Url,
        address: Ipv4Addr,
        parent: &Checked,
        words: Words,
        budget: &mut OriginBudget,
    ) -> Result<Vec<(feroxbuster::FeroxResponse, Parent)>, ScanError> {
        let parents = vec![self.parent(parent), words.parent];
        if startup_urls(base)
            .iter()
            .any(|url| !self.report.scan.scope.permits_web(url, address))
        {
            self.skip("directory_discovery", base.as_str(), "a mandatory Feroxbuster startup URL is outside the approved scope; directory requests were not started", parents, 3)?;
            return Ok(vec![]);
        }
        let Some(ferox) = program("feroxbuster") else {
            self.skip(
                "directory_discovery",
                base.as_str(),
                "Feroxbuster is missing; verified HTTP results are retained",
                parents,
                3,
            )?;
            return Ok(vec![]);
        };
        let Some(bwrap) = program("bwrap") else {
            self.skip(
                "directory_discovery",
                base.as_str(),
                "Bubblewrap is missing; verified HTTP results are retained",
                parents,
                3,
            )?;
            return Ok(vec![]);
        };
        let version = match tool_version(&bwrap, self.cancel.clone(), &["--version"]).await {
            Ok(version) => version,
            Err((code, detail)) => {
                self.skip(
                    "directory_discovery",
                    base.as_str(),
                    &format!("Bubblewrap prerequisite failed: {detail}"),
                    parents,
                    if code == 130 { 130 } else { 3 },
                )?;
                return Ok(vec![]);
            }
        };
        if !feroxbuster::parse_bwrap_version(&version) {
            self.skip(
                "directory_discovery",
                base.as_str(),
                "unsupported Bubblewrap version",
                parents,
                3,
            )?;
            return Ok(vec![]);
        }
        let prepared = match feroxbuster::prepare(
            &FeroxSpec {
                url: base,
                pinned_ip: address,
                wordlist: &words.path,
                rate: self.settings.rate,
                insecure_tls: self.report.scan.insecure_tls,
            },
            &ferox,
            &bwrap,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                self.skip(
                    "directory_discovery",
                    base.as_str(),
                    &format!("cannot prepare isolated Feroxbuster: {error}"),
                    parents,
                    3,
                )?;
                return Ok(vec![]);
            }
        };
        let label = self.label("ferox")?;
        let smoke = run_stage(
            self.report,
            self.store,
            self.path,
            Stage {
                program: &prepared.program,
                args: prepared.smoke_args(),
                version: &prepared.version,
                target: base.as_str().into(),
                label: &label,
                module: "ferox_preflight",
                parents: parents.clone(),
                deadline: budget
                    .deadline
                    .min(Instant::now() + Duration::from_secs(10)),
            },
            self.cancel.clone(),
        )
        .await?;
        let smoke_code = if smoke.code == 0
            && smoke
                .bytes
                .as_deref()
                .and_then(feroxbuster::parse_version)
                .is_none()
        {
            self.report.tasks[smoke.index].detail =
                Some("isolated executable did not report supported Feroxbuster 2.13.1".into());
            1
        } else {
            smoke.code
        };
        finish_task(self.report, smoke.index, smoke_code)?;
        crate::scan::report_task_finished(
            &smoke.label,
            smoke.elapsed_secs,
            self.report.observations.len(),
            smoke_code,
        );
        self.save()?;
        if smoke_code != 0 {
            self.skip("directory_discovery", base.as_str(), "Bubblewrap namespace/mount or Feroxbuster version check failed; no directory requests started", parents, if smoke_code == 130 { 130 } else { 3 })?;
            return Ok(vec![]);
        }
        if let Err(code) = budget.before_external(&mut self.cancel).await {
            self.skip(
                "directory_discovery",
                base.as_str(),
                "shared origin time budget exhausted before Feroxbuster",
                parents,
                code,
            )?;
            return Ok(vec![]);
        }
        let mut parents = parents;
        parents.push((
            self.report.tasks[smoke.index].id.clone(),
            format!("{}-{label}.stdout", self.report.tasks[smoke.index].id),
        ));
        let label = self.label("ferox")?;
        let result = run_stage(
            self.report,
            self.store,
            self.path,
            Stage {
                program: &prepared.program,
                args: prepared.args.clone(),
                version: &prepared.version,
                target: base.as_str().into(),
                label: &label,
                module: "directory_discovery",
                parents,
                deadline: budget.deadline,
            },
            self.cancel.clone(),
        )
        .await?;
        budget.after_external();
        let mut code = result.code;
        let evidence = format!("{}-{label}.stdout", self.report.tasks[result.index].id);
        let responses = match result.bytes.as_deref().map(|bytes| {
            match fs::read(self.path.join(format!("{label}.stderr"))) {
                Ok(audit) => feroxbuster::parse_completed(
                    bytes,
                    &audit,
                    base,
                    &words.allowed,
                    self.settings.rate,
                    self.report.scan.insecure_tls,
                    words.count,
                ),
                Err(error) => Err(format!(
                    "cannot read retained Feroxbuster completion evidence: {error}"
                )),
            }
        }) {
            Some(Ok(responses)) => responses,
            Some(Err(error)) => {
                code = 1;
                self.report.tasks[result.index].detail = Some(format!(
                    "incomplete or invalid Feroxbuster result: {error}; candidate output retained as raw evidence only, no new observations or tasks derived"
                ));
                vec![]
            }
            None => vec![],
        };
        let detail = self.report.tasks[result.index]
            .detail
            .get_or_insert_default();
        detail.push_str(&format!("; one normal base GET at the selected word rate plus two user-approved additional startup control GETs; subsequent word rate {}/s; snapshot SHA-256 {}; shared origin deadline; native recursion disabled", self.settings.rate, prepared.wordlist_sha256));
        finish_task(self.report, result.index, code)?;
        self.codes.push(code);
        let actionable: Vec<_> = responses
            .into_iter()
            .filter(|response| response.status != 404)
            .collect();
        for response in &actionable {
            self.report
                .observations
                .push(Observation::DirectoryCandidate {
                    url: response.url.as_str().into(),
                    address,
                    status: response.status,
                    evidence_id: evidence.clone(),
                });
        }
        self.save()?;
        crate::scan::report_task_finished(
            &result.label,
            result.elapsed_secs,
            self.report.observations.len(),
            code,
        );
        let parent = (self.report.tasks[result.index].id.clone(), evidence);
        Ok(actionable
            .into_iter()
            .map(|response| (response, parent.clone()))
            .collect())
    }
}

fn config(path: &str) -> Option<String> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(64 * 1024)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn startup_urls(base: &Url) -> [Url; 3] {
    let mut slashless = base.clone();
    slashless.set_path(
        base.path()
            .strip_suffix('/')
            .filter(|path| !path.is_empty())
            .unwrap_or(base.path()),
    );
    let mut slashed = base.clone();
    if !slashed.path().ends_with('/') {
        slashed.set_path(&format!("{}/", base.path()));
    }
    [base.clone(), slashless, slashed]
}
fn program(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|path| path.join(name))
        .find_map(|path| {
            path.is_file()
                .then(|| fs::canonicalize(path).ok())
                .flatten()
        })
}
fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn error(error: impl std::fmt::Display) -> ScanError {
    (1, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::seeds;
    use crate::{
        model::{Evidence, Observation, Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus},
        scope::Scope,
    };
    use std::{net::Ipv4Addr, num::NonZeroU16, path::PathBuf};

    #[test]
    fn seeds_include_http_proxy_and_ssl_http_probed_services() {
        let ip: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let report = Report {
            schema_version: REPORT_SCHEMA_VERSION,
            scan: Scan {
                id: "scan-seed".into(),
                modules: vec![],
                scope: Scope::parse(Some("10.0.0.5"), None).unwrap(),
                profile: Profile::Standard,
                limits: Profile::Standard.limits(),
                insecure_tls: false,
                status: ScanStatus::Running,
                started_at: "2026-12-25T00:00:00Z".into(),
                finished_at: None,
            },
            tasks: vec![],
            observations: vec![
                Observation::Service {
                    address: ip,
                    port: NonZeroU16::new(8080).unwrap(),
                    name: "http-proxy".into(),
                    method: crate::model::ServiceMethod::Probed,
                    tls: false,
                    product: Some("Gunicorn".into()),
                    version: None,
                    extrainfo: None,
                    cpes: vec![],
                    scripts: vec![],
                    evidence_id: "ev1".into(),
                },
                Observation::Service {
                    address: ip,
                    port: NonZeroU16::new(8443).unwrap(),
                    name: "ssl/http".into(),
                    method: crate::model::ServiceMethod::Probed,
                    tls: false,
                    product: None,
                    version: None,
                    extrainfo: None,
                    cpes: vec![],
                    scripts: vec![],
                    evidence_id: "ev2".into(),
                },
            ],
            evidence: vec![
                Evidence {
                    id: "ev1".into(),
                    task_id: "t1".into(),
                    path: PathBuf::from("scan-seed/nmap.stdout"),
                    sha256: None,
                    location: None,
                    truncated: false,
                },
                Evidence {
                    id: "ev2".into(),
                    task_id: "t1".into(),
                    path: PathBuf::from("scan-seed/nmap.stdout"),
                    sha256: None,
                    location: None,
                    truncated: false,
                },
            ],
            findings: vec![],
        };
        let urls: Vec<_> = seeds(&report)
            .into_iter()
            .map(|s| s.url.to_string())
            .collect();
        assert!(urls.contains(&"http://10.0.0.5:8080/".into()), "{urls:?}");
        assert!(urls.contains(&"https://10.0.0.5:8443/".into()), "{urls:?}");
    }
}

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::Ipv4Addr,
    path::{Path, PathBuf},
};
use tempfile::TempDir;
use url::{Host, Url};

pub const SUPPORTED_VERSION: &str = "2.13.1";
pub const BWRAP_VERSION: &str = "0.13.1";
pub const DEFAULT_WORDLIST: &[u8] = include_bytes!("../../config/web-small.txt");
pub const DEFAULT_WORDLIST_SHA256: &str =
    "1bdfc0c88acf4f4030acf573a18ab456416acd2cc7e609c6a439de5aa75047b4";
pub const MIN_HTTP_RATE: u32 = 1;
pub const MAX_HTTP_RATE: u32 = 50;
pub const DEFAULT_HTTP_RATE: u32 = 20;
const MAX_WORDLIST_BYTES: u64 = 1024 * 1024;

pub const fn threads_for_rate(rate: u32) -> u32 {
    if rate <= 5 { 1 } else { 4 }
}

pub struct FeroxSpec<'a> {
    pub url: &'a Url,
    pub pinned_ip: Ipv4Addr,
    /// A private, already scope-filtered snapshot, never the mutable user file.
    pub wordlist: &'a Path,
    pub rate: u32,
    pub insecure_tls: bool,
}

pub struct PreparedFerox {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub version: String,
    pub wordlist_sha256: String,
    pub snapshot_path: PathBuf,
    wrapper_len: usize,
    _directory: TempDir,
}

impl PreparedFerox {
    /// Probe the actual namespace, filesystem mounts, runtime libraries and executable.
    pub fn smoke_args(&self) -> Vec<OsString> {
        let mut args = self.args[..self.wrapper_len].to_vec();
        args.push("--version".into());
        args
    }
}

pub fn parse_version(bytes: &[u8]) -> Option<String> {
    let version = std::str::from_utf8(bytes)
        .ok()?
        .strip_prefix("feroxbuster ")?;
    let version = version.strip_suffix('\n').unwrap_or(version);
    (version == SUPPORTED_VERSION).then(|| version.to_owned())
}

pub fn parse_bwrap_version(bytes: &[u8]) -> bool {
    bytes == format!("bubblewrap {BWRAP_VERSION}\n").as_bytes()
}

pub fn prepare(
    spec: &FeroxSpec<'_>,
    ferox_path: &Path,
    bwrap_path: &Path,
) -> Result<PreparedFerox, String> {
    if !(MIN_HTTP_RATE..=MAX_HTTP_RATE).contains(&spec.rate)
        || !matches!(spec.url.scheme(), "http" | "https")
        || spec.url.host().is_none()
        || matches!(spec.url.host(), Some(Host::Ipv6(_)))
        || matches!(spec.url.host(), Some(Host::Ipv4(ip)) if ip != spec.pinned_ip)
        || !spec.url.username().is_empty()
        || spec.url.password().is_some()
        || spec.url.query().is_some()
        || spec.url.fragment().is_some()
    {
        return Err("invalid Feroxbuster URL, IPv4 pin or HTTP rate".into());
    }
    let ferox_path = fs::canonicalize(ferox_path).map_err(|error| error.to_string())?;
    let bwrap_path = fs::canonicalize(bwrap_path).map_err(|error| error.to_string())?;
    let mut words = Vec::new();
    File::open(spec.wordlist)
        .and_then(|file| file.take(MAX_WORDLIST_BYTES + 1).read_to_end(&mut words))
        .map_err(|error| error.to_string())?;
    if words.is_empty() || words.len() as u64 > MAX_WORDLIST_BYTES {
        return Err("Feroxbuster snapshot must contain 1..1048576 bytes".into());
    }
    std::str::from_utf8(&words).map_err(|_| "wordlist snapshot must be UTF-8")?;
    let directory = tempfile::Builder::new()
        .prefix("mergen-ferox-")
        .tempdir()
        .map_err(|error| error.to_string())?;
    let snapshot_path = directory.path().join("wordlist.txt");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&snapshot_path)
        .and_then(|mut file| file.write_all(&words))
        .and_then(|()| fs::set_permissions(&snapshot_path, fs::Permissions::from_mode(0o400)))
        .map_err(|error| error.to_string())?;
    let wordlist_sha256 = Sha256::digest(&words)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let host = spec.url.host_str().expect("validated hostname");
    let hosts = directory.path().join("hosts");
    let nsswitch = directory.path().join("nsswitch.conf");
    let resolv = directory.path().join("resolv.conf");
    fs::write(&hosts, format!("{} {host}\n", spec.pinned_ip))
        .and_then(|()| fs::write(&nsswitch, "hosts: files\n"))
        .and_then(|()| fs::write(&resolv, ""))
        .map_err(|error| error.to_string())?;
    let mut args: Vec<OsString> = [
        "--unshare-user",
        "--unshare-pid",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr/lib",
        "/usr/lib",
        "--ro-bind",
        "/usr/lib64",
        "/usr/lib64",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--ro-bind",
        "/etc/ssl/certs",
        "/etc/ssl/certs",
        "--ro-bind",
        "/usr/share/ca-certificates",
        "/usr/share/ca-certificates",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    let local_ca = Path::new("/usr/local/share/ca-certificates");
    if local_ca.try_exists().map_err(|error| error.to_string())? {
        args.extend(["--ro-bind".into(), local_ca.into(), local_ca.into()]);
    }
    for (source, destination) in [
        (hosts.as_path(), "/etc/hosts"),
        (nsswitch.as_path(), "/etc/nsswitch.conf"),
        (resolv.as_path(), "/etc/resolv.conf"),
        (ferox_path.as_path(), "/app/feroxbuster"),
        (snapshot_path.as_path(), "/app/words.txt"),
    ] {
        args.extend(["--ro-bind".into(), source.into(), destination.into()]);
    }
    args.extend(
        [
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--dir",
            "/home",
            "--dir",
            "/home/.config",
            "--dir",
            "/work",
            "--chdir",
            "/work",
            "--setenv",
            "HOME",
            "/home",
            "--setenv",
            "XDG_CONFIG_HOME",
            "/home/.config",
            "--setenv",
            "SSL_CERT_FILE",
            "/etc/ssl/certs/ca-certificates.crt",
            "--setenv",
            "SSL_CERT_DIR",
            "/etc/ssl/certs",
            "--",
            "/app/feroxbuster",
        ]
        .into_iter()
        .map(OsString::from),
    );
    let wrapper_len = args.len();
    args.extend(
        [
            "--methods",
            "GET",
            "--threads",
            &threads_for_rate(spec.rate).to_string(),
            "--scan-limit",
            "1",
            "--no-recursion",
            "--dont-extract-links",
            "--dont-filter",
            "--no-state",
            "--silent",
            "--json",
            "--output",
            "/dev/stderr",
            "--scan-dir-listings",
            "--timeout",
            "7",
            "--response-size-limit",
            "1048576",
            "--wordlist",
            "/app/words.txt",
        ]
        .into_iter()
        .map(OsString::from),
    );
    args.extend([
        "--url".into(),
        spec.url.as_str().into(),
        "--rate-limit".into(),
        spec.rate.to_string().into(),
    ]);
    if spec.insecure_tls {
        args.push("--insecure".into());
    }
    Ok(PreparedFerox {
        program: bwrap_path,
        args,
        version: SUPPORTED_VERSION.into(),
        wordlist_sha256,
        snapshot_path,
        wrapper_len,
        _directory: directory,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct FeroxResponse {
    pub url: Url,
    pub status: u16,
    pub content_length: u64,
    pub location: Option<String>,
    pub body_truncated: bool,
}

#[derive(Deserialize)]
struct ResponseRecord {
    url: String,
    status: u16,
    method: String,
    content_length: u64,
    headers: BTreeMap<String, String>,
    truncated: bool,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Record {
    Response(ResponseRecord),
    Configuration,
    Statistics,
    Log,
}

/// The caller must prove normal exit 0 and complete capture before accepting observations.
pub fn parse_jsonl(
    bytes: &[u8],
    expected_url: &Url,
    allowed_urls: &BTreeSet<String>,
) -> Result<Vec<FeroxResponse>, String> {
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        return Err("incomplete Feroxbuster JSONL record".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "Feroxbuster output is not UTF-8")?;
    let mut found = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let record: Record = serde_json::from_str(line).map_err(|_| "invalid Feroxbuster JSONL")?;
        let Record::Response(record) = record else {
            continue;
        };
        let url = Url::parse(&record.url).map_err(|_| "invalid Feroxbuster response URL")?;
        if record.method != "GET"
            || !(100..=599).contains(&record.status)
            || url.as_str() != record.url
            || url.origin() != expected_url.origin()
            || !allowed_urls.contains(url.as_str())
            || url.fragment().is_some()
            || url.query().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err("Feroxbuster response is outside the approved GET URL set".into());
        }
        let locations: Vec<_> = record
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
            .map(|(_, value)| value.clone())
            .collect();
        if locations.len() > 1
            || record.headers.iter().any(|(name, value)| {
                name.is_empty()
                    || name.chars().any(char::is_control)
                    || value.chars().any(|ch| ch.is_control() && ch != '\t')
            })
        {
            return Err("invalid Feroxbuster response headers".into());
        }
        let response = FeroxResponse {
            url,
            status: record.status,
            content_length: record.content_length,
            location: locations.into_iter().next(),
            body_truncated: record.truncated,
        };
        if let Some(previous) = found.insert(response.url.to_string(), response)
            && found.get(previous.url.as_str()) != Some(&previous)
        {
            return Err("conflicting duplicate Feroxbuster response".into());
        }
    }
    Ok(found.into_values().collect())
}

#[derive(Deserialize)]
struct AuditConfig {
    config: String,
    target_url: String,
    wordlist: String,
    proxy: String,
    replay_proxy: String,
    client_cert: String,
    client_key: String,
    server_certs: Vec<String>,
    headers: BTreeMap<String, String>,
    methods: Vec<String>,
    extensions: Vec<String>,
    data: Vec<u8>,
    queries: Vec<(String, String)>,
    redirects: bool,
    no_recursion: bool,
    extract_links: bool,
    dont_filter: bool,
    collect_words: bool,
    collect_extensions: bool,
    collect_backups: bool,
    threads: u32,
    scan_limit: u32,
    rate_limit: u32,
    insecure: bool,
    scan_dir_listings: bool,
    auto_tune: bool,
    auto_bail: bool,
    force_recursion: bool,
    parallel: u32,
}

#[derive(Deserialize)]
struct AuditStatistics {
    resources_discovered: u64,
    requests: u64,
    expected_per_scan: u64,
    total_expected: u64,
    total_scans: u64,
    errors: u64,
    timeouts: u64,
    url_format_errors: u64,
    redirection_errors: u64,
    connection_errors: u64,
    request_errors: u64,
    certificate_errors: u64,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum AuditRecord {
    Configuration(Box<AuditConfig>),
    Statistics(AuditStatistics),
    Response,
    Log { level: String },
}

/// Exit 0 is insufficient: Ferox can return 0 after a TLS/connectivity failure.
pub fn parse_completed(
    stdout: &[u8],
    stderr: &[u8],
    expected_url: &Url,
    allowed_urls: &BTreeSet<String>,
    rate: u32,
    insecure_tls: bool,
    expected_words: usize,
) -> Result<Vec<FeroxResponse>, String> {
    let expected_per_scan = u64::try_from(expected_words)
        .ok()
        .and_then(|count| count.checked_add(1))
        .ok_or("invalid approved Feroxbuster word count")?;
    let responses = parse_jsonl(stdout, expected_url, allowed_urls)?;
    // Ferox's final statistics object is not newline-terminated.
    let mut audit = stderr.to_vec();
    if !audit.ends_with(b"\n") {
        audit.push(b'\n');
    }
    if parse_jsonl(&audit, expected_url, allowed_urls)? != responses {
        return Err("Feroxbuster stdout/audit responses disagree".into());
    }
    let mut configured = false;
    let mut completed = false;
    for record in serde_json::Deserializer::from_slice(stderr).into_iter::<AuditRecord>() {
        if completed {
            return Err("unexpected record after Feroxbuster completion".into());
        }
        match record.map_err(|_| "invalid Feroxbuster completion evidence")? {
            AuditRecord::Configuration(config) => {
                if configured
                    || !(config.target_url == expected_url.as_str()
                        || Some(config.target_url.as_str())
                            == expected_url.as_str().strip_suffix('/'))
                    || !config.config.is_empty()
                    || config.wordlist != "/app/words.txt"
                    || !config.proxy.is_empty()
                    || !config.replay_proxy.is_empty()
                    || !config.client_cert.is_empty()
                    || !config.client_key.is_empty()
                    || !config.server_certs.is_empty()
                    || !config.headers.is_empty()
                    || config.methods != ["GET"]
                    || !config.extensions.is_empty()
                    || !config.data.is_empty()
                    || !config.queries.is_empty()
                    || config.redirects
                    || !config.no_recursion
                    || config.extract_links
                    || !config.dont_filter
                    || config.collect_words
                    || config.collect_extensions
                    || config.collect_backups
                    || config.threads != threads_for_rate(rate)
                    || config.scan_limit != 1
                    || config.rate_limit != rate
                    || config.insecure != insecure_tls
                    || !config.scan_dir_listings
                    || config.auto_tune
                    || config.auto_bail
                    || config.force_recursion
                    || config.parallel != 0
                {
                    return Err(
                        "Feroxbuster effective configuration differs from approved settings".into(),
                    );
                }
                configured = true;
            }
            AuditRecord::Statistics(stats) => {
                if !configured
                    || stats.total_scans != 1
                    || stats.expected_per_scan != expected_per_scan
                    || stats.total_expected != stats.expected_per_scan
                    || stats.expected_per_scan.checked_add(2) != Some(stats.requests)
                    || stats.resources_discovered != responses.len() as u64
                    || [
                        stats.errors,
                        stats.timeouts,
                        stats.url_format_errors,
                        stats.redirection_errors,
                        stats.connection_errors,
                        stats.request_errors,
                        stats.certificate_errors,
                    ]
                    .iter()
                    .any(|count| *count != 0)
                {
                    return Err(
                        "Feroxbuster scan did not complete all expected requests without errors"
                            .into(),
                    );
                }
                completed = true;
            }
            AuditRecord::Response => {
                if !configured {
                    return Err("Feroxbuster response precedes configuration evidence".into());
                }
            }
            AuditRecord::Log { level } => {
                if !configured || !matches!(level.as_str(), "MSG" | "INFO" | "DEBUG" | "TRACE") {
                    return Err("Feroxbuster diagnostic prevents complete success".into());
                }
            }
        }
    }
    if !completed {
        return Err("missing Feroxbuster completion statistics".into());
    }
    Ok(responses)
}

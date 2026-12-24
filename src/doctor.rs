use crate::{
    adapters::{
        feroxbuster::{self, FeroxSpec},
        rustscan,
    },
    runner::{self, RunSpec, Termination},
    scope::child_url,
    web,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::CString,
    fs::{self, File},
    io::{self, Read},
    net::Ipv4Addr,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::watch;
use url::Url;

pub const DEFAULT_LICENSE: &[u8] = include_bytes!("../config/SECLISTS-LICENSE.txt");
pub const DEFAULT_LICENSE_SHA256: &str =
    "3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c";
const COMPATIBILITY_TOML: &str = include_str!("../config/tool-compatibility.toml");
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const SMOKE_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_OUTPUT_LIMIT: u64 = 64 * 1024;
const MAX_DETAIL_CHARS: usize = 240;

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub ok: bool,
    pub platform: PlatformCheck,
    pub tools: Vec<ToolCheck>,
    pub isolation: IsolationCheck,
    pub wordlist: WordlistCheck,
    pub ca_bundle: CheckStatus,
    pub data_directory: DataDirCheck,
}

#[derive(Debug, Serialize)]
pub struct PlatformCheck {
    pub ok: bool,
    pub os: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct ToolCheck {
    pub name: String,
    pub ok: bool,
    pub path: Option<PathBuf>,
    pub canonical_path: Option<PathBuf>,
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct IsolationCheck {
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WordlistCheck {
    pub ok: bool,
    pub entries: usize,
    pub wordlist_sha256: String,
    pub license_sha256: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct CheckStatus {
    pub ok: bool,
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct DataDirCheck {
    pub ok: bool,
    pub path: PathBuf,
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    pub detail: String,
}

#[derive(Deserialize)]
struct Manifest {
    tools: Vec<ManifestTool>,
}

#[derive(Deserialize)]
struct ManifestTool {
    name: String,
    #[serde(default)]
    target_version: Option<String>,
    #[serde(default)]
    development_versions: Vec<String>,
}

fn manifest_versions(name: &str) -> Vec<String> {
    let Ok(manifest) = toml::from_str::<Manifest>(COMPATIBILITY_TOML) else {
        return Vec::new();
    };
    let Some(tool) = manifest.tools.into_iter().find(|t| t.name == name) else {
        return Vec::new();
    };
    let mut versions = Vec::new();
    if let Some(target) = tool.target_version {
        versions.push(target);
    }
    for dev in tool.development_versions {
        if !versions.contains(&dev) {
            versions.push(dev);
        }
    }
    versions
}

pub async fn run(data_dir: &Path) -> Result<DoctorReport, String> {
    let platform = check_platform();
    let temp = tempfile::Builder::new()
        .prefix("mergen-doctor-")
        .tempdir()
        .map_err(|error| format!("cannot create temporary probe directory: {error}"))?;
    let (_cancel_tx, cancel) = watch::channel(false);

    let nmap_versions = manifest_versions("nmap");
    let curl_versions = manifest_versions("curl");
    let curl_target = curl_versions
        .first()
        .cloned()
        .unwrap_or_else(|| "8.22.0".into());

    let rustscan_check = check_rustscan(temp.path(), cancel.clone()).await;
    let nmap_check = check_nmap(temp.path(), &nmap_versions, cancel.clone()).await;
    let ferox_check = check_feroxbuster(temp.path(), cancel.clone()).await;
    let bwrap_check = check_bwrap(temp.path(), cancel.clone()).await;
    let curl_check = check_curl(temp.path(), &curl_target, cancel.clone()).await;
    let getent_check = check_getent(temp.path(), cancel.clone()).await;

    let isolation = if bwrap_check.ok && ferox_check.ok {
        let ferox_path = ferox_check
            .canonical_path
            .as_deref()
            .or(ferox_check.path.as_deref())
            .expect("verified ferox path");
        let bwrap_path = bwrap_check
            .canonical_path
            .as_deref()
            .or(bwrap_check.path.as_deref())
            .expect("verified bwrap path");
        check_isolation(temp.path(), ferox_path, bwrap_path, cancel).await
    } else {
        IsolationCheck {
            ok: false,
            detail:
                "skipped Bubblewrap namespace/mount check because bwrap or feroxbuster check failed"
                    .into(),
        }
    };

    let tools = vec![
        rustscan_check,
        nmap_check,
        ferox_check,
        bwrap_check,
        curl_check,
        getent_check,
    ];
    let wordlist = check_default_wordlist();
    let ca_bundle = check_ca_bundle();
    let data_directory = check_data_directory(data_dir);

    let ok = platform.ok
        && tools.iter().all(|tool| tool.ok)
        && isolation.ok
        && wordlist.ok
        && ca_bundle.ok
        && data_directory.ok;

    Ok(DoctorReport {
        schema_version: 1,
        ok,
        platform,
        tools,
        isolation,
        wordlist,
        ca_bundle,
        data_directory,
    })
}

fn check_platform() -> PlatformCheck {
    let os = env::consts::OS.to_owned();
    let arch = env::consts::ARCH.to_owned();
    let ok = os == "linux" && arch == "x86_64";
    let distro = fs::read_to_string("/etc/os-release").ok().and_then(|text| {
        text.lines().find_map(|line| {
            let value = line.strip_prefix("PRETTY_NAME=")?;
            Some(sanitize(value.trim_matches('"')))
        })
    });
    let detail = if ok {
        "supported target platform (linux x86_64)".into()
    } else {
        format!("unsupported platform {os}/{arch}; target is linux/x86_64")
    };
    PlatformCheck {
        ok,
        os,
        arch,
        distro,
        detail,
    }
}

fn find_executable(name: &str) -> Option<(PathBuf, PathBuf)> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            let canonical = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
            return Some((candidate, canonical));
        }
    }
    None
}

async fn run_probe(
    temp_dir: &Path,
    label: &str,
    program: &Path,
    args: &[&str],
    timeout: Duration,
    cancel: watch::Receiver<bool>,
) -> Result<(Option<i32>, Termination, Vec<u8>, Vec<u8>), String> {
    let stdout_path = temp_dir.join(format!("{label}.stdout"));
    let stderr_path = temp_dir.join(format!("{label}.stderr"));
    let outcome = runner::run(
        RunSpec {
            program: program.to_path_buf(),
            args: args.iter().map(Into::into).collect(),
            stdout_path: stdout_path.clone(),
            stderr_path: stderr_path.clone(),
            timeout,
            output_limit: PROBE_OUTPUT_LIMIT,
        },
        cancel,
    )
    .await
    .map_err(|error| format!("failed to run probe: {error}"))?;
    let stdout = read_bounded(&stdout_path);
    let stderr = read_bounded(&stderr_path);
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);
    Ok((
        outcome.exit_status.and_then(|status| status.code()),
        outcome.termination,
        stdout,
        stderr,
    ))
}

fn missing_tool(name: &str) -> ToolCheck {
    ToolCheck {
        name: name.to_owned(),
        ok: false,
        path: None,
        canonical_path: None,
        version: None,
        sha256: None,
        detail: format!("{name} not found on PATH"),
    }
}

async fn check_rustscan(temp_dir: &Path, cancel: watch::Receiver<bool>) -> ToolCheck {
    let Some((path, canonical)) = find_executable("rustscan") else {
        return missing_tool("rustscan");
    };
    let (code, termination, stdout, stderr) = match run_probe(
        temp_dir,
        "rustscan",
        &canonical,
        &["--version"],
        PROBE_TIMEOUT,
        cancel,
    )
    .await
    {
        Ok(result) => result,
        Err(detail) => {
            return ToolCheck {
                name: "rustscan".into(),
                ok: false,
                path: Some(path),
                canonical_path: Some(canonical),
                version: None,
                sha256: None,
                detail,
            };
        }
    };
    if termination != Termination::Exited || code != Some(0) {
        return ToolCheck {
            name: "rustscan".into(),
            ok: false,
            path: Some(path),
            canonical_path: Some(canonical),
            version: None,
            sha256: None,
            detail: probe_failure("rustscan --version", code, termination, &stderr),
        };
    }
    let Some(version) = rustscan::parse_version(&stdout) else {
        return ToolCheck {
            name: "rustscan".into(),
            ok: false,
            path: Some(path),
            canonical_path: Some(canonical),
            version: None,
            sha256: None,
            detail: format!("unrecognized rustscan version output: {}", excerpt(&stdout)),
        };
    };
    let sha256 = if version == rustscan::QUALIFIED_KALI_REPORTED_VERSION {
        match hash_file(&canonical) {
            Ok(digest) => Some(digest),
            Err(error) => {
                return ToolCheck {
                    name: "rustscan".into(),
                    ok: false,
                    path: Some(path),
                    canonical_path: Some(canonical),
                    version: Some(version),
                    sha256: None,
                    detail: format!("cannot hash rustscan executable: {error}"),
                };
            }
        }
    } else {
        None
    };
    let ok = rustscan::validate_binary(&version, sha256.as_deref());
    let detail = if ok && version == rustscan::QUALIFIED_KALI_REPORTED_VERSION {
        format!(
            "qualified Kali package 2.4.1-0kali1 identity (reported {version}, SHA-256 verified)"
        )
    } else if ok {
        format!("supported rustscan {version}")
    } else if version == rustscan::QUALIFIED_KALI_REPORTED_VERSION {
        "unqualified rustscan 2.3.0 executable digest; only the tested Kali 2.4.1-0kali1 build is supported".into()
    } else {
        format!(
            "unsupported rustscan version {version}; expected {}",
            rustscan::SUPPORTED_VERSION
        )
    };
    ToolCheck {
        name: "rustscan".into(),
        ok,
        path: Some(path),
        canonical_path: Some(canonical),
        version: Some(version),
        sha256,
        detail,
    }
}

async fn check_nmap(
    temp_dir: &Path,
    allowed_versions: &[String],
    cancel: watch::Receiver<bool>,
) -> ToolCheck {
    let Some((path, canonical)) = find_executable("nmap") else {
        return missing_tool("nmap");
    };
    let (code, termination, stdout, stderr) = match run_probe(
        temp_dir,
        "nmap",
        &canonical,
        &["--version"],
        PROBE_TIMEOUT,
        cancel,
    )
    .await
    {
        Ok(result) => result,
        Err(detail) => {
            return ToolCheck {
                name: "nmap".into(),
                ok: false,
                path: Some(path),
                canonical_path: Some(canonical),
                version: None,
                sha256: None,
                detail,
            };
        }
    };
    if termination != Termination::Exited || code != Some(0) {
        return ToolCheck {
            name: "nmap".into(),
            ok: false,
            path: Some(path),
            canonical_path: Some(canonical),
            version: None,
            sha256: None,
            detail: probe_failure("nmap --version", code, termination, &stderr),
        };
    }
    let version = parse_nmap_version(&stdout);
    let ok = version
        .as_deref()
        .is_some_and(|v| allowed_versions.iter().any(|allowed| allowed == v));
    let detail = match version.as_deref() {
        Some(v) if ok => format!("supported nmap {v}"),
        Some(v) => format!(
            "unsupported nmap version {v}; allowed: {}",
            allowed_versions.join(", ")
        ),
        None => format!("unrecognized nmap version output: {}", excerpt(&stdout)),
    };
    ToolCheck {
        name: "nmap".into(),
        ok,
        path: Some(path),
        canonical_path: Some(canonical),
        version,
        sha256: None,
        detail,
    }
}

async fn check_feroxbuster(temp_dir: &Path, cancel: watch::Receiver<bool>) -> ToolCheck {
    let Some((path, canonical)) = find_executable("feroxbuster") else {
        return missing_tool("feroxbuster");
    };
    let (code, termination, stdout, stderr) = match run_probe(
        temp_dir,
        "feroxbuster",
        &canonical,
        &["--version"],
        PROBE_TIMEOUT,
        cancel,
    )
    .await
    {
        Ok(result) => result,
        Err(detail) => {
            return ToolCheck {
                name: "feroxbuster".into(),
                ok: false,
                path: Some(path),
                canonical_path: Some(canonical),
                version: None,
                sha256: None,
                detail,
            };
        }
    };
    if termination != Termination::Exited || code != Some(0) {
        return ToolCheck {
            name: "feroxbuster".into(),
            ok: false,
            path: Some(path),
            canonical_path: Some(canonical),
            version: None,
            sha256: None,
            detail: probe_failure("feroxbuster --version", code, termination, &stderr),
        };
    }
    let version = feroxbuster::parse_version(&stdout);
    let ok = version.is_some();
    let detail = if ok {
        format!("supported feroxbuster {}", feroxbuster::SUPPORTED_VERSION)
    } else {
        format!(
            "unsupported feroxbuster version output: {}; expected {}",
            excerpt(&stdout),
            feroxbuster::SUPPORTED_VERSION
        )
    };
    ToolCheck {
        name: "feroxbuster".into(),
        ok,
        path: Some(path),
        canonical_path: Some(canonical),
        version,
        sha256: None,
        detail,
    }
}

async fn check_bwrap(temp_dir: &Path, cancel: watch::Receiver<bool>) -> ToolCheck {
    let Some((path, canonical)) = find_executable("bwrap") else {
        return missing_tool("bwrap");
    };
    let (code, termination, stdout, stderr) = match run_probe(
        temp_dir,
        "bwrap",
        &canonical,
        &["--version"],
        PROBE_TIMEOUT,
        cancel,
    )
    .await
    {
        Ok(result) => result,
        Err(detail) => {
            return ToolCheck {
                name: "bwrap".into(),
                ok: false,
                path: Some(path),
                canonical_path: Some(canonical),
                version: None,
                sha256: None,
                detail,
            };
        }
    };
    if termination != Termination::Exited || code != Some(0) {
        return ToolCheck {
            name: "bwrap".into(),
            ok: false,
            path: Some(path),
            canonical_path: Some(canonical),
            version: None,
            sha256: None,
            detail: probe_failure("bwrap --version", code, termination, &stderr),
        };
    }
    let ok = feroxbuster::parse_bwrap_version(&stdout);
    let version = ok
        .then(|| feroxbuster::BWRAP_VERSION.to_owned())
        .or_else(|| {
            std::str::from_utf8(&stdout)
                .ok()
                .and_then(|text| text.strip_prefix("bubblewrap "))
                .map(|v| sanitize(v.trim()))
        });
    let detail = if ok {
        format!("supported bubblewrap {}", feroxbuster::BWRAP_VERSION)
    } else {
        format!(
            "unsupported bubblewrap version output: {}; expected {}",
            excerpt(&stdout),
            feroxbuster::BWRAP_VERSION
        )
    };
    ToolCheck {
        name: "bwrap".into(),
        ok,
        path: Some(path),
        canonical_path: Some(canonical),
        version,
        sha256: None,
        detail,
    }
}

async fn check_curl(
    temp_dir: &Path,
    expected_version: &str,
    cancel: watch::Receiver<bool>,
) -> ToolCheck {
    let Some((path, canonical)) = find_executable("curl") else {
        return missing_tool("curl");
    };
    let (code, termination, stdout, stderr) = match run_probe(
        temp_dir,
        "curl",
        &canonical,
        &["-q", "--version"],
        PROBE_TIMEOUT,
        cancel,
    )
    .await
    {
        Ok(result) => result,
        Err(detail) => {
            return ToolCheck {
                name: "curl".into(),
                ok: false,
                path: Some(path),
                canonical_path: Some(canonical),
                version: None,
                sha256: None,
                detail,
            };
        }
    };
    if termination != Termination::Exited || code != Some(0) {
        return ToolCheck {
            name: "curl".into(),
            ok: false,
            path: Some(path),
            canonical_path: Some(canonical),
            version: None,
            sha256: None,
            detail: probe_failure("curl -q --version", code, termination, &stderr),
        };
    }
    let first_line = std::str::from_utf8(&stdout)
        .ok()
        .and_then(|text| text.lines().next())
        .unwrap_or_default();
    let expected_prefix = format!("curl {expected_version} ");
    let ok = first_line.starts_with(&expected_prefix);
    let version = if ok {
        Some(expected_version.to_owned())
    } else {
        first_line
            .strip_prefix("curl ")
            .and_then(|rest| rest.split_whitespace().next())
            .map(sanitize)
    };
    let detail = if ok {
        format!("supported curl {expected_version}")
    } else {
        format!(
            "unsupported curl version output: {}; expected {expected_version}",
            excerpt(&stdout)
        )
    };
    ToolCheck {
        name: "curl".into(),
        ok,
        path: Some(path),
        canonical_path: Some(canonical),
        version,
        sha256: None,
        detail,
    }
}

async fn check_getent(temp_dir: &Path, cancel: watch::Receiver<bool>) -> ToolCheck {
    let Some((path, canonical)) = find_executable("getent") else {
        return missing_tool("getent");
    };
    let (code, termination, stdout, stderr) = match run_probe(
        temp_dir,
        "getent",
        &canonical,
        &["--version"],
        PROBE_TIMEOUT,
        cancel,
    )
    .await
    {
        Ok(result) => result,
        Err(detail) => {
            return ToolCheck {
                name: "getent".into(),
                ok: false,
                path: Some(path),
                canonical_path: Some(canonical),
                version: None,
                sha256: None,
                detail,
            };
        }
    };
    let first_line = std::str::from_utf8(&stdout)
        .ok()
        .and_then(|text| text.lines().next())
        .map(sanitize)
        .filter(|line| !line.is_empty());
    let ok = termination == Termination::Exited && code == Some(0) && first_line.is_some();
    let detail = if ok {
        "system resolver helper available".into()
    } else {
        probe_failure("getent --version", code, termination, &stderr)
    };
    ToolCheck {
        name: "getent".into(),
        ok,
        path: Some(path),
        canonical_path: Some(canonical),
        version: first_line,
        sha256: None,
        detail,
    }
}

async fn check_isolation(
    temp_dir: &Path,
    ferox_path: &Path,
    bwrap_path: &Path,
    cancel: watch::Receiver<bool>,
) -> IsolationCheck {
    let words_path = temp_dir.join("doctor-words.txt");
    if let Err(error) = fs::write(&words_path, feroxbuster::DEFAULT_WORDLIST) {
        return IsolationCheck {
            ok: false,
            detail: format!("cannot stage temporary wordlist for isolation check: {error}"),
        };
    }
    let url = Url::parse("http://127.0.0.1/").expect("constant loopback URL");
    let prepared = match feroxbuster::prepare(
        &FeroxSpec {
            url: &url,
            pinned_ip: Ipv4Addr::LOCALHOST,
            wordlist: &words_path,
            rate: 1,
            insecure_tls: false,
        },
        ferox_path,
        bwrap_path,
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            return IsolationCheck {
                ok: false,
                detail: format!("Bubblewrap namespace/mount preparation failed: {error}"),
            };
        }
    };
    let stdout_path = temp_dir.join("bwrap-smoke.stdout");
    let stderr_path = temp_dir.join("bwrap-smoke.stderr");
    let outcome = match runner::run(
        RunSpec {
            program: prepared.program.clone(),
            args: prepared.smoke_args(),
            stdout_path: stdout_path.clone(),
            stderr_path: stderr_path.clone(),
            timeout: SMOKE_TIMEOUT,
            output_limit: PROBE_OUTPUT_LIMIT,
        },
        cancel,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            return IsolationCheck {
                ok: false,
                detail: format!("Bubblewrap namespace/mount check failed to execute: {error}"),
            };
        }
    };
    let stdout = read_bounded(&stdout_path);
    let stderr = read_bounded(&stderr_path);
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);
    let code = outcome.exit_status.and_then(|status| status.code());
    if outcome.termination == Termination::Exited
        && code == Some(0)
        && feroxbuster::parse_version(&stdout).is_some()
    {
        IsolationCheck {
            ok: true,
            detail: "Bubblewrap user/PID namespace and prepared Feroxbuster mount smoke passed"
                .into(),
        }
    } else {
        let reason = if outcome.termination != Termination::Exited {
            format!("terminated with {:?}", outcome.termination)
        } else if code != Some(0) {
            format!("exit code {code:?}")
        } else {
            format!("unexpected stdout: {}", excerpt(&stdout))
        };
        let err_text = excerpt(&stderr);
        let detail = if err_text.is_empty() {
            format!("Bubblewrap namespace/mount check failed: {reason}")
        } else {
            format!("Bubblewrap namespace/mount check failed: {reason}; stderr: {err_text}")
        };
        IsolationCheck { ok: false, detail }
    }
}

pub(crate) fn check_default_wordlist() -> WordlistCheck {
    let wordlist_sha256 = sha256_hex(feroxbuster::DEFAULT_WORDLIST);
    let license_sha256 = sha256_hex(DEFAULT_LICENSE);
    let base = Url::parse("http://wordlist.invalid/").expect("constant URL");
    let mut entries = 0usize;
    let mut valid_entries = true;
    let mut entry_error = None;
    match std::str::from_utf8(feroxbuster::DEFAULT_WORDLIST) {
        Ok(text) => {
            for line in text.lines().map(str::trim) {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Err(error) = child_url(&base, line) {
                    valid_entries = false;
                    entry_error = Some(error.to_string());
                    break;
                }
                entries += 1;
            }
        }
        Err(_) => {
            valid_entries = false;
            entry_error = Some("bundled wordlist is not valid UTF-8".into());
        }
    }
    let wordlist_ok = wordlist_sha256 == feroxbuster::DEFAULT_WORDLIST_SHA256;
    let license_ok = license_sha256 == DEFAULT_LICENSE_SHA256;
    let ok = wordlist_ok && license_ok && valid_entries && entries > 0;
    let detail = if ok {
        "bundled pinned SecLists wordlist and license hashes verified".into()
    } else if !wordlist_ok {
        format!(
            "bundled wordlist SHA-256 mismatch: expected {}",
            feroxbuster::DEFAULT_WORDLIST_SHA256
        )
    } else if !license_ok {
        format!("bundled license SHA-256 mismatch: expected {DEFAULT_LICENSE_SHA256}")
    } else {
        entry_error.unwrap_or_else(|| "bundled wordlist has no usable entries".into())
    };
    WordlistCheck {
        ok,
        entries,
        wordlist_sha256,
        license_sha256,
        detail,
    }
}

fn check_ca_bundle() -> CheckStatus {
    let bundle = Path::new(web::CA_BUNDLE);
    let dir = Path::new("/etc/ssl/certs");
    let dir_ok = fs::metadata(dir).is_ok_and(|meta| meta.is_dir());
    let file_ok =
        fs::metadata(bundle).is_ok_and(|meta| meta.is_file()) && File::open(bundle).is_ok();
    let ok = dir_ok && file_ok;
    let detail = if ok {
        "system CA bundle and certificate directory are readable".into()
    } else if !file_ok {
        format!(
            "system CA bundle {} is missing or unreadable",
            web::CA_BUNDLE
        )
    } else {
        "system CA directory /etc/ssl/certs is missing".into()
    };
    CheckStatus {
        ok,
        path: web::CA_BUNDLE.to_owned(),
        detail,
    }
}

fn check_data_directory(data_dir: &Path) -> DataDirCheck {
    let euid = unsafe { libc::geteuid() };
    match fs::symlink_metadata(data_dir) {
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            let mode_str = format!("{mode:04o}");
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return DataDirCheck {
                    ok: false,
                    path: data_dir.to_path_buf(),
                    exists: true,
                    mode: Some(mode_str),
                    detail: "data directory path must be a real directory, not a symlink or file"
                        .into(),
                };
            }
            if meta.uid() != euid {
                return DataDirCheck {
                    ok: false,
                    path: data_dir.to_path_buf(),
                    exists: true,
                    mode: Some(mode_str),
                    detail: format!(
                        "data directory owner uid {} does not match current euid {euid}",
                        meta.uid()
                    ),
                };
            }
            if mode & 0o077 != 0 {
                return DataDirCheck {
                    ok: false,
                    path: data_dir.to_path_buf(),
                    exists: true,
                    mode: Some(mode_str.clone()),
                    detail: format!(
                        "data directory permissions are {mode_str}; required private mode is 0700 (no group/other access)"
                    ),
                };
            }
            let db_path = data_dir.join("scans.sqlite3");
            match fs::symlink_metadata(&db_path) {
                Ok(db_meta) => {
                    let db_mode = db_meta.permissions().mode() & 0o777;
                    if db_meta.file_type().is_symlink() || !db_meta.is_file() {
                        return DataDirCheck {
                            ok: false,
                            path: data_dir.to_path_buf(),
                            exists: true,
                            mode: Some(mode_str),
                            detail: "scans.sqlite3 must be a regular file, not a symlink".into(),
                        };
                    }
                    if db_meta.uid() != euid {
                        return DataDirCheck {
                            ok: false,
                            path: data_dir.to_path_buf(),
                            exists: true,
                            mode: Some(mode_str),
                            detail: format!(
                                "scans.sqlite3 owner uid {} does not match current euid {euid}",
                                db_meta.uid()
                            ),
                        };
                    }
                    if db_mode & 0o077 != 0 {
                        return DataDirCheck {
                            ok: false,
                            path: data_dir.to_path_buf(),
                            exists: true,
                            mode: Some(mode_str),
                            detail: format!(
                                "scans.sqlite3 permissions are {db_mode:04o}; required private mode has no group/other access"
                            ),
                        };
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return DataDirCheck {
                        ok: false,
                        path: data_dir.to_path_buf(),
                        exists: true,
                        mode: Some(mode_str),
                        detail: format!("cannot inspect scans.sqlite3: {error}"),
                    };
                }
            }
            DataDirCheck {
                ok: true,
                path: data_dir.to_path_buf(),
                exists: true,
                mode: Some(mode_str),
                detail: "existing data directory is private and owned by current user".into(),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut ancestor = None;
            for candidate in data_dir.ancestors() {
                let probe = if candidate.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    candidate
                };
                if let Ok(meta) = fs::symlink_metadata(probe) {
                    ancestor = Some((probe.to_path_buf(), meta.is_dir()));
                    break;
                }
            }
            let Some((path, is_dir)) = ancestor else {
                return DataDirCheck {
                    ok: false,
                    path: data_dir.to_path_buf(),
                    exists: false,
                    mode: None,
                    detail: "no existing parent directory found for data directory".into(),
                };
            };
            if !is_dir {
                return DataDirCheck {
                    ok: false,
                    path: data_dir.to_path_buf(),
                    exists: false,
                    mode: None,
                    detail: format!("parent path {} is not a directory", path.display()),
                };
            }
            let writable = CString::new(path.as_os_str().as_bytes()).is_ok_and(
                |cpath| unsafe { libc::access(cpath.as_ptr(), libc::W_OK | libc::X_OK) } == 0,
            );
            let detail = if writable {
                format!(
                    "data directory does not exist yet; nearest ancestor {} is writable (not created by doctor)",
                    path.display()
                )
            } else {
                format!(
                    "data directory does not exist and nearest ancestor {} is not writable",
                    path.display()
                )
            };
            DataDirCheck {
                ok: writable,
                path: data_dir.to_path_buf(),
                exists: false,
                mode: None,
                detail,
            }
        }
        Err(error) => DataDirCheck {
            ok: false,
            path: data_dir.to_path_buf(),
            exists: false,
            mode: None,
            detail: format!("cannot inspect data directory: {error}"),
        },
    }
}

fn parse_nmap_version(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok()?.lines().find_map(|line| {
        let (_, version) = line.split_once("Nmap version ")?;
        Some(version.split_whitespace().next()?.to_owned())
    })
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn read_bounded(path: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = File::open(path).and_then(|file| file.take(PROBE_OUTPUT_LIMIT).read_to_end(&mut bytes));
    bytes
}

fn probe_failure(name: &str, code: Option<i32>, termination: Termination, stderr: &[u8]) -> String {
    let err_text = excerpt(stderr);
    let reason = if termination != Termination::Exited {
        format!("terminated with {termination:?}")
    } else {
        format!("exit code {code:?}")
    };
    if err_text.is_empty() {
        format!("{name} failed ({reason})")
    } else {
        format!("{name} failed ({reason}): {err_text}")
    }
}

fn excerpt(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let cleaned = sanitize(text.trim());
    cleaned.chars().take(MAX_DETAIL_CHARS).collect()
}

fn sanitize(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .trim()
        .to_owned()
}

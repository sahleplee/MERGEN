use crate::{
    display::{self, Lang},
    doctor::{self, WordlistCheck},
    runner::{self, RunSpec, Termination},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{process::Command, sync::watch};

const COMPATIBILITY_TOML: &str = include_str!("../config/tool-compatibility.toml");
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_OUTPUT_LIMIT: u64 = 1024 * 1024;
const ROLLBACK_NOTE: &str = "APT package changes have no automatic rollback. If installation fails partway through, MERGEN reports the package state diff between pre- and post-install dpkg-query snapshots.";
const MANAGED_PACKAGES: &[&str] = &[
    "rustscan",
    "nmap",
    "feroxbuster",
    "bubblewrap",
    "curl",
    "libc-bin",
    "ca-certificates",
];

pub struct SetupOptions {
    pub data_directory: PathBuf,
    pub yes: bool,
    pub dry_run: bool,
    pub json: bool,
    pub lang: Lang,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackagePlan {
    pub package: String,
    pub action: String,
    pub installed_version: Option<String>,
    pub candidate_version: Option<String>,
    pub source: Option<String>,
    pub allowed_versions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SimulatedPackage {
    pub package: String,
    pub version: String,
    pub download_bytes: Option<u64>,
    pub installed_kib: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetupPlan {
    pub schema_version: u32,
    pub packages: Vec<PackagePlan>,
    pub simulated_installs: Vec<SimulatedPackage>,
    pub simulated_removals: Vec<String>,
    pub download_bytes: u64,
    pub installed_kib: u64,
    pub privileged_commands: Vec<Vec<String>>,
    pub wordlist: WordlistCheck,
    pub rollback_note: String,
    pub changes_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEntry {
    pub installed: Option<String>,
    pub candidate: Option<String>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageChange {
    pub package: String,
    pub before_status: Option<String>,
    pub before_version: Option<String>,
    pub after_status: Option<String>,
    pub after_version: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    tools: Vec<ManifestTool>,
}

#[derive(Deserialize)]
struct ManifestTool {
    name: String,
    #[serde(default)]
    apt_package: Option<String>,
    #[serde(default)]
    target_version: Option<String>,
    #[serde(default)]
    development_versions: Vec<String>,
}

fn allowed_versions_by_package() -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Ok(manifest) = toml::from_str::<Manifest>(COMPATIBILITY_TOML) else {
        return map;
    };
    for tool in manifest.tools {
        let package = tool.apt_package.unwrap_or(tool.name);
        let entry = map.entry(package).or_default();
        if let Some(target) = tool.target_version
            && !entry.contains(&target)
        {
            entry.push(target);
        }
        for dev in tool.development_versions {
            if !entry.contains(&dev) {
                entry.push(dev);
            }
        }
    }
    map
}

pub fn debian_upstream_version(raw: &str) -> &str {
    let without_epoch = match raw.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit()) => {
            rest
        }
        _ => raw,
    };
    let without_revision = without_epoch
        .rsplit_once('-')
        .map_or(without_epoch, |(upstream, _)| upstream);
    let without_dfsg = without_revision
        .split_once("+dfsg")
        .map_or(without_revision, |(upstream, _)| upstream);
    without_dfsg
        .split_once("+ds")
        .map_or(without_dfsg, |(upstream, _)| upstream)
}

pub fn parse_apt_policy(stdout: &str) -> BTreeMap<String, PolicyEntry> {
    let mut entries = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_table = false;
    let mut pending_candidate_source = false;
    for line in stdout.lines() {
        if line.is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if let Some(package) = line.strip_suffix(':') {
                let name = package.trim().to_owned();
                entries.entry(name.clone()).or_insert(PolicyEntry {
                    installed: None,
                    candidate: None,
                    source: None,
                });
                current = Some(name);
                in_table = false;
                pending_candidate_source = false;
            }
            continue;
        }
        let Some(name) = current.as_deref() else {
            continue;
        };
        let Some(entry) = entries.get_mut(name) else {
            continue;
        };
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Installed:") {
            let value = rest.trim();
            entry.installed = (value != "(none)" && !value.is_empty()).then(|| value.to_owned());
            in_table = false;
            pending_candidate_source = false;
        } else if let Some(rest) = trimmed.strip_prefix("Candidate:") {
            let value = rest.trim();
            entry.candidate = (value != "(none)" && !value.is_empty()).then(|| value.to_owned());
            in_table = false;
            pending_candidate_source = false;
        } else if trimmed == "Version table:" {
            in_table = true;
            pending_candidate_source = false;
        } else if in_table {
            if let Some(rest) = trimmed.strip_prefix("***") {
                let ver = rest.split_whitespace().next();
                pending_candidate_source = ver.is_some() && ver == entry.candidate.as_deref();
            } else if pending_candidate_source && entry.source.is_none() {
                let mut parts = trimmed.split_whitespace();
                let _priority = parts.next();
                if let Some(origin) = parts.next() {
                    let suite = parts.next();
                    entry.source = Some(match suite {
                        Some(suite) => format!("{origin} {suite}"),
                        None => origin.to_owned(),
                    });
                }
                pending_candidate_source = false;
            } else if entry.source.is_none()
                && entry.candidate.is_some()
                && trimmed.split_whitespace().next() == entry.candidate.as_deref()
            {
                pending_candidate_source = true;
            }
        }
    }
    entries
}

pub fn parse_apt_simulation(stdout: &str) -> (Vec<SimulatedPackage>, Vec<String>) {
    let mut installs = Vec::new();
    let mut removals = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Inst ") {
            let mut parts = rest.split_whitespace();
            let Some(package) = parts.next() else {
                continue;
            };
            let version = rest
                .split_once('(')
                .and_then(|(_, after)| after.split_whitespace().next())
                .map(|v| v.trim_end_matches(')'))
                .unwrap_or("unknown");
            installs.push(SimulatedPackage {
                package: package.to_owned(),
                version: version.to_owned(),
                download_bytes: None,
                installed_kib: None,
            });
        } else if let Some(rest) = trimmed.strip_prefix("Remv ")
            && let Some(package) = rest.split_whitespace().next()
        {
            removals.push(package.to_owned());
        }
    }
    (installs, removals)
}

pub fn parse_apt_show_sizes(stdout: &str) -> BTreeMap<(String, String), (u64, u64)> {
    let mut sizes = BTreeMap::new();
    let mut package: Option<String> = None;
    let mut version: Option<String> = None;
    let mut size: Option<u64> = None;
    let mut installed_kib: Option<u64> = None;

    let flush = |pkg: &mut Option<String>,
                 ver: &mut Option<String>,
                 sz: &mut Option<u64>,
                 inst: &mut Option<u64>,
                 out: &mut BTreeMap<(String, String), (u64, u64)>| {
        if let (Some(p), Some(v)) = (pkg.take(), ver.take()) {
            out.insert((p, v), (sz.unwrap_or(0), inst.unwrap_or(0)));
        }
        *sz = None;
        *inst = None;
    };

    for line in stdout.lines() {
        if line.trim().is_empty() {
            flush(
                &mut package,
                &mut version,
                &mut size,
                &mut installed_kib,
                &mut sizes,
            );
            continue;
        }
        if let Some(value) = line.strip_prefix("Package:") {
            package = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("Version:") {
            version = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("Size:") {
            size = value.trim().parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("Installed-Size:") {
            installed_kib = value.trim().parse::<u64>().ok();
        }
    }
    flush(
        &mut package,
        &mut version,
        &mut size,
        &mut installed_kib,
        &mut sizes,
    );
    sizes
}

pub fn parse_dpkg_status(stdout: &str) -> BTreeMap<String, (String, String)> {
    let mut status_map = BTreeMap::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut fields = line.splitn(3, '\t');
        let (Some(pkg), Some(status), Some(version)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let pkg = pkg.trim();
        if !pkg.is_empty() {
            status_map.insert(
                pkg.to_owned(),
                (status.trim().to_owned(), version.trim().to_owned()),
            );
        }
    }
    status_map
}

fn is_compatible(raw_version: &str, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let upstream = debian_upstream_version(raw_version);
    allowed.iter().any(|candidate| candidate == upstream)
}

fn find_executable(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if meta.is_file() && meta.permissions().mode() & 0o111 != 0 {
            return Some(candidate);
        }
    }
    None
}

async fn run_cmd(
    temp_dir: &Path,
    label: &str,
    program: &Path,
    args: &[OsString],
    cancel: watch::Receiver<bool>,
) -> Result<(Option<i32>, String, String), String> {
    let stdout_path = temp_dir.join(format!("{label}.stdout"));
    let stderr_path = temp_dir.join(format!("{label}.stderr"));
    let env_vars = vec![(OsString::from("LC_ALL"), OsString::from("C"))];
    let outcome = runner::run_with_env(
        RunSpec {
            program: program.to_path_buf(),
            args: args.to_vec(),
            stdout_path: stdout_path.clone(),
            stderr_path: stderr_path.clone(),
            timeout: PROBE_TIMEOUT,
            output_limit: PROBE_OUTPUT_LIMIT,
        },
        &env_vars,
        cancel,
    )
    .await
    .map_err(|error| format!("failed to run {}: {error}", program.display()))?;
    let stdout = read_bounded_string(&stdout_path);
    let stderr = read_bounded_string(&stderr_path);
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);
    if outcome.termination != Termination::Exited {
        return Err(format!(
            "{} terminated unexpectedly ({:?})",
            program.display(),
            outcome.termination
        ));
    }
    Ok((outcome.exit_status.and_then(|s| s.code()), stdout, stderr))
}

fn read_bounded_string(path: &Path) -> String {
    let mut bytes = Vec::new();
    let _ = File::open(path).and_then(|file| file.take(PROBE_OUTPUT_LIMIT).read_to_end(&mut bytes));
    String::from_utf8_lossy(&bytes).into_owned()
}

fn sanitize(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .trim()
        .to_owned()
}

async fn build_plan(
    temp_dir: &Path,
    cancel: watch::Receiver<bool>,
) -> Result<(SetupPlan, Option<(PathBuf, PathBuf)>), (u8, String)> {
    let wordlist = doctor::check_default_wordlist();
    if !wordlist.ok {
        return Err((
            2,
            format!("wordlist verification failed: {}", wordlist.detail),
        ));
    }
    let apt_cache = find_executable("apt-cache").ok_or_else(|| {
        (
            2,
            "apt-cache not found on PATH; Kali APT is required".into(),
        )
    })?;
    let apt_get = find_executable("apt-get")
        .ok_or_else(|| (2, "apt-get not found on PATH; Kali APT is required".into()))?;
    let dpkg_query = find_executable("dpkg-query").ok_or_else(|| {
        (
            2,
            "dpkg-query not found on PATH; Debian/Kali dpkg is required".into(),
        )
    })?;

    let mut policy_args: Vec<OsString> = vec!["policy".into()];
    policy_args.extend(MANAGED_PACKAGES.iter().map(OsString::from));
    let (code, policy_out, policy_err) = run_cmd(
        temp_dir,
        "apt-policy",
        &apt_cache,
        &policy_args,
        cancel.clone(),
    )
    .await
    .map_err(|error| (2, error))?;
    if code != Some(0) {
        return Err((
            2,
            format!(
                "apt-cache policy failed (exit {code:?}): {}",
                sanitize(&policy_err)
            ),
        ));
    }
    let policy = parse_apt_policy(&policy_out);
    let allowed_map = allowed_versions_by_package();

    let mut packages = Vec::new();
    let mut targets = Vec::new();
    for &pkg in MANAGED_PACKAGES {
        let allowed = allowed_map.get(pkg).cloned().unwrap_or_default();
        let entry = policy.get(pkg);
        let installed = entry.and_then(|e| e.installed.clone());
        let candidate = entry.and_then(|e| e.candidate.clone());
        let source = entry.and_then(|e| e.source.clone());

        let action = if let Some(ref inst) = installed
            && is_compatible(inst, &allowed)
        {
            "keep".to_owned()
        } else {
            let Some(ref cand) = candidate else {
                return Err((
                    2,
                    format!("package {pkg} is not installed and has no APT candidate"),
                ));
            };
            if !is_compatible(cand, &allowed) {
                return Err((
                    2,
                    format!(
                        "incompatible APT candidate for {pkg}: {cand} (upstream {}); allowed: {}",
                        debian_upstream_version(cand),
                        allowed.join(", ")
                    ),
                ));
            }
            targets.push(format!("{pkg}={cand}"));
            if installed.is_some() {
                "upgrade".to_owned()
            } else {
                "install".to_owned()
            }
        };

        packages.push(PackagePlan {
            package: pkg.to_owned(),
            action,
            installed_version: installed,
            candidate_version: candidate,
            source,
            allowed_versions: allowed,
        });
    }

    let mut simulated_installs = Vec::new();
    let mut simulated_removals = Vec::new();
    let mut download_bytes = 0u64;
    let mut installed_kib = 0u64;
    let mut privileged_commands = Vec::new();

    if !targets.is_empty() {
        let mut sim_args: Vec<OsString> = vec![
            "-s".into(),
            "-o".into(),
            "Debug::NoLocking=true".into(),
            "--no-install-recommends".into(),
            "install".into(),
        ];
        sim_args.extend(targets.iter().map(OsString::from));
        let (code, sim_out, sim_err) =
            run_cmd(temp_dir, "apt-sim", &apt_get, &sim_args, cancel.clone())
                .await
                .map_err(|error| (2, error))?;
        if code != Some(0) {
            return Err((
                2,
                format!(
                    "APT simulation failed (exit {code:?}): {}",
                    sanitize(&sim_err)
                ),
            ));
        }
        let (mut installs, removals) = parse_apt_simulation(&sim_out);
        if !removals.is_empty() {
            return Err((
                2,
                format!(
                    "refusing setup plan that removes packages: {}",
                    removals.join(", ")
                ),
            ));
        }
        if !installs.is_empty() {
            let mut show_args: Vec<OsString> = vec!["show".into()];
            for inst in &installs {
                show_args.push(format!("{}={}", inst.package, inst.version).into());
            }
            let (show_code, show_out, _) =
                run_cmd(temp_dir, "apt-show", &apt_cache, &show_args, cancel)
                    .await
                    .map_err(|error| (2, error))?;
            let sizes = if show_code == Some(0) {
                parse_apt_show_sizes(&show_out)
            } else {
                BTreeMap::new()
            };
            for inst in &mut installs {
                if let Some(&(dl, inst_size)) =
                    sizes.get(&(inst.package.clone(), inst.version.clone()))
                {
                    inst.download_bytes = Some(dl);
                    inst.installed_kib = Some(inst_size);
                    download_bytes = download_bytes.saturating_add(dl);
                    installed_kib = installed_kib.saturating_add(inst_size);
                }
            }
        }
        simulated_installs = installs;
        simulated_removals = removals;

        let euid = unsafe { libc::geteuid() };
        let mut cmd = Vec::new();
        if euid != 0 {
            if find_executable("sudo").is_none() {
                return Err((2, "sudo is required for privileged APT installation".into()));
            }
            cmd.push("sudo".to_owned());
            if !io::stdin().is_terminal() {
                cmd.push("-n".to_owned());
            }
        }
        cmd.extend([
            "apt-get".to_owned(),
            "install".to_owned(),
            "--no-install-recommends".to_owned(),
            "-y".to_owned(),
        ]);
        cmd.extend(targets.iter().cloned());
        privileged_commands.push(cmd);
    }

    let changes_required = !targets.is_empty();
    let plan = SetupPlan {
        schema_version: 1,
        packages,
        simulated_installs,
        simulated_removals,
        download_bytes,
        installed_kib,
        privileged_commands,
        wordlist,
        rollback_note: ROLLBACK_NOTE.to_owned(),
        changes_required,
    };
    Ok((plan, Some((apt_get, dpkg_query))))
}

async fn snapshot_dpkg(
    temp_dir: &Path,
    label: &str,
    dpkg_query: &Path,
    packages: &[String],
    cancel: watch::Receiver<bool>,
) -> Result<BTreeMap<String, (String, String)>, String> {
    if packages.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut args: Vec<OsString> =
        vec!["-W".into(), "-f=${Package}\t${Status}\t${Version}\n".into()];
    args.extend(packages.iter().map(OsString::from));
    let (code, stdout, stderr) = run_cmd(temp_dir, label, dpkg_query, &args, cancel).await?;
    // dpkg-query returns 1 when at least one queried package is not installed yet.
    if !matches!(code, Some(0 | 1)) {
        return Err(format!(
            "dpkg-query failed (exit {code:?}): {}",
            sanitize(&stderr)
        ));
    }
    Ok(parse_dpkg_status(&stdout))
}

fn diff_dpkg(
    before: &BTreeMap<String, (String, String)>,
    after: &BTreeMap<String, (String, String)>,
) -> Vec<PackageChange> {
    let all_keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let mut changes = Vec::new();
    for key in all_keys {
        let prev = before.get(key);
        let next = after.get(key);
        if prev != next {
            changes.push(PackageChange {
                package: key.clone(),
                before_status: prev.map(|(s, _)| s.clone()),
                before_version: prev.map(|(_, v)| v.clone()),
                after_status: next.map(|(s, _)| s.clone()),
                after_version: next.map(|(_, v)| v.clone()),
            });
        }
    }
    changes
}

fn write_json_stdout(value: &impl Serialize) -> Result<(), (u8, String)> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, value).map_err(|e| (1, e.to_string()))?;
    writeln!(stdout).map_err(|e| (1, e.to_string()))
}

pub async fn execute(options: SetupOptions) -> Result<u8, (u8, String)> {
    let temp = tempfile::Builder::new()
        .prefix("mergen-setup-")
        .tempdir()
        .map_err(|error| {
            (
                1,
                format!("cannot create temporary setup directory: {error}"),
            )
        })?;
    let (_cancel_tx, cancel) = watch::channel(false);
    let (plan, tools) = build_plan(temp.path(), cancel.clone()).await?;
    let (_, dpkg_query) = tools.expect("resolved apt-get and dpkg-query");

    if options.dry_run {
        if options.json {
            write_json_stdout(&plan)?;
        } else {
            print!("{}", display::render_setup_plan(&plan, options.lang));
        }
        return Ok(0);
    }

    if !plan.changes_required {
        let report = doctor::run(&options.data_directory)
            .await
            .map_err(|error| (1, error))?;
        let ok = report.ok;
        if options.json {
            let output = serde_json::json!({
                "schema_version": 1,
                "status": "already_satisfied",
                "changes_applied": false,
                "plan": plan,
                "doctor": report,
            });
            write_json_stdout(&output)?;
        } else {
            print!(
                "{}",
                display::render_setup_outcome(
                    "already_satisfied",
                    false,
                    &plan,
                    Some(&report),
                    &[],
                    options.lang
                )
            );
        }
        return Ok(if ok { 0 } else { 2 });
    }

    if !options.yes {
        if !io::stdin().is_terminal() {
            return Err((
                2,
                if options.lang.is_tr() {
                    "etkileşimsiz kurulum için --yes bayrağı gerekir".into()
                } else {
                    "non-interactive setup requires --yes".into()
                },
            ));
        }
        print!("{}", display::render_setup_plan(&plan, options.lang));
        print!(
            "{}",
            if options.lang.is_tr() {
                "Bu kurulum planı uygulansın mı? [e/H] "
            } else {
                "Apply this setup plan? [y/N] "
            }
        );
        io::stdout().flush().map_err(|e| (1, e.to_string()))?;
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|e| (1, e.to_string()))?;
        if !matches!(
            answer.trim(),
            "e" | "E" | "evet" | "EVET" | "y" | "Y" | "yes" | "YES"
        ) {
            return Err((
                130,
                if options.lang.is_tr() {
                    "kurulum kullanıcı tarafından iptal edildi".into()
                } else {
                    "setup declined".into()
                },
            ));
        }
    }

    let tracked_packages: Vec<String> = plan
        .simulated_installs
        .iter()
        .map(|p| p.package.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let before = snapshot_dpkg(
        temp.path(),
        "dpkg-before",
        &dpkg_query,
        &tracked_packages,
        cancel.clone(),
    )
    .await
    .map_err(|error| (1, error))?;

    let argv = &plan.privileged_commands[0];
    let program = if argv[0] == "sudo" {
        find_executable("sudo")
            .ok_or_else(|| (2, "sudo is required for privileged APT installation".into()))?
    } else {
        find_executable("apt-get").ok_or_else(|| (2, "apt-get not found on PATH".into()))?
    };
    let status = Command::new(&program)
        .args(&argv[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .map_err(|error| {
            (
                1,
                format!("failed to execute {}: {error}", program.display()),
            )
        })?;

    if !status.success() {
        let after = snapshot_dpkg(
            temp.path(),
            "dpkg-after",
            &dpkg_query,
            &tracked_packages,
            cancel,
        )
        .await
        .unwrap_or_default();
        let changed = diff_dpkg(&before, &after);
        if options.json {
            let output = serde_json::json!({
                "schema_version": 1,
                "status": "failed",
                "changes_applied": !changed.is_empty(),
                "exit_code": status.code(),
                "changed_packages": changed,
                "rollback_note": ROLLBACK_NOTE,
                "plan": plan,
            });
            write_json_stdout(&output)?;
        } else {
            print!(
                "{}",
                display::render_setup_outcome(
                    "failed",
                    !changed.is_empty(),
                    &plan,
                    None,
                    &changed,
                    options.lang
                )
            );
        }
        return Ok(1);
    }

    let report = doctor::run(&options.data_directory)
        .await
        .map_err(|error| (1, error))?;
    let ok = report.ok;
    if options.json {
        let output = serde_json::json!({
            "schema_version": 1,
            "status": "installed",
            "changes_applied": true,
            "plan": plan,
            "doctor": report,
        });
        write_json_stdout(&output)?;
    } else {
        print!(
            "{}",
            display::render_setup_outcome(
                "installed",
                true,
                &plan,
                Some(&report),
                &[],
                options.lang
            )
        );
    }
    Ok(if ok { 0 } else { 2 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_debian_upstream_versions() {
        assert_eq!(debian_upstream_version("2.4.1-0kali1"), "2.4.1");
        assert_eq!(debian_upstream_version("7.991+dfsg-1kali1"), "7.991");
        assert_eq!(debian_upstream_version("2.13.1-0kali3"), "2.13.1");
        assert_eq!(debian_upstream_version("0.13.1-1"), "0.13.1");
        assert_eq!(debian_upstream_version("8.22.0-1"), "8.22.0");
        assert_eq!(debian_upstream_version("1:2.4.1-1"), "2.4.1");
        assert_eq!(debian_upstream_version("2.13.1+ds-2"), "2.13.1");
        assert_eq!(debian_upstream_version("2.4.1"), "2.4.1");
    }

    #[test]
    fn parses_apt_policy_output() {
        let sample = "\
rustscan:
  Installed: (none)
  Candidate: 2.4.1-0kali1
  Version table:
     2.4.1-0kali1 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
nmap:
  Installed: 7.991+dfsg-1kali1
  Candidate: 7.991+dfsg-1kali1
  Version table:
 *** 7.991+dfsg-1kali1 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
        100 /var/lib/dpkg/status
";
        let policy = parse_apt_policy(sample);
        assert_eq!(
            policy["rustscan"],
            PolicyEntry {
                installed: None,
                candidate: Some("2.4.1-0kali1".into()),
                source: Some("http://http.kali.org/kali kali-rolling/main".into()),
            }
        );
        assert_eq!(
            policy["nmap"],
            PolicyEntry {
                installed: Some("7.991+dfsg-1kali1".into()),
                candidate: Some("7.991+dfsg-1kali1".into()),
                source: Some("http://http.kali.org/kali kali-rolling/main".into()),
            }
        );
    }

    #[test]
    fn parses_apt_simulation_and_removals() {
        let sample = "\
Reading package lists...
Inst rustscan (2.4.1-0kali1 kali-rolling [amd64])
Inst nmap [7.98-1] (7.991+dfsg-1kali1 kali-rolling [amd64])
Remv unrelated-pkg [1.0-1]
Conf rustscan (2.4.1-0kali1 kali-rolling [amd64])
";
        let (installs, removals) = parse_apt_simulation(sample);
        assert_eq!(
            installs,
            vec![
                SimulatedPackage {
                    package: "rustscan".into(),
                    version: "2.4.1-0kali1".into(),
                    download_bytes: None,
                    installed_kib: None,
                },
                SimulatedPackage {
                    package: "nmap".into(),
                    version: "7.991+dfsg-1kali1".into(),
                    download_bytes: None,
                    installed_kib: None,
                },
            ]
        );
        assert_eq!(removals, vec!["unrelated-pkg".to_owned()]);
    }

    #[test]
    fn parses_apt_show_sizes_and_dpkg_status() {
        let show = "\
Package: rustscan
Version: 2.4.1-0kali1
Installed-Size: 4609
Size: 1669108

Package: bubblewrap
Version: 0.13.1-1
Installed-Size: 139
Size: 56008
";
        let sizes = parse_apt_show_sizes(show);
        assert_eq!(
            sizes.get(&("rustscan".into(), "2.4.1-0kali1".into())),
            Some(&(1669108, 4609))
        );
        assert_eq!(
            sizes.get(&("bubblewrap".into(), "0.13.1-1".into())),
            Some(&(56008, 139))
        );

        let dpkg =
            "rustscan\tinstall ok installed\t2.4.1-0kali1\nnmap\tunknown ok not-installed\t\n";
        let status = parse_dpkg_status(dpkg);
        assert_eq!(
            status.get("rustscan"),
            Some(&("install ok installed".into(), "2.4.1-0kali1".into()))
        );
        assert_eq!(
            status.get("nmap"),
            Some(&("unknown ok not-installed".into(), "".into()))
        );
    }
}

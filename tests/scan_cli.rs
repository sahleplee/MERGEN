#![cfg(unix)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

struct FakeNmap {
    path: PathBuf,
    marker: PathBuf,
}

fn fake_nmap(root: &Path, mode: &str) -> FakeNmap {
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let marker = root.join("target-invoked");
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nmap/nmap-7.991-loopback.xml");
    let behavior = match mode {
        "success" => format!("cat '{}'", fixture.display()),
        "nonzero" => "printf 'retained partial output'; printf 'fake failure' >&2; exit 9".into(),
        "truncated" => "head -c 9000000 /dev/zero".into(),
        "timeout" | "cancel" => "sleep 5".into(),
        "badxml" => "printf '<nmaprun'".into(),
        _ => "exit 0".into(),
    };
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'Nmap version {} ( https://nmap.org )\\n'; exit 0; fi\nprintf target > '{}'\n{}\n",
        if mode == "unknown" { "8.0" } else { "7.991" },
        marker.display(),
        behavior
    );
    let path = bin.join("nmap");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let rustscan = bin.join("rustscan");
    fs::write(&rustscan, "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'rustscan 2.4.1\\n'; else printf '127.0.0.1 -> [18080,18081]\\n'; fi\n").unwrap();
    fs::set_permissions(&rustscan, fs::Permissions::from_mode(0o700)).unwrap();
    let curl = bin.join("curl");
    fs::write(&curl, r#"#!/bin/sh
if [ "$1" = "-q" ] && [ "$2" = "--version" ]; then printf 'curl 8.22.0 (fixture)\n'; exit 0; fi
permitted=false
for arg do case "$arg" in http://127.0.0.1:18080/|http://127.0.0.1:1/|http://127.0.0.2:18081/) permitted=true ;; esac; done
[ "$permitted" = true ] || exit 88
printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n' >&2
printf 'ok'
"#).unwrap();
    fs::set_permissions(curl, fs::Permissions::from_mode(0o700)).unwrap();
    FakeNmap { path: bin, marker }
}

fn command(root: &Path, data: &Path, fake: &FakeNmap, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mergen"));
    command
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .env(
            "PATH",
            format!("{}:/usr/local/bin:/usr/bin:/bin", fake.path.display()),
        )
        .current_dir(root)
        .stdin(Stdio::null());
    command
}

fn scan_args() -> [&'static str; 7] {
    [
        "scan",
        "127.0.0.1",
        "--ports",
        "18080,18081",
        "--yes",
        "--profile",
        "quick",
    ]
}

fn run_scan(root: &Path, data: &Path, fake: &FakeNmap, extra: &[&str]) -> Output {
    let mut args = scan_args().to_vec();
    args.extend(extra);
    command(root, data, fake, &args).output().unwrap()
}

fn get_report(root: &Path, data: &Path, fake: &FakeNmap, output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let id = stdout
        .lines()
        .find_map(|line| {
            line.strip_prefix("Tarama ID :")
                .or_else(|| line.strip_prefix("Scan ID   :"))
                .map(str::trim)
                .or_else(|| {
                    line.strip_prefix("scan ")
                        .and_then(|rest| rest.split_whitespace().next())
                        .map(|s| s.trim_end_matches(':'))
                })
        })
        .expect("scan ID in summary");
    let report = command(root, data, fake, &["report", id]).output().unwrap();
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    serde_json::from_slice(&report.stdout).unwrap()
}

fn status_code(output: &Output) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    output
        .status
        .code()
        .or_else(|| output.status.signal().map(|signal| 128 + signal))
}

fn evidence<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == id)
        .unwrap()
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn successful_scan_links_inventory_to_hashed_xml_evidence() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "success");
    let real_rustscan = root.path().join("rustscan-real");
    fs::rename(fake.path.join("rustscan"), &real_rustscan).unwrap();
    std::os::unix::fs::symlink(&real_rustscan, fake.path.join("rustscan")).unwrap();
    let output = run_scan(root.path(), &data, &fake, &[]);
    assert_eq!(
        status_code(&output),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = get_report(root.path(), &data, &fake, &output);
    assert_eq!(
        report["tasks"][0]["execution"]["executable"],
        fs::canonicalize(real_rustscan).unwrap().to_str().unwrap()
    );
    assert_eq!(report["tasks"][0]["execution"]["tool_version"], "2.4.1");
    assert_eq!(report["scan"]["status"], "completed");
    assert_eq!(
        serde_json::json!(&report["scan"]["modules"].as_array().unwrap()[..2]),
        serde_json::json!(["rustscan_port_discovery", "nmap_service_detection"])
    );
    assert_eq!(
        report["tasks"][1]["dependencies"][0],
        report["tasks"][0]["id"]
    );
    assert_eq!(report["observations"].as_array().unwrap().len(), 5);
    for observation in report["observations"].as_array().unwrap() {
        let id = observation["evidence_id"].as_str().unwrap();
        let item = evidence(&report, id);
        let bytes = fs::read(data.join(item["path"].as_str().unwrap())).unwrap();
        assert_eq!(item["sha256"], hex(&bytes));
        assert!(!item["truncated"].as_bool().unwrap());
    }
    assert!(fs::metadata(data.join(report["scan"]["id"].as_str().unwrap())).is_ok());
}

#[test]
fn nonzero_exit_retains_raw_stdout_and_stderr() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "nonzero");
    let output = run_scan(root.path(), &data, &fake, &[]);
    assert_eq!(status_code(&output), Some(3));
    let report = get_report(root.path(), &data, &fake, &output);
    assert_eq!(report["scan"]["status"], "partial");
    assert_eq!(report["evidence"].as_array().unwrap().len(), 4);
    for item in report["evidence"].as_array().unwrap() {
        assert_eq!(item["truncated"], false);
        let bytes = fs::read(data.join(item["path"].as_str().unwrap())).unwrap();
        assert_eq!(item["sha256"], hex(&bytes));
    }
}

#[test]
fn malformed_or_truncated_xml_never_succeeds() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "badxml");
    let output = run_scan(root.path(), &data, &fake, &[]);
    assert_eq!(status_code(&output), Some(3));
    assert_eq!(
        get_report(root.path(), &data, &fake, &output)["scan"]["status"],
        "partial"
    );

    let root2 = TempDir::new().unwrap();
    let data2 = root2.path().join("history");
    let fake2 = fake_nmap(root2.path(), "truncated");
    let output2 = run_scan(root2.path(), &data2, &fake2, &[]);
    assert_eq!(status_code(&output2), Some(3));
    let report = get_report(root2.path(), &data2, &fake2, &output2);
    assert_eq!(report["scan"]["status"], "partial");
    assert!(
        report["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["path"].as_str().unwrap().contains("-nmap."))
            .all(|item| item["truncated"] == true)
    );
    assert_eq!(report["observations"].as_array().unwrap().len(), 2);
}

#[test]
fn timeout_saves_partial_failure() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "timeout");
    let output = run_scan(root.path(), &data, &fake, &["--task-timeout", "1"]);
    assert_eq!(status_code(&output), Some(3));
    let report = get_report(root.path(), &data, &fake, &output);
    assert_eq!(report["scan"]["status"], "partial");
    assert!(
        report["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["path"].as_str().unwrap().contains("-nmap."))
            .all(|item| item["truncated"] == true)
    );
}

#[test]
fn service_batches_share_target_budget_and_keep_independent_targets_running() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "success");
    let ports = (1..=24_001)
        .step_by(2)
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(",");
    fs::write(root.path().join("ports"), &ports).unwrap();
    fs::write(
        root.path().join("scope.toml"),
        "allow = [\"127.0.0.1\", \"127.0.0.2\"]\n",
    )
    .unwrap();
    fs::write(
        fake.path.join("rustscan"),
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then printf 'rustscan 2.4.1\n'; exit 0; fi
for arg do
  case "$arg" in 127.0.0.1|127.0.0.2) target="$arg" ;; esac
done
case "$target" in
127.0.0.1) printf '127.0.0.1 -> ['; cat '{root}/ports'; printf ']\n' ;;
127.0.0.2) printf '127.0.0.2 -> [18081]\n' ;;
*) exit 91 ;;
esac
"#,
            root = root.path().display()
        ),
    )
    .unwrap();
    fs::write(fake.path.join("nmap"), format!(r#"#!/bin/sh
if [ "$1" = "--version" ]; then printf 'Nmap version 7.991\n'; exit 0; fi
for arg do target="$arg"; done
printf '%s\n' "$target" >> '{root}/calls'
case "$target:$7" in
127.0.0.1:1,*) sleep 0.3; port=1; extra='<extraports state="closed" count="999"/>' ;;
127.0.0.1:*) sleep 5; exit 92 ;;
127.0.0.2:18081) port=18081; extra='' ;;
*) exit 93 ;;
esac
printf '<nmaprun scanner="nmap" version="7.991"><host><address addr="%s" addrtype="ipv4"/><ports>%s<port protocol="tcp" portid="%s"><state state="open"/><service name="http" method="probed"/></port></ports></host><runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>\n' "$target" "$extra" "$port"
"#, root = root.path().display())).unwrap();
    let output = command(
        root.path(),
        &data,
        &fake,
        &[
            "scan",
            "--scope",
            "scope.toml",
            "--task-timeout",
            "2",
            "--yes",
            "--profile",
            "quick",
            "--ports",
            &ports,
        ],
    )
    .output()
    .unwrap();
    assert_eq!(
        status_code(&output),
        Some(3),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = get_report(root.path(), &data, &fake, &output);
    assert_eq!(report["scan"]["status"], "partial");
    assert_eq!(
        fs::read_to_string(root.path().join("calls"))
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        ["127.0.0.1", "127.0.0.1", "127.0.0.2"]
    );
    let tasks = report["tasks"].as_array().unwrap();
    let first: Vec<_> = tasks
        .iter()
        .filter(|task| task["target"] == "127.0.0.1" && task["module"] == "nmap_service_detection")
        .collect();
    assert_eq!(first[0]["status"], "succeeded");
    assert_eq!(first[1]["status"], "failed");
    assert!(first[1]["detail"].as_str().unwrap().contains("TimedOut"));
    assert!(first.len() > 2);
    for task in &first[2..] {
        assert_eq!(task["status"], "skipped");
        assert!(task["started_at"].is_null());
        assert!(
            task["detail"]
                .as_str()
                .unwrap()
                .contains("time budget exhausted")
        );
        assert_eq!(task["dependencies"][0], tasks[0]["id"]);
        assert!(!task["source_evidence_ids"].as_array().unwrap().is_empty());
        assert!(
            !report["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|evidence| evidence["task_id"] == task["id"])
        );
    }
    for (target, port) in [("127.0.0.1", 1), ("127.0.0.2", 18081)] {
        assert!(report["observations"].as_array().unwrap().iter().any(
            |observation| observation["kind"] == "service"
                && observation["address"] == target
                && observation["port"] == port
        ));
    }
}

#[test]
fn unsupported_version_never_invokes_target_and_never_creates_scan_artifacts() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "unknown");
    let output = run_scan(root.path(), &data, &fake, &[]);
    assert_eq!(status_code(&output), Some(2));
    assert!(!fake.marker.exists());
    assert!(!fs::read_dir(&data).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("scan-")
    }));
}

#[test]
fn unqualified_rustscan_banner_never_invokes_targets_or_creates_scan_artifacts() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "success");
    let discovery_marker = root.path().join("discovery-invoked");
    fs::write(fake.path.join("rustscan"), format!("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'rustscan 2.3.0\\n'; exit 0; fi\nprintf invoked > '{}'\n", discovery_marker.display())).unwrap();
    let output = run_scan(root.path(), &data, &fake, &[]);
    assert_eq!(status_code(&output), Some(2));
    assert!(!fake.marker.exists());
    assert!(!discovery_marker.exists());
    assert!(!fs::read_dir(data).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("scan-")
    }));
}

#[test]
fn consent_scope_and_dry_run_rejections_leave_history_uncreated() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "success");
    let no_yes = command(
        root.path(),
        &data,
        &fake,
        &["scan", "127.0.0.1", "--ports", "80"],
    )
    .output()
    .unwrap();
    assert_eq!(status_code(&no_yes), Some(2));
    assert!(!data.exists());
    let missing_ports = command(
        root.path(),
        &data,
        &fake,
        &["scan", "127.0.0.1", "--dry-run"],
    )
    .output()
    .unwrap();
    assert_eq!(status_code(&missing_ports), Some(0));
    let web = command(
        root.path(),
        &data,
        &fake,
        &["scan", "https://127.0.0.1/", "--ports", "80", "--yes"],
    )
    .output()
    .unwrap();
    assert_eq!(status_code(&web), Some(2));
    let dry = command(
        root.path(),
        &data,
        &fake,
        &["scan", "127.0.0.1", "--ports", "80", "--dry-run", "--json"],
    )
    .output()
    .unwrap();
    assert_eq!(status_code(&dry), Some(0));
    let preview: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(preview["execution_available"], true);
    assert_eq!(preview["available_modules"][0], "rustscan_port_discovery");
    assert_eq!(
        preview["runtime_checks"],
        "Tool versions, DNS IPv4 pins and required isolation are checked only after confirmation; dry-run makes no connections"
    );
    assert!(!data.exists());
    assert!(!fake.marker.exists());
}

#[test]
fn sigint_saves_cancelled_scan_and_exits_130() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("history");
    let fake = fake_nmap(root.path(), "cancel");
    let mut child = command(
        root.path(),
        &data,
        &fake,
        &[
            "scan",
            "127.0.0.1",
            "--ports",
            "18080,18081",
            "--yes",
            "--task-timeout",
            "10",
        ],
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    wait_for(&fake.marker, &mut child);
    thread::sleep(Duration::from_millis(100));
    unsafe {
        libc::kill(child.id() as i32, libc::SIGINT);
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(status_code(&output), Some(130));
    let report = get_report(root.path(), &data, &fake, &output);
    assert_eq!(report["scan"]["status"], "cancelled");
    assert!(
        report["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["path"].as_str().unwrap().contains("-nmap."))
            .all(|item| item["truncated"] == true)
    );
}

fn wait_for(marker: &Path, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() && Instant::now() < deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "CLI exited before starting target invocation"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(marker.exists(), "target invocation did not start");
}

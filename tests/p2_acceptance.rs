#![cfg(unix)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const A: &str = "192.0.2.10";
const B: &str = "192.0.2.11";

struct Lab {
    root: TempDir,
    data: PathBuf,
}

impl Lab {
    fn new(discovery: &str, nmap: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        fs::create_dir(&bin).unwrap();
        fs::write(
            root.path().join("scope.toml"),
            format!("allow = [\"{A}\", \"{B}\"]\nexclude = [\"192.0.2.99\"]\n"),
        )
        .unwrap();
        for (tool, version, mode, body) in [
            (
                "rustscan",
                "rustscan 2.4.1",
                discovery,
                r#"
case "$mode:$target" in
  empty:192.0.2.10) exit 0 ;;
  diagnostic:192.0.2.10) printf 'scanner could not inspect target' >&2; exit 0 ;;
  fail:192.0.2.10) printf 'discovery failed' >&2; exit 9 ;;
  malformed:192.0.2.10) printf 'not greppable output'; exit 0 ;;
  outside-ip:192.0.2.10) printf '192.0.2.99 -> [18080]\n'; exit 0 ;;
  outside-port:192.0.2.10) printf '192.0.2.10 -> [9999]\n'; exit 0 ;;
  timeout:192.0.2.10) printf 'unfinished discovery' >&2; sleep 8; exit 0 ;;
esac
printf '%s -> [%s,%s]\n' "$target" "$port" "$port"
"#,
            ),
            (
                "nmap",
                "Nmap version 7.991 ( https://nmap.org )",
                nmap,
                r#"
method=probed
case "$mode:$target" in
  fail:192.0.2.10) printf 'partial xml'; printf 'service detection failed' >&2; exit 9 ;;
  malformed:192.0.2.10) printf '<nmaprun'; exit 0 ;;
  outside-ip:192.0.2.10) target=192.0.2.99 ;;
  outside-port:192.0.2.10) port=9999 ;;
  table:192.0.2.10) method=table ;;
  timeout:192.0.2.11|cancel:192.0.2.11) printf 'unfinished service detection' >&2; sleep 8; exit 0 ;;
esac
printf '<nmaprun scanner="nmap" version="7.991"><host><address addr="%s" addrtype="ipv4"/><ports><port protocol="tcp" portid="%s"><state state="open"/><service name="%s" method="%s"/></port></ports></host><runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>\n' "$target" "$port" "$service" "$method"
"#,
            ),
        ] {
            let script = format!(
                r#"#!/bin/sh
if [ "$1" = "--version" ]; then printf '%s\n' '{version}'; exit 0; fi
mode='{mode}'
target=''
for arg do
  case "$arg" in 192.0.2.10|192.0.2.11) target="$arg" ;; esac
done
case "$target" in
  192.0.2.10) port=18080; service=http ;;
  192.0.2.11) port=12222; service=ssh ;;
  *) printf 'unexpected target' >&2; exit 88 ;;
esac
printf '%s\n' "$@" > '{root}/{tool}-'"$target"'.args'
printf 'invoked\n' >> '{root}/{tool}-'"$target"'.calls'
{body}
"#,
                root = root.path().display()
            );
            let path = bin.join(tool);
            fs::write(&path, script).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let curl = bin.join("curl");
        fs::write(
            &curl,
            r#"#!/bin/sh
if [ "$1" = "-q" ] && [ "$2" = "--version" ]; then printf 'curl 8.22.0 (fixture)\n'; exit 0; fi
permitted=false
for arg do case "$arg" in http://192.0.2.10:18080/) permitted=true ;; esac; done
[ "$permitted" = true ] || exit 88
printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n' >&2
printf 'ok'
"#,
        )
        .unwrap();
        fs::set_permissions(curl, fs::Permissions::from_mode(0o700)).unwrap();
        let data = root.path().join("data");
        Self { root, data }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mergen"));
        command
            .arg("--data-dir")
            .arg(&self.data)
            .args(args)
            .env(
                "PATH",
                format!(
                    "{}:/usr/local/bin:/usr/bin:/bin",
                    self.root.path().join("bin").display()
                ),
            )
            .current_dir(self.root.path())
            .stdin(Stdio::null());
        command
    }

    fn scan(&self, extra: &[&str]) -> Command {
        let mut command = self.command(&[
            "scan",
            "--scope",
            "scope.toml",
            "--ports",
            "12222,18080",
            "--yes",
            "--profile",
            "quick",
        ]);
        command.args(extra);
        command
    }

    fn report(&self, output: &Output, code: i32, status: &str) -> Value {
        assert_eq!(
            output.status.code(),
            Some(code),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let list = self.command(&["scans", "list", "--json"]).output().unwrap();
        assert!(list.status.success());
        let scans: Value = serde_json::from_slice(&list.stdout).unwrap();
        assert_eq!(scans.as_array().unwrap().len(), 1);
        let id = scans[0]["id"].as_str().unwrap();
        let result = self.command(&["report", id]).output().unwrap();
        assert!(result.status.success());
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["scan"]["status"], status);
        assert_eq!(report["schema_version"], 1);
        assert!(report["scan"]["finished_at"].is_string());
        for evidence in report["evidence"].as_array().unwrap() {
            let bytes = fs::read(self.data.join(evidence["path"].as_str().unwrap())).unwrap();
            let hash: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(evidence["sha256"], hash);
        }
        for observation in report["observations"].as_array().unwrap() {
            let evidence = report["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["id"] == observation["evidence_id"])
                .expect("linked evidence");
            assert!(
                report["tasks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|t| t["id"] == evidence["task_id"])
            );
        }
        report
    }

    fn calls(&self, tool: &str, target: &str) -> usize {
        fs::read_to_string(self.root.path().join(format!("{tool}-{target}.calls")))
            .map_or(0, |text| text.lines().count())
    }
}

fn services(report: &Value, target: &str) -> Vec<String> {
    report["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["kind"] == "service" && o["address"] == target)
        .map(|o| {
            assert_eq!(o["method"], "probed");
            o["name"].as_str().unwrap().to_owned()
        })
        .collect()
}

fn has_discovery(report: &Value, target: &str) -> bool {
    report["observations"].as_array().unwrap().iter().any(|o| {
        o["kind"] == "open_tcp_port"
            && o["address"] == target
            && report["evidence"].as_array().unwrap().iter().any(|e| {
                e["id"] == o["evidence_id"]
                    && e["path"].as_str().unwrap().ends_with("rustscan.stdout")
            })
    })
}

#[test]
fn unqualified_binary_reporting_230_never_starts_target_work() {
    let lab = Lab::new("success", "success");
    let program = lab.root.path().join("bin/rustscan");
    let script = fs::read_to_string(&program)
        .unwrap()
        .replace("rustscan 2.4.1", "rustscan 2.3.0");
    fs::write(&program, script).unwrap();
    let output = lab.scan(&[]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    for target in [A, B] {
        assert_eq!(lab.calls("rustscan", target), 0);
        assert_eq!(lab.calls("nmap", target), 0);
    }
    assert!(!fs::read_dir(&lab.data).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("scan-")
    }));
}

#[test]
fn duplicate_discovery_runs_one_dependent_task_and_preserves_both_targets() {
    let lab = Lab::new("success", "success");
    let output = lab.scan(&[]).output().unwrap();
    let report = lab.report(&output, 0, "completed");
    assert_eq!(
        report["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|task| matches!(
                task["module"].as_str(),
                Some("rustscan_port_discovery" | "nmap_service_detection")
            ))
            .count(),
        4
    );
    assert_eq!(services(&report, A), ["http"]);
    assert_eq!(services(&report, B), ["ssh"]);
    let responses: Vec<_> = report["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|observation| observation["kind"] == "http_response")
        .collect();
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0]["url"], "http://192.0.2.10:18080/");
    assert_eq!(responses[0]["address"], A);
    assert_eq!(responses[0]["status"], 200);
    for (target, port) in [(A, "18080"), (B, "12222")] {
        assert!(has_discovery(&report, target));
        assert_eq!(lab.calls("rustscan", target), 1);
        assert_eq!(lab.calls("nmap", target), 1);
        let args = fs::read_to_string(lab.root.path().join(format!("nmap-{target}.args"))).unwrap();
        let args: Vec<_> = args.lines().collect();
        let position = args.iter().position(|arg| *arg == "-p").unwrap();
        assert_eq!(args[position + 1], port);
        let task = report["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|task| {
                task["target"] == target
                    && task["execution"]["args"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|arg| arg == "-sV")
            })
            .unwrap();
        assert_eq!(task["dependencies"].as_array().unwrap().len(), 1);
        assert!(!task["reason"].as_str().unwrap().is_empty());
        let source = task["source_evidence_ids"].as_array().unwrap();
        assert_eq!(source.len(), 1);
        let evidence = report["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == source[0])
            .unwrap();
        assert!(
            evidence["path"]
                .as_str()
                .unwrap()
                .ends_with("rustscan.stdout")
        );
        assert_eq!(evidence["task_id"], task["dependencies"][0]);
    }
}

#[test]
fn port_table_http_guess_does_not_authorize_an_http_task() {
    let lab = Lab::new("success", "table");
    let output = lab.scan(&[]).output().unwrap();
    let report = lab.report(&output, 0, "completed");
    assert!(report["observations"].as_array().unwrap().iter().any(
        |observation| observation["kind"] == "service"
            && observation["address"] == A
            && observation["name"] == "http"
            && observation["method"] == "table"
    ));
    assert!(
        !report["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|task| task["module"] == "http_verification")
    );
}

#[test]
fn empty_stdout_with_a_diagnostic_is_not_a_verified_empty_discovery() {
    let lab = Lab::new("diagnostic", "success");
    let output = lab.scan(&[]).output().unwrap();
    let report = lab.report(&output, 3, "partial");
    assert_eq!(lab.calls("nmap", A), 0);
    assert_eq!(services(&report, B), ["ssh"]);
    assert!(
        report["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|task| task["target"] == A && task["status"] == "failed")
    );
    let diagnostic = report["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| {
            e["path"]
                .as_str()
                .unwrap()
                .ends_with("192.0.2.10-rustscan.stderr")
        })
        .unwrap();
    assert_eq!(
        fs::read(lab.data.join(diagnostic["path"].as_str().unwrap())).unwrap(),
        b"scanner could not inspect target"
    );
    assert_eq!(diagnostic["truncated"], false);
}

#[test]
fn successful_empty_discovery_never_runs_nmap() {
    let lab = Lab::new("empty", "success");
    let output = lab.scan(&[]).output().unwrap();
    let report = lab.report(&output, 0, "completed");
    assert_eq!(lab.calls("nmap", A), 0);
    assert_eq!(
        report["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|task| matches!(
                task["module"].as_str(),
                Some("rustscan_port_discovery" | "nmap_service_detection")
            ))
            .count(),
        3
    );
    assert!(services(&report, A).is_empty());
    assert_eq!(services(&report, B), ["ssh"]);
}

#[test]
fn tool_failures_preserve_discovery_and_allow_independent_target() {
    for (discovery, nmap) in [
        ("fail", "success"),
        ("malformed", "success"),
        ("success", "fail"),
        ("success", "malformed"),
    ] {
        let lab = Lab::new(discovery, nmap);
        let output = lab.scan(&[]).output().unwrap();
        let report = lab.report(&output, 3, "partial");
        assert_eq!(services(&report, B), ["ssh"]);
        assert!(services(&report, A).is_empty());
        assert_eq!(has_discovery(&report, A), discovery == "success");
        assert_eq!(lab.calls("nmap", A), usize::from(discovery == "success"));
        assert!(
            report["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["target"] == A && t["status"] == "failed")
        );
    }
}

#[test]
fn foreign_tool_targets_and_ports_never_become_inventory_or_dependent_work() {
    for (discovery, nmap) in [
        ("outside-ip", "success"),
        ("outside-port", "success"),
        ("success", "outside-ip"),
        ("success", "outside-port"),
    ] {
        let lab = Lab::new(discovery, nmap);
        let output = lab.scan(&[]).output().unwrap();
        let report = lab.report(&output, 3, "partial");
        assert_eq!(services(&report, B), ["ssh"]);
        assert!(services(&report, A).is_empty());
        assert_eq!(lab.calls("nmap", A), usize::from(discovery == "success"));
        assert!(
            report["observations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|o| { (o["address"] == A || o["address"] == B) && o["port"] != 9999 })
        );
    }
}

#[test]
fn timeout_retains_completed_work_and_marks_only_interrupted_capture_truncated() {
    for (discovery, nmap, failed_target) in [("timeout", "success", A), ("success", "timeout", B)] {
        let lab = Lab::new(discovery, nmap);
        let output = lab.scan(&["--task-timeout", "1"]).output().unwrap();
        let report = lab.report(&output, 3, "partial");
        let completed = if failed_target == A { B } else { A };
        assert_eq!(
            services(&report, completed),
            [if completed == A { "http" } else { "ssh" }]
        );
        for evidence in report["evidence"].as_array().unwrap() {
            let path = evidence["path"].as_str().unwrap();
            let failed_tool = if discovery == "timeout" {
                "rustscan"
            } else {
                "nmap"
            };
            let truncated = path.contains(&format!("{failed_target}-{failed_tool}."));
            assert_eq!(evidence["truncated"], truncated);
        }
        if nmap == "timeout" {
            assert!(has_discovery(&report, B));
        }
    }
}

#[test]
fn cancellation_keeps_completed_target_and_current_discovery() {
    let lab = Lab::new("success", "cancel");
    let mut child = lab
        .scan(&["--task-timeout", "10"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let marker = lab.root.path().join(format!("nmap-{B}.calls"));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !marker.exists() && Instant::now() < deadline {
        assert!(
            child.try_wait().unwrap().is_none(),
            "scan exited before second target"
        );
        thread::sleep(Duration::from_millis(20));
    }
    if !marker.exists() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("second Nmap task never started");
    }
    // The marker is emitted after the task starts, so the scan's SIGINT handler is installed.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    let output = child.wait_with_output().unwrap();
    let report = lab.report(&output, 130, "cancelled");
    assert_eq!(services(&report, A), ["http"]);
    assert!(has_discovery(&report, A));
    assert!(has_discovery(&report, B));
    assert!(services(&report, B).is_empty());
    assert!(
        report["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["target"] == B && t["status"] == "cancelled")
    );
}

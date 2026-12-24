#![cfg(unix)]

use mergen::{
    model::{Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus},
    scope::Scope,
    store::Store,
};
use serde_json::Value;
use std::{
    fs,
    process::{Command, Output},
};

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mergen"))
}

fn json(output: Output) -> Value {
    assert!(output.status.success(), "{:?}", output.stderr);
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn history_recovers_and_exports_stored_report() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("mergen");
    let output = root.path().join("report.json");
    let mut store = Store::open(&data).unwrap();
    store
        .save(&Report {
            schema_version: REPORT_SCHEMA_VERSION,
            scan: Scan {
                id: "sample".into(),
                modules: vec![],
                scope: Scope::parse(Some("192.0.2.10"), None).unwrap(),
                profile: Profile::Standard,
                limits: Profile::Standard.limits(),
                insecure_tls: false,
                status: ScanStatus::Running,
                started_at: "2026-11-14T00:00:00Z".into(),
                finished_at: None,
            },
            tasks: vec![],
            observations: vec![],
            evidence: vec![],
            findings: vec![],
        })
        .unwrap();

    let cli = || {
        let mut command = command();
        command.arg("--data-dir").arg(&data);
        command
    };
    assert_eq!(
        cli()
            .args(["scans", "list"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    drop(store);
    let scans = json(cli().args(["scans", "list", "--json"]).output().unwrap());
    assert_eq!(scans[0]["status"], "interrupted");
    assert!(scans[0]["finished_at"].as_str().unwrap().ends_with('Z'));
    let shown = json(
        cli()
            .args(["scans", "show", "sample", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(shown["scan"], scans[0]);
    assert_eq!(
        shown,
        json(cli().args(["report", "sample"]).output().unwrap())
    );

    let export = || {
        cli()
            .args(["report", "sample", "--output"])
            .arg(&output)
            .output()
            .unwrap()
    };
    assert!(export().status.success());
    assert_eq!(export().status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(output).unwrap()).unwrap(),
        shown
    );
    assert_eq!(
        cli()
            .args(["scans", "show", "missing"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn dry_run_leaves_data_path_absent_and_history_uses_absolute_xdg() {
    let root = tempfile::tempdir().unwrap();
    let xdg = root.path().join("nested/share");
    let data = xdg.join("mergen");
    let preview = command()
        .env("XDG_DATA_HOME", &xdg)
        .args(["scan", "192.0.2.10", "--dry-run"])
        .arg("--data-dir")
        .arg(&data)
        .output()
        .unwrap();
    assert!(preview.status.success());
    assert!(!data.exists());
    let init = command()
        .env("XDG_DATA_HOME", &xdg)
        .args(["scans", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(json(init), serde_json::json!([]));
    assert!(data.is_dir());
    let relative = command()
        .env("XDG_DATA_HOME", "relative")
        .args(["scans", "list"])
        .output()
        .unwrap();
    assert_eq!(relative.status.code(), Some(2));
}

#[test]
fn scans_delete_requires_yes_noninteractive_and_removes_evidence() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("mergen");
    let mut store = Store::open(&data).unwrap();
    for id in ["scan-a", "scan-b"] {
        store
            .save(&Report {
                schema_version: REPORT_SCHEMA_VERSION,
                scan: Scan {
                    id: id.into(),
                    modules: vec![],
                    scope: Scope::parse(Some("192.0.2.10"), None).unwrap(),
                    profile: Profile::Standard,
                    limits: Profile::Standard.limits(),
                    insecure_tls: false,
                    status: ScanStatus::Completed,
                    started_at: "2026-11-14T00:00:00Z".into(),
                    finished_at: Some("2026-11-14T00:01:00Z".into()),
                },
                tasks: vec![],
                observations: vec![],
                evidence: vec![],
                findings: vec![],
            })
            .unwrap();
        let ev = data.join(id);
        fs::create_dir(&ev).unwrap();
        fs::write(ev.join("raw.txt"), b"ok").unwrap();
    }
    drop(store);

    let cli = || {
        let mut cmd = command();
        cmd.arg("--data-dir").arg(&data);
        cmd
    };

    // Non-TTY without --yes must fail with exit 2 and keep data intact.
    let refused = cli()
        .args(["scans", "delete", "scan-a"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(data.join("scan-a").exists());

    // Missing scan returns exit 1.
    let missing = cli()
        .args(["scans", "delete", "scan-missing", "--yes"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));

    // Delete single scan with --yes --json.
    let del_one = json(
        cli()
            .args(["scans", "delete", "scan-a", "--yes", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(del_one["count"], 1);
    assert_eq!(del_one["deleted"], serde_json::json!(["scan-a"]));
    assert!(!data.join("scan-a").exists());
    assert!(data.join("scan-b").exists());

    // Delete all without --yes fails with exit 2.
    let refused_all = cli()
        .args(["scans", "delete", "--all"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(refused_all.status.code(), Some(2));
    assert!(data.join("scan-b").exists());

    // Delete all with --yes --json clears everything.
    let del_all = json(
        cli()
            .args(["scans", "delete", "--all", "--yes", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(del_all["count"], 1);
    assert_eq!(del_all["deleted"], serde_json::json!(["scan-b"]));
    assert!(!data.join("scan-b").exists());
    assert_eq!(
        json(cli().args(["scans", "list", "--json"]).output().unwrap()),
        serde_json::json!([])
    );
}

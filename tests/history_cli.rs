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

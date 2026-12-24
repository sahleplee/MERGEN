#![cfg(unix)]

use mergen::{
    model::{
        Evidence, Observation, Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus, Task,
        TaskStatus,
    },
    report::export_json,
    scope::Scope,
    store::Store,
};
use std::{fs, num::NonZeroU16, os::unix::fs::PermissionsExt};

fn report() -> Report {
    Report {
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
        tasks: vec![Task {
            id: "task".into(),
            module: "fixture".into(),
            target: "192.0.2.10".into(),
            dependencies: vec![],
            reason: "storage fixture".into(),
            source_evidence_ids: vec![],
            status: TaskStatus::Running,
            detail: None,
            started_at: None,
            finished_at: None,
            execution: None,
        }],
        observations: vec![Observation::OpenTcpPort {
            address: "192.0.2.10".parse().unwrap(),
            port: NonZeroU16::new(8080).unwrap(),
            evidence_id: "evidence".into(),
        }],
        evidence: vec![Evidence {
            id: "evidence".into(),
            task_id: "task".into(),
            path: "fixture.txt".into(),
            sha256: Some("0".repeat(64)),
            location: None,
            truncated: false,
        }],
        findings: vec![],
    }
}

#[test]
fn snapshot_round_trips_and_interrupted_recovery_is_idempotent() {
    let directory = tempfile::tempdir().unwrap();
    let data = directory.path().join("data");
    let report = report();
    let mut store = Store::open(&data).unwrap();
    store.save(&report).unwrap();
    assert!(Store::open(&data).is_err());
    assert!(store.load("missing").unwrap().is_none());
    let saved = store.load("sample").unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(saved).unwrap(),
        serde_json::to_value(report).unwrap()
    );
    drop(store);

    let mut store = Store::open(&data).unwrap();
    let finished = "2026-11-14T00:01:00Z";
    assert_eq!(store.recover_interrupted(finished).unwrap(), 1);
    assert_eq!(store.recover_interrupted(finished).unwrap(), 0);
    let recovered = store.load("sample").unwrap().unwrap();
    assert!(matches!(recovered.scan.status, ScanStatus::Interrupted));
    assert!(matches!(recovered.tasks[0].status, TaskStatus::Interrupted));
    assert_eq!(recovered.tasks[0].finished_at.as_deref(), Some(finished));
    assert_eq!(recovered.evidence.len(), 1);
    assert_eq!(store.list().unwrap().len(), 1);
    assert_eq!(
        fs::metadata(&data).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let db_mode = fs::metadata(data.join("scans.sqlite3"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(db_mode & 0o777, 0o600);
}

#[test]
fn failure_keeps_previous_snapshot() {
    let directory = tempfile::tempdir().unwrap();
    let data = directory.path().join("data");
    let mut store = Store::open(&data).unwrap();
    let mut report = report();
    store.save(&report).unwrap();
    let db = rusqlite::Connection::open(data.join("scans.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER deny_update BEFORE UPDATE ON scans
         BEGIN SELECT RAISE(ABORT, 'injected write failure'); END;",
    )
    .unwrap();
    report.scan.status = ScanStatus::Completed;
    assert!(store.save(&report).is_err());
    assert!(store.recover_interrupted("later").is_err());
    let original = store.load("sample").unwrap().unwrap();
    assert!(matches!(original.scan.status, ScanStatus::Running));
    assert_eq!(original.evidence.len(), 1);
    report.schema_version = 2;
    assert!(store.save(&report).is_err());
}

#[test]
fn snapshots_reserve_space_for_recovery_without_blocking_other_scans() {
    const CAP: usize = 16 * 1024 * 1024;
    let directory = tempfile::tempdir().unwrap();
    let mut store = Store::open(&directory.path().join("data")).unwrap();
    store.save(&report()).unwrap();

    let mut large = report();
    large.scan.id = "large".into();
    large.tasks[0].detail = Some(String::new());
    let overhead = serde_json::to_vec(&large).unwrap().len();
    large.tasks[0].detail = Some("x".repeat(CAP - overhead));
    assert!(store.save(&large).is_err());
    assert!(store.load("large").unwrap().is_none());

    large.tasks[0]
        .detail
        .as_mut()
        .unwrap()
        .truncate(CAP - overhead - 132);
    store.save(&large).unwrap();
    assert!(store.recover_interrupted(&"x".repeat(63)).is_err());
    assert_eq!(store.recover_interrupted(&"x".repeat(62)).unwrap(), 2);
    for id in ["large", "sample"] {
        let recovered = store.load(id).unwrap().unwrap();
        assert!(matches!(recovered.scan.status, ScanStatus::Interrupted));
        assert!(matches!(recovered.tasks[0].status, TaskStatus::Interrupted));
        assert!(serde_json::to_vec(&recovered).unwrap().len() <= CAP);
    }
}

#[test]
fn unsupported_database_is_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let data = directory.path().join("data");
    drop(Store::open(&data).unwrap());
    let db = rusqlite::Connection::open(data.join("scans.sqlite3")).unwrap();
    db.pragma_update(None, "user_version", 2).unwrap();
    assert!(Store::open(&data).is_err());
    assert!(Store::open(directory.path()).is_err());
}

#[test]
fn export_is_no_clobber_and_cleans_up_after_errors() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("report.json");
    let mut report = report();
    export_json(&report, &output).unwrap();
    let original = fs::read(&output).unwrap();
    let loaded: Report = serde_json::from_slice(&original).unwrap();
    assert_eq!(loaded.scan.id, "sample");
    assert_eq!(
        export_json(&report, &output).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    report.schema_version = 2;
    assert!(export_json(&report, &directory.path().join("invalid.json")).is_err());
    assert_eq!(fs::read(&output).unwrap(), original);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn delete_and_delete_all_remove_rows_and_evidence_dirs_safely() {
    let directory = tempfile::tempdir().unwrap();
    let data = directory.path().join("data");
    let mut store = Store::open(&data).unwrap();

    let mut r1 = report();
    r1.scan.id = "scan-one".into();
    let mut r2 = report();
    r2.scan.id = "scan-two".into();
    store.save(&r1).unwrap();
    store.save(&r2).unwrap();

    let ev1 = data.join("scan-one");
    let ev2 = data.join("scan-two");
    fs::create_dir(&ev1).unwrap();
    fs::write(ev1.join("nmap.stdout"), b"ev1").unwrap();
    fs::create_dir(&ev2).unwrap();
    fs::write(ev2.join("nmap.stdout"), b"ev2").unwrap();

    // Path traversal / invalid IDs must be rejected.
    assert!(store.delete("../escape").is_err());
    assert!(store.delete("a/b").is_err());
    assert!(store.delete("..").is_err());
    assert!(store.delete("").is_err());

    // Delete nonexistent returns Ok(false).
    assert!(!store.delete("scan-missing").unwrap());

    // Delete scan-one removes row + evidence dir, leaves scan-two intact.
    assert!(store.delete("scan-one").unwrap());
    assert!(store.load("scan-one").unwrap().is_none());
    assert!(!ev1.exists());
    assert!(store.load("scan-two").unwrap().is_some());
    assert!(ev2.exists());

    // Delete all removes remaining scan + evidence dir.
    let deleted = store.delete_all().unwrap();
    assert_eq!(deleted, vec!["scan-two".to_owned()]);
    assert!(store.list().unwrap().is_empty());
    assert!(!ev2.exists());
}

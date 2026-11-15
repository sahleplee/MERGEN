#![cfg(unix)]

use mergen::{
    model::{Evidence, Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus, Task, TaskStatus},
    scope::Scope,
    store::Store,
};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink},
    path::{Path, PathBuf},
};

const FINISHED: &str = "2026-11-15T00:00:00Z";

fn report(id: &str, path: PathBuf) -> Report {
    Report {
        schema_version: REPORT_SCHEMA_VERSION,
        scan: Scan {
            id: id.into(),
            modules: vec![],
            scope: Scope::parse(Some("192.0.2.10"), None).unwrap(),
            profile: Profile::Standard,
            limits: Profile::Standard.limits(),
            insecure_tls: false,
            status: ScanStatus::Running,
            started_at: "2026-11-14T23:59:59Z".into(),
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
        observations: vec![],
        evidence: vec![Evidence {
            id: "pending".into(),
            task_id: "task".into(),
            path,
            sha256: None,
            location: None,
            truncated: false,
        }],
    }
}

fn private_dir(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn private_file(path: &Path) -> fs::File {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}

#[test]
fn recovery_hashes_an_existing_partial_file_and_preserves_links() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("data");
    let mut store = Store::open(&root).unwrap();
    private_dir(&root.join("partial"));
    private_file(&root.join("partial/nmap.stdout"))
        .write_all(b"abc")
        .unwrap();
    store
        .save(&report("partial", "partial/nmap.stdout".into()))
        .unwrap();
    drop(store);

    let mut store = Store::open(&root).unwrap();
    assert_eq!(store.recover_interrupted(FINISHED).unwrap(), 1);
    assert_eq!(store.recover_interrupted(FINISHED).unwrap(), 0);
    let recovered = store.load("partial").unwrap().unwrap();
    let evidence = &recovered.evidence[0];
    assert_eq!(evidence.id, "pending");
    assert_eq!(evidence.task_id, recovered.tasks[0].id);
    assert_eq!(evidence.path, Path::new("partial/nmap.stdout"));
    assert!(evidence.truncated);
    assert_eq!(
        evidence.sha256.as_deref(),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

#[test]
fn invalid_missing_and_oversized_files_do_not_block_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("data");
    let mut store = Store::open(&root).unwrap();
    let outside = temp.path().join("outside");
    private_dir(&outside);
    private_file(&outside.join("nmap.stdout"));
    symlink(&outside, root.join("symlink-dir")).unwrap();
    private_dir(&root.join("symlink-file"));
    symlink(
        outside.join("nmap.stdout"),
        root.join("symlink-file/nmap.stdout"),
    )
    .unwrap();
    private_dir(&root.join("large"));
    private_file(&root.join("large/nmap.stdout"))
        .set_len(8 * 1024 * 1024 + 1)
        .unwrap();
    let bad_paths = [
        ("missing", "missing/nmap.stderr".into()),
        ("absolute", outside.join("nmap.stdout")),
        ("traversal", "../outside/nmap.stdout".into()),
        ("symlink-dir", "symlink-dir/nmap.stdout".into()),
        ("symlink-file", "symlink-file/nmap.stdout".into()),
        ("large", "large/nmap.stdout".into()),
    ];
    for (id, path) in &bad_paths {
        store.save(&report(id, path.clone())).unwrap();
    }
    assert_eq!(
        store.recover_interrupted(FINISHED).unwrap(),
        bad_paths.len()
    );
    for (id, _) in bad_paths {
        let recovered = store.load(id).unwrap().unwrap();
        assert!(matches!(recovered.scan.status, ScanStatus::Interrupted));
        assert!(matches!(recovered.tasks[0].status, TaskStatus::Interrupted));
        assert!(recovered.evidence[0].sha256.is_none());
        assert!(recovered.evidence[0].truncated);
    }
}

#[test]
fn cap_reserves_pending_hash_space_and_allows_other_records_to_recover() {
    const CAP: usize = 16 * 1024 * 1024;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("data");
    let mut store = Store::open(&root).unwrap();
    store
        .save(&report("normal", "normal/nmap.stdout".into()))
        .unwrap();
    private_dir(&root.join("large"));
    private_file(&root.join("large/nmap.stdout"));
    let mut large = report("large", "large/nmap.stdout".into());
    large.tasks[0].detail = Some(String::new());
    let overhead = serde_json::to_vec(&large).unwrap().len();
    let headroom = 2 * 66 + 62;
    large.tasks[0].detail = Some("x".repeat(CAP - overhead - headroom + 1));
    assert!(store.save(&large).is_err());
    large.tasks[0].detail.as_mut().unwrap().pop();
    store.save(&large).unwrap();
    assert_eq!(store.recover_interrupted(&"x".repeat(62)).unwrap(), 2);
    let recovered = store.load("large").unwrap().unwrap();
    assert!(recovered.evidence[0].sha256.is_some());
    assert!(serde_json::to_vec(&recovered).unwrap().len() <= CAP);
    assert!(matches!(
        store.load("normal").unwrap().unwrap().scan.status,
        ScanStatus::Interrupted
    ));
}

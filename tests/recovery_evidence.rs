#![cfg(unix)]

use mergen::{
    model::{Evidence, Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus, Task, TaskStatus},
    scope::Scope,
    store::Store,
};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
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
        findings: vec![],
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
fn recovery_hashes_both_p2_tools_and_streams_without_changing_completed_work() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("data");
    let mut store = Store::open(&root).unwrap();
    private_dir(&root.join("partial"));
    let mut snapshot = report("partial", "partial/192.0.2.10-rustscan.stdout".into());
    snapshot.evidence.clear();
    for tool_stream in [
        "rustscan.stdout",
        "rustscan.stderr",
        "nmap.stdout",
        "nmap.stderr",
        "nmap-1.stdout",
        "nmap-66.stderr",
    ] {
        let path = PathBuf::from(format!("partial/192.0.2.10-{tool_stream}"));
        private_file(&root.join(&path)).write_all(b"abc").unwrap();
        snapshot.evidence.push(Evidence {
            id: tool_stream.into(),
            task_id: "task".into(),
            path,
            sha256: None,
            location: None,
            truncated: false,
        });
    }
    let mut completed = report("unused", PathBuf::new()).tasks.remove(0);
    completed.id = "completed".into();
    completed.status = TaskStatus::Succeeded;
    completed.finished_at = Some(FINISHED.into());
    snapshot.tasks.push(completed);
    snapshot.evidence.push(Evidence {
        id: "completed-evidence".into(),
        task_id: "completed".into(),
        path: "partial/192.0.2.11-nmap.stdout".into(),
        sha256: Some("previous-hash".into()),
        location: None,
        truncated: false,
    });
    store.save(&snapshot).unwrap();
    assert_eq!(store.recover_interrupted(FINISHED).unwrap(), 1);
    assert_eq!(store.recover_interrupted(FINISHED).unwrap(), 0);
    let recovered = store.load("partial").unwrap().unwrap();
    assert!(matches!(recovered.tasks[0].status, TaskStatus::Interrupted));
    assert!(matches!(recovered.tasks[1].status, TaskStatus::Succeeded));
    for evidence in &recovered.evidence[..6] {
        assert_eq!(
            evidence.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(evidence.truncated);
    }
    assert_eq!(
        recovered.evidence[6].sha256.as_deref(),
        Some("previous-hash")
    );
    assert!(!recovered.evidence[6].truncated);
}

#[test]
fn p2_recovery_rejects_noncanonical_and_unrecognized_artifact_names() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("data");
    let mut store = Store::open(&root).unwrap();
    for (index, name) in [
        "192.000.2.10-rustscan.stdout",
        "192.0.2-rustscan.stdout",
        "192.0.2.256-rustscan.stdout",
        "::1-rustscan.stdout",
        "example.test-rustscan.stdout",
        "192.0.2.10-feroxbuster.stdout",
        "192.0.2.10-nmap.xml",
        "192.0.2.10-rustscan.stdout.extra",
        "192.0.2.10-rustscan-stdout",
        "rustscan.stdout",
        "192.0.2.10-nmap-0.stdout",
        "192.0.2.10-nmap-67.stderr",
        "192.0.2.10-nmap-01.stdout",
        "192.0.2.10-nmap-1.xml",
        "192.0.2.10-rustscan-1.stdout",
        "192.0.2.10-nmap-1-2.stdout",
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("invalid-{index}");
        private_dir(&root.join(&id));
        let path = PathBuf::from(&id).join(name);
        private_file(&root.join(&path));
        store.save(&report(&id, path)).unwrap();
        assert_eq!(store.recover_interrupted(FINISHED).unwrap(), 1);
        assert!(
            store.load(&id).unwrap().unwrap().evidence[0]
                .sha256
                .is_none()
        );
    }
}

#[test]
fn url_recovery_accepts_only_the_exact_bounded_web_artifact_names() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("data");
    let mut store = Store::open(&root).unwrap();
    for (index, name) in [
        "web-dns.json",
        "web-dns.stdout",
        "web-dns.stderr",
        "web-http.stdout",
        "web-http.stderr",
        "web-http.json",
        "web-http-1.stdout",
        "web-dns.json.extra",
        "web-dns-1.stdout",
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("web-{index}");
        private_dir(&root.join(&id));
        let path = PathBuf::from(&id).join(name);
        private_file(&root.join(&path)).write_all(b"abc").unwrap();
        store.save(&report(&id, path)).unwrap();
        assert_eq!(store.recover_interrupted(FINISHED).unwrap(), 1);
        let recovered = store.load(&id).unwrap().unwrap();
        let evidence = &recovered.evidence[0];
        assert!(evidence.truncated);
        assert_eq!(evidence.sha256.is_some(), index < 5, "{name}");
    }
}

#[test]
fn full_web_recovery_accepts_canonical_bounded_ids_and_known_artifacts_only() {
    use std::io::Write;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("data");
    let mut store = Store::open(&root).unwrap();
    for (index, (name, permitted)) in [
        ("web-1-dns.json", true),
        ("web-1-dns.stdout", true),
        ("web-1-dns.stderr", true),
        ("web-42-http.stdout", true),
        ("web-42-http.stderr", true),
        ("web-65535-ferox.stdout", true),
        ("web-65535-ferox.stderr", true),
        ("web-1-wordlist.txt", true),
        ("web-0-http.stdout", false),
        ("web-01-http.stdout", false),
        ("web-65536-http.stdout", false),
        ("web-1-ferox.json", false),
        ("web-1-wordlist.txt.extra", false),
        ("web-1-2-http.stdout", false),
        ("web-+1-http.stdout", false),
        ("web--1-http.stdout", false),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("full-web-{index}");
        private_dir(&root.join(&id));
        let path = PathBuf::from(&id).join(name);
        private_file(&root.join(&path)).write_all(b"abc").unwrap();
        store.save(&report(&id, path)).unwrap();
        assert_eq!(store.recover_interrupted(FINISHED).unwrap(), 1);
        let recovered = store.load(&id).unwrap().unwrap();
        let evidence = &recovered.evidence[0];
        assert!(evidence.truncated);
        assert_eq!(evidence.sha256.is_some(), permitted, "{name}");
    }
}

#[test]
fn p2_recovery_keeps_path_file_permission_and_size_boundaries() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("data");
    let mut store = Store::open(&root).unwrap();
    let name = "192.0.2.10-rustscan.stdout";
    let outside = temp.path().join("outside");
    private_dir(&outside);
    private_file(&outside.join(name));
    symlink(&outside, root.join("symlink-dir")).unwrap();
    for id in [
        "symlink-file",
        "large",
        "public-file",
        "public-dir",
        "hardlink",
        "directory",
        "wrong-scan",
        "noncanonical-path",
    ] {
        private_dir(&root.join(id));
    }
    symlink(outside.join(name), root.join("symlink-file").join(name)).unwrap();
    private_file(&root.join("large").join(name))
        .set_len(8 * 1024 * 1024 + 1)
        .unwrap();
    private_file(&root.join("public-file").join(name));
    fs::set_permissions(
        root.join("public-file").join(name),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    private_file(&root.join("public-dir").join(name));
    fs::set_permissions(root.join("public-dir"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::hard_link(outside.join(name), root.join("hardlink").join(name)).unwrap();
    private_dir(&root.join("directory").join(name));
    private_file(&root.join("wrong-scan").join(name));
    private_file(&root.join("noncanonical-path").join(name));
    for (id, path) in [
        ("missing", PathBuf::from("missing").join(name)),
        ("absolute", outside.join(name)),
        ("traversal", PathBuf::from("../outside").join(name)),
        ("symlink-dir", PathBuf::from("symlink-dir").join(name)),
        ("symlink-file", PathBuf::from("symlink-file").join(name)),
        ("large", PathBuf::from("large").join(name)),
        ("public-file", PathBuf::from("public-file").join(name)),
        ("public-dir", PathBuf::from("public-dir").join(name)),
        ("hardlink", PathBuf::from("hardlink").join(name)),
        ("directory", PathBuf::from("directory").join(name)),
        ("scan-id-mismatch", PathBuf::from("wrong-scan").join(name)),
        (
            "noncanonical-path",
            PathBuf::from(format!("noncanonical-path//{name}")),
        ),
    ] {
        store.save(&report(id, path)).unwrap();
        assert_eq!(store.recover_interrupted(FINISHED).unwrap(), 1);
        let recovered = store.load(id).unwrap().unwrap();
        assert!(matches!(recovered.tasks[0].status, TaskStatus::Interrupted));
        assert!(recovered.evidence[0].sha256.is_none(), "{id}");
        assert!(recovered.evidence[0].truncated);
    }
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

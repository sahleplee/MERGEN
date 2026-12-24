#![cfg(unix)]

use mergen::{
    model::{Profile, REPORT_SCHEMA_VERSION, Report, Scan, ScanStatus},
    scope::Scope,
    store::Store,
};
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

fn write_script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn help_and_dry_run_default_to_turkish_human_readable_output() {
    let binary = env!("CARGO_BIN_EXE_mergen");

    let help = Command::new(binary).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_text.contains("yerel laboratuvar pilotu"),
        "{help_text}"
    );
    assert!(help_text.contains("--json"), "{help_text}");
    assert!(help_text.contains("--lang"), "{help_text}");

    let dry = Command::new(binary)
        .args(["scan", "192.0.2.10", "--dry-run"])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_text = String::from_utf8_lossy(&dry.stdout);
    assert!(
        !dry_text.trim_start().starts_with('{'),
        "default dry-run must be human-readable: {dry_text}"
    );
    assert!(dry_text.contains("MERGEN Tarama Önizlemesi"), "{dry_text}");
    assert!(dry_text.contains("Planlanan aşamalar"), "{dry_text}");

    let dry_json = Command::new(binary)
        .args(["scan", "192.0.2.10", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(dry_json.status.success());
    let value: Value = serde_json::from_slice(&dry_json.stdout).unwrap();
    assert_eq!(value["execution_available"], true);
}

#[test]
fn doctor_supports_turkish_default_english_and_json() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    for (name, banner) in [
        ("rustscan", "rustscan 2.4.1"),
        ("nmap", "Nmap version 7.991 ( https://nmap.org )"),
        ("feroxbuster", "feroxbuster 2.13.1"),
        ("curl", "curl 8.22.0 (fixture)"),
        ("getent", "getent (Debian GLIBC 2.43-7) 2.43"),
    ] {
        write_script(&bin.join(name), &format!("printf '{banner}\\n'\n"));
    }
    write_script(
        &bin.join("bwrap"),
        "if [ \"$1\" = --version ]; then printf 'bubblewrap 0.13.1\\n'; exit 0; fi\nprintf 'feroxbuster 2.13.1\\n'\n",
    );
    let data = root.path().join("history");

    let tr_out = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .arg("doctor")
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(tr_out.status.code(), Some(0), "{:?}", tr_out);
    let tr_text = String::from_utf8_lossy(&tr_out.stdout);
    assert!(!tr_text.trim_start().starts_with('{'), "{tr_text}");
    assert!(tr_text.contains("MERGEN Sistem ve Önkoşul Kontrolü"));
    assert!(tr_text.contains("[TAMAM]"));
    assert!(tr_text.contains("HAZIR"));

    let en_out = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["--lang", "en", "doctor"])
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(en_out.status.code(), Some(0), "{:?}", en_out);
    let en_text = String::from_utf8_lossy(&en_out.stdout);
    assert!(en_text.contains("MERGEN System and Prerequisite Check"));
    assert!(en_text.contains("[OK]"));
    assert!(en_text.contains("READY"));

    let json_out = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["doctor", "--json"])
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let value: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(value["ok"], true);
}

#[test]
fn setup_dry_run_and_history_default_to_turkish_text() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let policy_path = root.path().join("policy.txt");
    fs::write(
        &policy_path,
        "\
rustscan:
  Installed: 2.4.1-0kali1
  Candidate: 2.4.1-0kali1
  Version table:
 *** 2.4.1-0kali1 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
nmap:
  Installed: 7.991+dfsg-1kali1
  Candidate: 7.991+dfsg-1kali1
feroxbuster:
  Installed: 2.13.1-0kali3
  Candidate: 2.13.1-0kali3
bubblewrap:
  Installed: 0.13.1-1
  Candidate: 0.13.1-1
curl:
  Installed: 8.22.0-1
  Candidate: 8.22.0-1
libc-bin:
  Installed: 2.43-7
  Candidate: 2.43-7
ca-certificates:
  Installed: 20250419
  Candidate: 20250419
",
    )
    .unwrap();
    write_script(
        &bin.join("apt-cache"),
        &format!(
            "if [ \"$1\" = policy ]; then /bin/cat '{}'; exit 0; fi\nexit 1\n",
            policy_path.display()
        ),
    );
    write_script(&bin.join("apt-get"), "exit 0\n");
    write_script(&bin.join("dpkg-query"), "exit 0\n");

    let data = root.path().join("history");
    let setup_tr = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["setup", "--dry-run"])
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert_eq!(setup_tr.status.code(), Some(0), "{:?}", setup_tr);
    let setup_text = String::from_utf8_lossy(&setup_tr.stdout);
    assert!(setup_text.contains("MERGEN Kurulum Planı"), "{setup_text}");
    assert!(setup_text.contains("Değişiklik gerekmiyor"), "{setup_text}");

    let mut store = Store::open(&data).unwrap();
    store
        .save(&Report {
            schema_version: REPORT_SCHEMA_VERSION,
            scan: Scan {
                id: "scan-turk01".into(),
                modules: vec![],
                scope: Scope::parse(Some("192.0.2.10"), None).unwrap(),
                profile: Profile::Quick,
                limits: Profile::Quick.limits(),
                insecure_tls: false,
                status: ScanStatus::Completed,
                started_at: "2026-12-24T12:00:00Z".into(),
                finished_at: Some("2026-12-24T12:00:05Z".into()),
            },
            tasks: vec![],
            observations: vec![],
            evidence: vec![],
            findings: vec![],
        })
        .unwrap();
    drop(store);

    let list_tr = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["scans", "list"])
        .output()
        .unwrap();
    assert!(list_tr.status.success());
    let list_text = String::from_utf8_lossy(&list_tr.stdout);
    assert!(list_text.contains("Tarama ID"), "{list_text}");
    assert!(list_text.contains("scan-turk01"), "{list_text}");
    assert!(list_text.contains("tamamlandı"), "{list_text}");

    let show_tr = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["scans", "show", "scan-turk01"])
        .output()
        .unwrap();
    assert!(show_tr.status.success());
    let show_text = String::from_utf8_lossy(&show_tr.stdout);
    assert!(show_text.contains("MERGEN Tarama Raporu"), "{show_text}");
    assert!(show_text.contains("Görev Özeti"), "{show_text}");

    let rep_text = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["report", "scan-turk01", "--format", "text"])
        .output()
        .unwrap();
    assert!(rep_text.status.success());
    assert_eq!(rep_text.stdout, show_tr.stdout);

    let rep_json = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["report", "scan-turk01", "--format", "json"])
        .output()
        .unwrap();
    assert!(rep_json.status.success());
    let value: Value = serde_json::from_slice(&rep_json.stdout).unwrap();
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["scan"]["id"], "scan-turk01");
}

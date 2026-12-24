#![cfg(unix)]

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
fn bare_mergen_without_tty_prints_help_and_exits_2() {
    let output = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{:?}", output);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(combined.contains("MERGEN"), "{combined}");
}

#[test]
fn scan_emits_offline_cve_candidates_for_probed_only_and_flags_backport() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    let data = root.path().join("history");
    fs::create_dir(&bin).unwrap();

    write_script(
        &bin.join("rustscan"),
        "if [ \"$1\" = \"--version\" ]; then printf 'rustscan 2.4.1\\n'; exit 0; fi\n\
printf '127.0.0.1 -> [22,80]\\n'\n",
    );
    write_script(
        &bin.join("nmap"),
        "if [ \"$1\" = \"--version\" ]; then printf 'Nmap version 7.991 ( https://nmap.org )\\n'; exit 0; fi\n\
printf '<nmaprun scanner=\"nmap\" version=\"7.991\"><host><address addr=\"127.0.0.1\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"22\"><state state=\"open\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"8.2p1\" extrainfo=\"Ubuntu-4ubuntu0.5\" method=\"probed\"><cpe>cpe:/a:openbsd:openssh:8.2p1</cpe></service></port><port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/><service name=\"http\" product=\"Apache httpd\" version=\"2.4.49\" method=\"table\"><cpe>cpe:/a:apache:http_server:2.4.49</cpe></service></port></ports></host><runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats></nmaprun>\\n'\n",
    );

    let scan = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args([
            "scan",
            "127.0.0.1",
            "--ports",
            "22,80",
            "--profile",
            "quick",
            "--yes",
        ])
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0), "{:?}", scan);
    let stdout = String::from_utf8_lossy(&scan.stdout);
    assert!(stdout.contains("CVE Adayı"), "{stdout}");
    let scan_id = stdout
        .lines()
        .find_map(|line| line.strip_prefix("Tarama ID :").map(str::trim))
        .expect("scan ID in summary");

    let report_out = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["report", scan_id, "--format", "json"])
        .output()
        .unwrap();
    assert!(report_out.status.success());
    let report: Value = serde_json::from_slice(&report_out.stdout).unwrap();
    let findings = report["findings"].as_array().expect("findings array");
    assert!(!findings.is_empty());
    // Port 80 was table-only guess -> MUST produce zero findings.
    assert!(findings.iter().all(|f| f["target"] == "127.0.0.1:22"));
    assert!(findings.iter().any(|f| f["id"] == "CVE-2023-38408"));
    assert!(findings.iter().any(|f| f["id"] == "CVE-2020-15778"));
    assert!(findings.iter().all(|f| f["status"] == "needs_verification"));
    assert!(findings.iter().all(|f| f["backport_possible"] == true));
    assert!(
        findings
            .iter()
            .all(|f| !f["source_evidence_ids"].as_array().unwrap().is_empty())
    );
}

#[test]
fn cve_status_lookup_and_import_work_offline() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("history");

    let st = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "status"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(0), "{:?}", st);
    assert!(String::from_utf8_lossy(&st.stdout).contains("Gömülü katalog"));

    let lookup = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "lookup", "apache", "2.4.49", "--json"])
        .output()
        .unwrap();
    assert_eq!(lookup.status.code(), Some(0), "{:?}", lookup);
    let arr: Value = serde_json::from_slice(&lookup.stdout).unwrap();
    assert!(
        arr.as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == "CVE-2021-41773" && f["kev"] == true)
    );

    // Import a custom CISA KEV JSON feed and confirm CVE-2023-38408 gets flagged as KEV.
    let kev_file = root.path().join("kev.json");
    fs::write(
        &kev_file,
        r#"{"vulnerabilities":[{"cveID":"CVE-2023-38408"}]}"#,
    )
    .unwrap();
    let imp = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "import"])
        .arg(&kev_file)
        .output()
        .unwrap();
    assert_eq!(imp.status.code(), Some(0), "{:?}", imp);
    assert!(String::from_utf8_lossy(&imp.stdout).contains("cisa_kev"));

    let lookup2 = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "lookup", "cpe:/a:openbsd:openssh:8.2p1", "--json"])
        .output()
        .unwrap();
    let arr2: Value = serde_json::from_slice(&lookup2.stdout).unwrap();
    assert!(
        arr2.as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == "CVE-2023-38408" && f["kev"] == true)
    );
}

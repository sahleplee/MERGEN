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

#[test]
fn cve_update_dry_run_variants_are_offline() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("history");

    let def = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "update", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(def.status.code(), Some(0), "{:?}", def);
    let plan: Value = serde_json::from_slice(&def.stdout).unwrap();
    assert_eq!(plan["include_kev"], true);
    let feeds = plan["nvd_feeds"].as_array().unwrap();
    assert!(feeds.iter().any(|f| f == "nvdcve-2.0-modified"));
    assert!(feeds.iter().any(|f| f == "nvdcve-2.0-recent"));
    assert!(feeds.len() >= 7); // 5 years + modified + recent

    let full = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "update", "--full", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(full.status.code(), Some(0), "{:?}", full);
    let full_plan: Value = serde_json::from_slice(&full.stdout).unwrap();
    assert_eq!(full_plan["start_year"], 2002);

    let kev_only = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "update", "--source", "kev", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(kev_only.status.code(), Some(0), "{:?}", kev_only);
    let kev_plan: Value = serde_json::from_slice(&kev_only.stdout).unwrap();
    assert_eq!(kev_plan["include_kev"], true);
    assert!(kev_plan["nvd_feeds"].as_array().unwrap().is_empty());
}

#[test]
fn nvd_sqlite_import_scan_lookup_kev_sync_and_purge() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("history");
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();

    let nvd_json = r#"{
  "format": "NVD_CVE",
  "version": "2.0",
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2099-1111",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Synthetic SQLite NVD Caddy issue"}],
        "metrics": {
          "cvssMetricV31": [{
            "type": "Primary",
            "cvssData": {"baseScore": 9.1, "baseSeverity": "CRITICAL"}
          }]
        },
        "configurations": [{
          "nodes": [{
            "cpeMatch": [{
              "vulnerable": true,
              "criteria": "cpe:2.3:a:caddyserver:caddy:*:*:*:*:*:*:*:*",
              "versionStartIncluding": "2.6.0",
              "versionEndExcluding": "2.8.0"
            }]
          }]
        }]
      }
    }
  ]
}"#;
    let json_path = root.path().join("nvd.json");
    fs::write(&json_path, nvd_json).unwrap();

    // Compress into .json.gz using system gzip.
    let gz_path = root.path().join("nvd.json.gz");
    let gz_bytes = Command::new("gzip")
        .args(["-c"])
        .arg(&json_path)
        .output()
        .unwrap();
    assert!(gz_bytes.status.success());
    fs::write(&gz_path, &gz_bytes.stdout).unwrap();

    // Import .json.gz into SQLite DB.
    let imp = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "import"])
        .arg(&gz_path)
        .args(["--json"])
        .output()
        .unwrap();
    assert_eq!(imp.status.code(), Some(0), "{:?}", imp);
    let imp_val: Value = serde_json::from_slice(&imp.stdout).unwrap();
    assert_eq!(imp_val["kind"], "nvd_json_2_0");
    assert_eq!(imp_val["entries"], 1);

    // Status reflects SQLite DB.
    let st = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(0), "{:?}", st);
    let st_val: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_val["nvd_db_exists"], true);
    assert_eq!(st_val["nvd_cve_count"], 1);
    assert_eq!(st_val["nvd_range_count"], 1);

    // Also test plain .json NVD import (idempotent upsert).
    let imp2 = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "import"])
        .arg(&json_path)
        .args(["--json"])
        .output()
        .unwrap();
    assert_eq!(imp2.status.code(), Some(0), "{:?}", imp2);

    // Lookup by product+version, CPE, and CVE ID.
    let by_prod = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "lookup", "caddy", "2.7.5", "--json"])
        .output()
        .unwrap();
    assert_eq!(by_prod.status.code(), Some(0));
    let prod_arr: Value = serde_json::from_slice(&by_prod.stdout).unwrap();
    assert_eq!(prod_arr.as_array().unwrap()[0]["id"], "CVE-2099-1111");

    let by_cpe = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args([
            "cve",
            "lookup",
            "cpe:2.3:a:caddyserver:caddy:2.7.5:*:*:*:*:*:*:*",
            "--json",
        ])
        .output()
        .unwrap();
    let cpe_arr: Value = serde_json::from_slice(&by_cpe.stdout).unwrap();
    assert_eq!(cpe_arr.as_array().unwrap()[0]["id"], "CVE-2099-1111");

    let by_id = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "lookup", "CVE-2099-1111", "--json"])
        .output()
        .unwrap();
    let id_arr: Value = serde_json::from_slice(&by_id.stdout).unwrap();
    assert_eq!(id_arr.as_array().unwrap()[0]["id"], "CVE-2099-1111");
    assert_eq!(id_arr.as_array().unwrap()[0]["kev"], false);

    // Import CISA KEV overlay and verify SQLite row receives kev=true.
    let kev_file = root.path().join("kev.json");
    fs::write(
        &kev_file,
        r#"{"vulnerabilities":[{"cveID":"CVE-2099-1111"}]}"#,
    )
    .unwrap();
    let kev_imp = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "import"])
        .arg(&kev_file)
        .output()
        .unwrap();
    assert_eq!(kev_imp.status.code(), Some(0));

    let by_id_kev = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "lookup", "CVE-2099-1111", "--json"])
        .output()
        .unwrap();
    let id_kev_arr: Value = serde_json::from_slice(&by_id_kev.stdout).unwrap();
    assert_eq!(id_kev_arr.as_array().unwrap()[0]["kev"], true);

    // End-to-end scan matches probed Caddy against SQLite and ignores table Caddy.
    write_script(
        &bin.join("rustscan"),
        "if [ \"$1\" = \"--version\" ]; then printf 'rustscan 2.4.1\\n'; exit 0; fi\n\
printf '127.0.0.1 -> [8080,8081]\\n'\n",
    );
    write_script(
        &bin.join("nmap"),
        "if [ \"$1\" = \"--version\" ]; then printf 'Nmap version 7.991 ( https://nmap.org )\\n'; exit 0; fi\n\
printf '<nmaprun scanner=\"nmap\" version=\"7.991\"><host><address addr=\"127.0.0.1\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"8080\"><state state=\"open\"/><service name=\"caddy\" product=\"Caddy\" version=\"2.7.5\" method=\"probed\"><cpe>cpe:/a:caddyserver:caddy:2.7.5</cpe></service></port><port protocol=\"tcp\" portid=\"8081\"><state state=\"open\"/><service name=\"caddy\" product=\"Caddy\" version=\"2.7.5\" method=\"table\"><cpe>cpe:/a:caddyserver:caddy:2.7.5</cpe></service></port></ports></host><runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats></nmaprun>\\n'\n",
    );
    let scan = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args([
            "scan",
            "127.0.0.1",
            "--ports",
            "8080,8081",
            "--profile",
            "quick",
            "--yes",
        ])
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0), "{:?}", scan);
    let scan_id = String::from_utf8_lossy(&scan.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Tarama ID :").map(str::trim))
        .expect("scan ID")
        .to_owned();
    let rep_out = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["report", &scan_id, "--format", "json"])
        .output()
        .unwrap();
    let rep: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    let findings = rep["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["id"], "CVE-2099-1111");
    assert_eq!(findings[0]["target"], "127.0.0.1:8080");
    assert_eq!(findings[0]["kev"], true);
    assert_eq!(findings[0]["status"], "needs_verification");

    // Purge removes cve.sqlite3 and cve-kev.json cleanly.
    let purge = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "purge", "--yes", "--json"])
        .output()
        .unwrap();
    assert_eq!(purge.status.code(), Some(0), "{:?}", purge);
    assert!(!data.join("cve.sqlite3").exists());
    assert!(!data.join("cve-kev.json").exists());
}

#[test]
fn epss_enrichment_and_debian_backport_refinement_work_offline() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("history");
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();

    // Import synthetic EPSS CSV.
    let epss_path = root.path().join("epss.csv");
    fs::write(
        &epss_path,
        "#model_version:v2026.06.15\ncve,epss,percentile\nCVE-2023-38408,0.875,0.992\nCVE-2020-15778,0.123,0.810\n",
    )
    .unwrap();
    let epss_imp = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "import"])
        .arg(&epss_path)
        .args(["--json"])
        .output()
        .unwrap();
    assert_eq!(epss_imp.status.code(), Some(0), "{:?}", epss_imp);
    let ev: Value = serde_json::from_slice(&epss_imp.stdout).unwrap();
    assert_eq!(ev["kind"], "epss");
    assert_eq!(ev["entries"], 2);

    // Import synthetic Debian Security Tracker JSON:
    // CVE-2023-38408 fixed in bullseye at 1:8.4p1-5+deb11u2.
    let deb_path = root.path().join("debian.json");
    fs::write(
        &deb_path,
        r#"{
  "openssh": {
    "CVE-2023-38408": {
      "releases": {
        "bullseye": {"status": "resolved", "fixed_version": "1:8.4p1-5+deb11u2"}
      }
    }
  }
}"#,
    )
    .unwrap();
    let deb_imp = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["cve", "import"])
        .arg(&deb_path)
        .args(["--json"])
        .output()
        .unwrap();
    assert_eq!(deb_imp.status.code(), Some(0), "{:?}", deb_imp);
    let dv: Value = serde_json::from_slice(&deb_imp.stdout).unwrap();
    assert_eq!(dv["kind"], "debian_tracker");
    assert_eq!(dv["entries"], 1);

    // Scan two SSH ports:
    // 2201: Debian-5+deb11u3 (patched >= deb11u2) -> CVE-2023-38408 becomes not_affected
    // 2202: Debian-5+deb11u1 (older < deb11u2)   -> CVE-2023-38408 stays needs_verification
    write_script(
        &bin.join("rustscan"),
        "if [ \"$1\" = \"--version\" ]; then printf 'rustscan 2.4.1\\n'; exit 0; fi\n\
printf '127.0.0.1 -> [2201,2202]\\n'\n",
    );
    write_script(
        &bin.join("nmap"),
        "if [ \"$1\" = \"--version\" ]; then printf 'Nmap version 7.991 ( https://nmap.org )\\n'; exit 0; fi\n\
printf '<nmaprun scanner=\"nmap\" version=\"7.991\"><host><address addr=\"127.0.0.1\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"2201\"><state state=\"open\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"8.4p1\" extrainfo=\"Debian-5+deb11u3 protocol 2.0\" method=\"probed\"><cpe>cpe:/a:openbsd:openssh:8.4p1</cpe></service></port><port protocol=\"tcp\" portid=\"2202\"><state state=\"open\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"8.4p1\" extrainfo=\"Debian-5+deb11u1 protocol 2.0\" method=\"probed\"><cpe>cpe:/a:openbsd:openssh:8.4p1</cpe></service></port></ports></host><runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats></nmaprun>\\n'\n",
    );
    let scan = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args([
            "scan",
            "127.0.0.1",
            "--ports",
            "2201,2202",
            "--profile",
            "quick",
            "--yes",
        ])
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(scan.status.code(), Some(0), "{:?}", scan);
    let scan_id = String::from_utf8_lossy(&scan.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Tarama ID :").map(str::trim))
        .expect("scan ID")
        .to_owned();
    let rep_out = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["report", &scan_id, "--format", "json"])
        .output()
        .unwrap();
    let rep: Value = serde_json::from_slice(&rep_out.stdout).unwrap();
    let findings = rep["findings"].as_array().unwrap();
    let f2201 = findings
        .iter()
        .find(|f| f["target"] == "127.0.0.1:2201" && f["id"] == "CVE-2023-38408")
        .expect("2201 CVE-2023-38408");
    assert_eq!(f2201["status"], "not_affected");
    assert!((f2201["epss"].as_f64().unwrap() - 0.875).abs() < 0.001);
    assert!(f2201["backport_note"].as_str().unwrap().contains("yamalı"));

    let f2202 = findings
        .iter()
        .find(|f| f["target"] == "127.0.0.1:2202" && f["id"] == "CVE-2023-38408")
        .expect("2202 CVE-2023-38408");
    assert_eq!(f2202["status"], "needs_verification");
    assert!(f2202["backport_note"].as_str().unwrap().contains("eski"));
}

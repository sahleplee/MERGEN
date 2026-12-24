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
fn presets_save_list_scan_dry_run_and_delete() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("history");

    let save = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args([
            "presets",
            "save",
            "lab-http",
            "127.0.0.1",
            "--profile",
            "quick",
            "--ports",
            "8080,8443",
            "--http-rate",
            "3",
            "--insecure-tls",
            "--passive-scripts",
        ])
        .output()
        .unwrap();
    assert_eq!(save.status.code(), Some(0), "{:?}", save);

    let list = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["presets", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(list.status.code(), Some(0));
    let arr: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(arr[0]["name"], "lab-http");
    assert_eq!(arr[0]["passive_scripts"], true);

    let dry = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["scan", "--preset", "lab-http", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0), "{:?}", dry);
    let plan: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(plan["profile"], "quick");
    assert_eq!(plan["insecure_tls"], true);
    assert_eq!(plan["passive_scripts"], true);
    assert_eq!(plan["discovery_port_count"], 2);

    let del = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["presets", "delete", "lab-http"])
        .output()
        .unwrap();
    assert_eq!(del.status.code(), Some(0));
}

#[test]
fn report_html_md_diff_passive_scripts_and_resume() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    let data = root.path().join("history");
    let scope_file = root.path().join("scope.toml");
    let flag_file = root.path().join("fix-second");
    let calls_file = root.path().join("rustscan-calls");
    fs::create_dir(&bin).unwrap();
    fs::write(&scope_file, "allow = [\"192.0.2.10\", \"192.0.2.11\"]\n").unwrap();

    let rs_body = format!(
        "if [ \"$1\" = \"--version\" ]; then printf 'rustscan 2.4.1\\n'; exit 0; fi\n\
target=''\n\
for arg do case \"$arg\" in 192.0.2.10|192.0.2.11) target=\"$arg\" ;; esac; done\n\
printf '%s\\n' \"$target\" >> '{calls}'\n\
if [ \"$target\" = \"192.0.2.11\" ] && [ ! -f '{flag}' ]; then printf 'fail' >&2; exit 9; fi\n\
printf '%s -> [22]\\n' \"$target\"\n",
        calls = calls_file.display(),
        flag = flag_file.display()
    );
    write_script(&bin.join("rustscan"), &rs_body);

    let nmap_args_file = root.path().join("nmap-args");
    let nmap_body = format!(
        "if [ \"$1\" = \"--version\" ]; then printf 'Nmap version 7.991 ( https://nmap.org )\\n'; exit 0; fi\n\
printf '%s\\n' \"$@\" > '{args}'\n\
target=''\n\
for arg do case \"$arg\" in 192.0.2.10|192.0.2.11) target=\"$arg\" ;; esac; done\n\
if [ \"$target\" = \"192.0.2.10\" ]; then ver='8.2p1'; else ver='9.8p1'; fi\n\
printf '<nmaprun scanner=\"nmap\" version=\"7.991\"><host><address addr=\"%s\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"22\"><state state=\"open\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"%s\" method=\"probed\"><cpe>cpe:/a:openbsd:openssh:%s</cpe></service><script id=\"ssh2-enum-algos\" output=\"kex: curve25519\"/></port></ports></host><runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats></nmaprun>\\n' \"$target\" \"$ver\" \"$ver\"\n",
        args = nmap_args_file.display()
    );
    write_script(&bin.join("nmap"), &nmap_body);

    // First scan: target 1 succeeds, target 2 fails -> exit 3 (partial).
    let s1 = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args([
            "scan",
            "--scope",
            scope_file.to_str().unwrap(),
            "--ports",
            "22",
            "--profile",
            "quick",
            "--passive-scripts",
            "--yes",
        ])
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(s1.status.code(), Some(3), "{:?}", s1);
    let scan_id = String::from_utf8_lossy(&s1.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Tarama ID :").map(str::trim))
        .expect("scan ID")
        .to_owned();
    assert!(
        fs::read_to_string(&nmap_args_file)
            .unwrap()
            .contains("--script=http-title,ssl-cert,ssh2-enum-algos")
    );

    // Now fix target 2 and resume the partial scan.
    fs::write(&flag_file, "ok").unwrap();
    let s1_resume = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["scan", "--resume", &scan_id, "--ports", "22", "--yes"])
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(s1_resume.status.code(), Some(0), "{:?}", s1_resume);

    // Target 192.0.2.10 MUST have been called ONLY ONCE across initial + resume!
    let calls = fs::read_to_string(&calls_file).unwrap();
    let t1_calls = calls.lines().filter(|l| *l == "192.0.2.10").count();
    let t2_calls = calls.lines().filter(|l| *l == "192.0.2.11").count();
    assert_eq!(t1_calls, 1, "calls:\n{calls}");
    assert_eq!(t2_calls, 2, "calls:\n{calls}");

    // Export HTML and Markdown reports (no-clobber checked).
    let html_path = root.path().join("out.html");
    let md_path = root.path().join("out.md");
    let h = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["report", &scan_id, "--format", "html", "--output"])
        .arg(&html_path)
        .output()
        .unwrap();
    assert_eq!(h.status.code(), Some(0), "{:?}", h);
    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.contains("ssh2-enum-algos"));
    assert!(html.contains("kex: curve25519"));
    assert!(html.contains("CVE-2023-38408"));

    let m = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["report", &scan_id, "--format", "md", "--output"])
        .arg(&md_path)
        .output()
        .unwrap();
    assert_eq!(m.status.code(), Some(0), "{:?}", m);
    let md = fs::read_to_string(&md_path).unwrap();
    assert!(md.contains("ssh2-enum-algos"));

    // Run a second single-target scan and diff against the first.
    let s2 = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args([
            "scan",
            "192.0.2.10",
            "--ports",
            "22",
            "--profile",
            "quick",
            "--yes",
        ])
        .env("PATH", &bin)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(s2.status.code(), Some(0), "{:?}", s2);
    let scan2_id = String::from_utf8_lossy(&s2.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("Tarama ID :").map(str::trim))
        .expect("scan2 ID")
        .to_owned();

    let diff_out = Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(&data)
        .args(["scans", "diff", &scan_id, &scan2_id, "--json"])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(0), "{:?}", diff_out);
    let diff_val: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff_val["has_changes"], true);
    assert_eq!(
        diff_val["removed_ports"],
        serde_json::json!(["192.0.2.11:22"])
    );
}

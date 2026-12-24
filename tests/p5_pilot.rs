#![cfg(unix)]

use mergen::{model::Report, report::write_json};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn write_script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn install_frozen_tools(bin: &Path, words_url: &str, words_dir: &str) {
    fs::create_dir_all(bin).unwrap();
    write_script(
        &bin.join("rustscan"),
        "if [ \"$1\" = \"--version\" ]; then printf 'rustscan 2.4.1\\n'; exit 0; fi\n\
printf '127.0.0.1 -> [18080]\\n'\n",
    );
    write_script(
        &bin.join("nmap"),
        "if [ \"$1\" = \"--version\" ]; then printf 'Nmap version 7.991 ( https://nmap.org )\\n'; exit 0; fi\n\
printf '<nmaprun scanner=\"nmap\" version=\"7.991\"><host><address addr=\"127.0.0.1\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"18080\"><state state=\"open\"/><service name=\"http\" method=\"probed\"/></port></ports></host><runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats></nmaprun>\\n'\n",
    );
    write_script(
        &bin.join("getent"),
        "if [ \"$1\" = \"--version\" ]; then printf 'getent (Debian GLIBC 2.43-7) 2.43\\n'; exit 0; fi\n\
printf '127.0.0.1 STREAM 127.0.0.1\\n'\n",
    );
    write_script(
        &bin.join("curl"),
        "if [ \"$1\" = \"-q\" ] && [ \"$2\" = \"--version\" ]; then printf 'curl 8.22.0 (fixture)\\n'; exit 0; fi\n\
url=''\n\
for arg do\n\
  url=\"$arg\"\n\
done\n\
case \"$url\" in\n\
  */known)\n\
    printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 5\\r\\n\\r\\n' >&2\n\
    printf 'known'\n\
    ;;\n\
  */)\n\
    printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 4\\r\\n\\r\\n' >&2\n\
    printf 'root'\n\
    ;;\n\
  *)\n\
    printf 'HTTP/1.1 404 Not Found\\r\\nContent-Length: 7\\r\\n\\r\\n' >&2\n\
    printf 'missing'\n\
    ;;\n\
esac\n",
    );
    write_script(&bin.join("feroxbuster"), "printf 'feroxbuster 2.13.1\\n'\n");
    // Fake bwrap emulates the prepared Feroxbuster stdout/stderr contract deterministically.
    let ferox_body = format!(
        "if [ \"$1\" = \"--version\" ]; then printf 'bubblewrap 0.13.1\\n'; exit 0; fi\n\
for arg do last=\"$arg\"; done\n\
if [ \"$last\" = \"--version\" ]; then printf 'feroxbuster 2.13.1\\n'; exit 0; fi\n\
resp='{{\"type\":\"response\",\"url\":\"{words_url}\",\"status\":200,\"method\":\"GET\",\"content_length\":5,\"headers\":{{}},\"truncated\":false}}'\n\
cfg='{{\"type\":\"configuration\",\"config\":\"\",\"target_url\":\"{words_dir}\",\"wordlist\":\"/app/words.txt\",\"proxy\":\"\",\"replay_proxy\":\"\",\"client_cert\":\"\",\"client_key\":\"\",\"server_certs\":[],\"headers\":{{}},\"methods\":[\"GET\"],\"extensions\":[],\"data\":[],\"queries\":[],\"redirects\":false,\"no_recursion\":true,\"extract_links\":false,\"dont_filter\":true,\"collect_words\":false,\"collect_extensions\":false,\"collect_backups\":false,\"threads\":1,\"scan_limit\":1,\"rate_limit\":5,\"insecure\":false,\"scan_dir_listings\":true,\"auto_tune\":false,\"auto_bail\":false,\"force_recursion\":false,\"parallel\":0}}'\n\
stats='{{\"type\":\"statistics\",\"resources_discovered\":1,\"requests\":4,\"expected_per_scan\":2,\"total_expected\":2,\"total_scans\":1,\"errors\":0,\"timeouts\":0,\"url_format_errors\":0,\"redirection_errors\":0,\"connection_errors\":0,\"request_errors\":0,\"certificate_errors\":0}}'\n\
printf '%s\\n' \"$resp\"\n\
printf '%s\\n%s\\n%s' \"$cfg\" \"$resp\" \"$stats\" >&2\n"
    );
    write_script(&bin.join("bwrap"), &ferox_body);
}

fn run_mergen(bin: &Path, data: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mergen"))
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .env("PATH", bin)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn extract_scan_id(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .find_map(|line| {
            line.strip_prefix("Tarama ID :")
                .or_else(|| line.strip_prefix("Scan ID   :"))
                .map(str::trim)
                .or_else(|| {
                    line.strip_prefix("scan ")
                        .and_then(|rest| rest.split_whitespace().next())
                        .map(|s| s.trim_end_matches(':'))
                })
        })
        .unwrap_or_else(|| {
            panic!(
                "missing scan summary; stdout={stdout:?}; stderr={:?}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
        .to_owned()
}

fn normalize_report(report: &Value, bin: &Path, words_path: &Path) -> Value {
    let mut normalized = report.clone();
    let scan_id = report["scan"]["id"].as_str().unwrap_or_default().to_owned();
    let bin_prefix = bin.display().to_string();
    let words_str = words_path.display().to_string();

    let mut task_map = BTreeMap::new();
    if let Some(tasks) = report["tasks"].as_array() {
        for (idx, task) in tasks.iter().enumerate() {
            if let Some(id) = task["id"].as_str() {
                task_map.insert(id.to_owned(), format!("task-{idx}"));
            }
        }
    }
    let mut ev_map = BTreeMap::new();
    if let Some(evs) = report["evidence"].as_array() {
        for (idx, ev) in evs.iter().enumerate() {
            if let Some(id) = ev["id"].as_str() {
                ev_map.insert(id.to_owned(), format!("ev-{idx}"));
            }
        }
    }

    let remap_str = |s: &str| -> String {
        let mut out = s.to_owned();
        if !scan_id.is_empty() {
            out = out.replace(&scan_id, "<SCAN_ID>");
        }
        out = out.replace(&bin_prefix, "<BIN>");
        out = out.replace(&words_str, "<WORDLIST>");
        if let Some(pos) = out.find("/tmp/mergen-ferox-") {
            let after = &out[pos + "/tmp/mergen-ferox-".len()..];
            if let Some(slash) = after.find('/') {
                let prefix = &out[..pos];
                let rest = &after[slash..];
                out = format!("{prefix}/tmp/mergen-ferox-<TMP>{rest}");
            }
        }
        for (k, v) in &ev_map {
            out = out.replace(k, v);
        }
        for (k, v) in &task_map {
            out = out.replace(k, v);
        }
        out
    };

    // Strip volatile timestamps and generated IDs, preserving semantic structure & hashes.
    let scan = normalized["scan"].as_object_mut().unwrap();
    scan.insert("id".into(), Value::String("<SCAN_ID>".into()));
    scan.insert("started_at".into(), Value::String("<TS>".into()));
    scan.insert("finished_at".into(), Value::String("<TS>".into()));

    let map_url = |url: &str| -> String {
        if !scan_id.is_empty() {
            url.replace(&scan_id, "<SCAN_ID>")
        } else {
            url.to_owned()
        }
    };

    for task in normalized["tasks"].as_array_mut().unwrap() {
        let obj = task.as_object_mut().unwrap();
        let id = obj["id"].as_str().unwrap_or_default().to_owned();
        obj.insert("id".into(), Value::String(remap_str(&id)));
        obj.insert("started_at".into(), Value::String("<TS>".into()));
        obj.insert("finished_at".into(), Value::String("<TS>".into()));
        let target = obj["target"].as_str().unwrap_or_default().to_owned();
        obj.insert("target".into(), Value::String(map_url(&target)));
        if let Some(deps) = obj["dependencies"].as_array_mut() {
            for dep in deps {
                if let Some(s) = dep.as_str() {
                    *dep = Value::String(remap_str(s));
                }
            }
        }
        if let Some(srcs) = obj["source_evidence_ids"].as_array_mut() {
            for src in srcs {
                if let Some(s) = src.as_str() {
                    *src = Value::String(remap_str(s));
                }
            }
        }
        if let Some(exec) = obj["execution"].as_object_mut()
            && let Some(exe) = exec.get("executable").and_then(Value::as_str)
        {
            exec.insert("executable".into(), Value::String(remap_str(exe)));
        }
        if let Some(exec) = obj["execution"].as_object_mut()
            && let Some(args) = exec.get_mut("args").and_then(Value::as_array_mut)
        {
            for arg in args {
                if let Some(s) = arg.as_str() {
                    *arg = Value::String(map_url(&remap_str(s)));
                }
            }
        }
    }

    for obs in normalized["observations"].as_array_mut().unwrap() {
        let obj = obs.as_object_mut().unwrap();
        if let Some(ev) = obj.get("evidence_id").and_then(Value::as_str) {
            obj.insert("evidence_id".into(), Value::String(remap_str(ev)));
        }
        if let Some(url) = obj.get("url").and_then(Value::as_str) {
            obj.insert("url".into(), Value::String(map_url(url)));
        }
        if obj.get("resolved_at").is_some() {
            obj.insert("resolved_at".into(), Value::String("<TS>".into()));
        }
        if let Some(refs) = obj
            .get_mut("reference_evidence_ids")
            .and_then(Value::as_array_mut)
        {
            for r in refs {
                if let Some(s) = r.as_str() {
                    *r = Value::String(remap_str(s));
                }
            }
        }
    }

    // Soft-404 reference evidence hashes depend on the random URL inside curl stderr headers;
    // keep sha256 intact for deterministic tool outputs and compare structure strictly.
    for ev in normalized["evidence"].as_array_mut().unwrap() {
        let obj = ev.as_object_mut().unwrap();
        let id = obj["id"].as_str().unwrap_or_default().to_owned();
        let task_id = obj["task_id"].as_str().unwrap_or_default().to_owned();
        let path = obj["path"].as_str().unwrap_or_default().to_owned();
        obj.insert("id".into(), Value::String(remap_str(&id)));
        obj.insert("task_id".into(), Value::String(remap_str(&task_id)));
        obj.insert("path".into(), Value::String(remap_str(&path)));
    }

    normalized
}

#[test]
fn normalized_repeatability_matches_across_repeated_frozen_runs() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    let words = root.path().join("words.txt");
    fs::write(&words, "known\n").unwrap();
    install_frozen_tools(
        &bin,
        "http://127.0.0.1:18080/known",
        "http://127.0.0.1:18080/",
    );

    let data1 = root.path().join("run1");
    let data2 = root.path().join("run2");
    let args = [
        "scan",
        "127.0.0.1",
        "--ports",
        "18080",
        "--profile",
        "standard",
        "--wordlist",
        words.to_str().unwrap(),
        "--http-rate",
        "5",
        "--yes",
    ];
    let out1 = run_mergen(&bin, &data1, &args);
    assert_eq!(out1.status.code(), Some(0), "{:?}", out1);
    let out2 = run_mergen(&bin, &data2, &args);
    assert_eq!(out2.status.code(), Some(0), "{:?}", out2);

    let id1 = extract_scan_id(&out1);
    let id2 = extract_scan_id(&out2);
    let rep1: Value =
        serde_json::from_slice(&run_mergen(&bin, &data1, &["report", &id1]).stdout).unwrap();
    let rep2: Value =
        serde_json::from_slice(&run_mergen(&bin, &data2, &["report", &id2]).stdout).unwrap();

    assert_eq!(
        normalize_report(&rep1, &bin, &words),
        normalize_report(&rep2, &bin, &words)
    );
}

#[test]
fn storage_write_failure_preserves_previously_committed_scan() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    let data = root.path().join("history");
    install_frozen_tools(
        &bin,
        "http://127.0.0.1:18080/known",
        "http://127.0.0.1:18080/",
    );

    let first = run_mergen(
        &bin,
        &data,
        &[
            "scan",
            "127.0.0.1",
            "--ports",
            "18080",
            "--profile",
            "quick",
            "--yes",
        ],
    );
    assert_eq!(first.status.code(), Some(0), "{:?}", first);
    let first_id = extract_scan_id(&first);
    let original = run_mergen(&bin, &data, &["scans", "show", &first_id]);
    assert!(original.status.success());

    // Simulate unwritable storage while keeping private 0o077 bits clear.
    let db = data.join("scans.sqlite3");
    let lock = data.join("writer.lock");
    fs::set_permissions(&db, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o500)).unwrap();

    let second = run_mergen(
        &bin,
        &data,
        &[
            "scan",
            "127.0.0.1",
            "--ports",
            "18080",
            "--profile",
            "quick",
            "--yes",
        ],
    );
    // Restore permissions before assertions and TempDir cleanup.
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();

    assert_eq!(second.status.code(), Some(1), "{:?}", second);

    let after = run_mergen(&bin, &data, &["scans", "show", &first_id]);
    assert!(after.status.success(), "{:?}", after);
    assert_eq!(after.stdout, original.stdout);
}

#[test]
fn example_report_and_pilot_artifacts_match_schema_and_manifests() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let example_bytes = fs::read(manifest_dir.join("docs/example-report.json")).unwrap();
    let report: Report = serde_json::from_slice(&example_bytes).unwrap();
    assert_eq!(report.schema_version, 1);
    let mut roundtrip = Vec::new();
    write_json(&report, &mut roundtrip).unwrap();
    assert!(!roundtrip.is_empty());
    assert!(!report.tasks.is_empty());
    assert!(!report.observations.is_empty());
    assert!(!report.evidence.is_empty());

    let usage = fs::read_to_string(manifest_dir.join("docs/usage.md")).unwrap();
    assert!(usage.contains("mergen doctor"));
    assert!(usage.contains("mergen setup"));

    let licenses = fs::read_to_string(manifest_dir.join("docs/licenses.md")).unwrap();
    assert!(licenses.contains("NPSL"));

    assert!(
        manifest_dir
            .join("config/tool-compatibility.toml")
            .is_file()
    );
    assert!(manifest_dir.join("scripts/package-pilot.sh").is_file());
}

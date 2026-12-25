use mergen::adapters::feroxbuster::{self, FeroxSpec};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs, net::Ipv4Addr, path::Path};
use url::Url;

fn allowed() -> BTreeSet<String> {
    [
        "/app",
        "/app/",
        "/app/known",
        "/app/dir/",
        "/app/redirect",
        "/app/missing",
    ]
    .map(|path| format!("http://lab.mergen.invalid:19081{path}"))
    .into_iter()
    .collect()
}

#[test]
fn captures_response_records_and_redirect_without_following_or_expanding_scope() {
    let url = Url::parse("http://lab.mergen.invalid:19081/app/").unwrap();
    let raw = include_bytes!("fixtures/feroxbuster/captured-kali-2.13.1/discovery.stdout.jsonl");
    let found = feroxbuster::parse_jsonl(raw, &url, &allowed()).unwrap();
    assert_eq!(found.len(), 5);
    let redirect = found
        .iter()
        .find(|record| record.url.path() == "/app/redirect")
        .unwrap();
    assert_eq!(redirect.status, 302);
    assert_eq!(
        redirect.location.as_deref(),
        Some("http://127.0.0.1:19082/forbidden")
    );
    assert!(found.iter().all(|record| !record.body_truncated));
    let mut excluded = allowed();
    excluded.remove("http://lab.mergen.invalid:19081/app/known");
    assert!(feroxbuster::parse_jsonl(raw, &url, &excluded).is_err());
}

#[test]
fn rejects_unknown_malformed_partial_foreign_and_non_get_records_atomically() {
    let url = Url::parse("http://lab.mergen.invalid:19081/app/").unwrap();
    let valid = r#"{"type":"response","url":"http://lab.mergen.invalid:19081/app/known","status":200,"method":"GET","content_length":2,"headers":{},"truncated":false}"#;
    for invalid in [
        valid.replace("GET", "POST"),
        valid.replace("lab.mergen.invalid", "foreign.invalid"),
        valid.replace("/app/known", "/sibling"),
        valid.replace("200", "600"),
        valid.replace(
            "\"headers\":{}",
            "\"headers\":{\"location\":\"x\",\"Location\":\"y\"}",
        ),
        valid.replace(
            "\"method\":\"GET\"",
            "\"method\":\"GET\",\"method\":\"POST\"",
        ),
        r#"{"type":"unknown"}"#.into(),
        r#"{"type":"response"}"#.into(),
        "not json".into(),
    ] {
        assert!(
            feroxbuster::parse_jsonl(format!("{valid}\n{invalid}\n").as_bytes(), &url, &allowed())
                .is_err(),
            "{invalid}"
        );
    }
    assert!(feroxbuster::parse_jsonl(valid.as_bytes(), &url, &allowed()).is_err());
    assert!(feroxbuster::parse_jsonl(b"\xff\n", &url, &allowed()).is_err());
    assert!(
        feroxbuster::parse_jsonl(
            b"{\"type\":\"statistics\"}\n{\"type\":\"configuration\"}\n{\"type\":\"log\"}\n",
            &url,
            &allowed()
        )
        .unwrap()
        .is_empty()
    );
    assert!(
        feroxbuster::parse_jsonl(b"", &url, &allowed())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn version_banners_require_supported_versions_and_no_extra_output() {
    assert_eq!(
        feroxbuster::parse_version(b"feroxbuster 2.13.1\n").as_deref(),
        Some("2.13.1")
    );
    for raw in [
        b"feroxbuster 2.13.2\n".as_slice(),
        b"feroxbuster 2.13.1\n\n",
        b"feroxbuster 2.13.1\nextra",
    ] {
        assert!(feroxbuster::parse_version(raw).is_none());
    }
    assert!(feroxbuster::parse_bwrap_version(b"bubblewrap 0.13.1\n"));
    assert!(!feroxbuster::parse_bwrap_version(b"bubblewrap 0.13.2\n"));
}

#[test]
fn bundled_words_are_the_exact_curated_default_list() {
    assert_eq!(
        Sha256::digest(feroxbuster::DEFAULT_WORDLIST)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        feroxbuster::DEFAULT_WORDLIST_SHA256
    );
    assert_eq!(
        std::str::from_utf8(feroxbuster::DEFAULT_WORDLIST)
            .unwrap()
            .lines()
            .count(),
        347
    );
    assert_eq!(feroxbuster::threads_for_rate(5), 1);
    assert_eq!(feroxbuster::threads_for_rate(20), 4);
}

#[test]
fn captured_completion_statistics_distinguish_success_and_tls_failure_with_exit_zero() {
    let url = Url::parse("http://lab.mergen.invalid:19081/app/").unwrap();
    let stdout = include_bytes!("fixtures/feroxbuster/isolation-kali-2.13.1/http.stdout.jsonl");
    let stderr = include_bytes!("fixtures/feroxbuster/isolation-kali-2.13.1/http.stderr.txt");
    assert_eq!(
        feroxbuster::parse_completed(stdout, stderr, &url, &allowed(), 5, false, 4)
            .unwrap()
            .len(),
        5
    );
    let https = Url::parse("https://lab.mergen.invalid:19083/app/").unwrap();
    let https_allowed = allowed()
        .into_iter()
        .map(|value| value.replace("http:", "https:").replace(":19081", ":19083"))
        .collect();
    assert_eq!(
        feroxbuster::parse_completed(
            include_bytes!("fixtures/feroxbuster/isolation-kali-2.13.1/tls-insecure.stdout.jsonl"),
            include_bytes!("fixtures/feroxbuster/isolation-kali-2.13.1/tls-insecure.stderr.txt"),
            &https,
            &https_allowed,
            5,
            true,
            4
        )
        .unwrap()
        .len(),
        5
    );
    let failure =
        include_bytes!("fixtures/feroxbuster/isolation-kali-2.13.1/tls-default-reject.stderr.txt");
    assert!(
        feroxbuster::parse_completed(b"", failure, &https, &https_allowed, 5, false, 4).is_err()
    );
    let failure_json = std::str::from_utf8(failure)
        .unwrap()
        .split("ERROR:")
        .next()
        .unwrap();
    assert!(
        feroxbuster::parse_completed(
            b"",
            failure_json.as_bytes(),
            &https,
            &https_allowed,
            5,
            false,
            4
        )
        .is_err()
    );
    assert!(feroxbuster::parse_completed(stdout, b"", &url, &allowed(), 5, false, 4).is_err());
    assert!(feroxbuster::parse_completed(stdout, stderr, &url, &allowed(), 1, false, 4).is_err());
    assert!(feroxbuster::parse_completed(stdout, stderr, &url, &allowed(), 5, true, 4).is_err());
    assert!(feroxbuster::parse_completed(stdout, stderr, &url, &allowed(), 5, false, 5).is_err());
    let raw = std::str::from_utf8(stderr).unwrap();
    for changed in [
        raw.replace("\"errors\":0", "\"errors\":1"),
        raw.replace("\"collect_words\":false", "\"collect_words\":true"),
        raw.replace("\"requests\":7", "\"requests\":8")
            .replace("\"expected_per_scan\":5", "\"expected_per_scan\":6")
            .replace("\"total_expected\":5", "\"total_expected\":6"),
        raw.replace("\"requests\":7", "\"requests\":18446744073709551615")
            .replace(
                "\"expected_per_scan\":5",
                "\"expected_per_scan\":18446744073709551615",
            )
            .replace(
                "\"total_expected\":5",
                "\"total_expected\":18446744073709551615",
            ),
    ] {
        assert!(
            feroxbuster::parse_completed(stdout, changed.as_bytes(), &url, &allowed(), 5, false, 4)
                .is_err()
        );
    }
    // Synthetic all-unreported-status result: complete/error-free statistics can prove an empty result.
    let metadata_only = raw
        .lines()
        .filter(|line| !line.contains("\"type\":\"response\""))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("\"resources_discovered\":5", "\"resources_discovered\":0");
    assert!(
        feroxbuster::parse_completed(b"", metadata_only.as_bytes(), &url, &allowed(), 5, false, 4)
            .unwrap()
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
fn prepared_view_snapshots_words_and_has_no_external_config_or_proxy_environment() {
    let temp = tempfile::tempdir().unwrap();
    let original = temp.path().join("original.txt");
    fs::write(&original, "known\ndir/\n").unwrap();
    let url = Url::parse("https://lab.mergen.invalid:19081/app/").unwrap();
    let prepared = feroxbuster::prepare(
        &FeroxSpec {
            url: &url,
            pinned_ip: Ipv4Addr::LOCALHOST,
            wordlist: &original,
            rate: 1,
            insecure_tls: true,
        },
        Path::new("/bin/true"),
        Path::new("/bin/true"),
    )
    .unwrap();
    fs::write(&original, "../foreign\n").unwrap();
    assert_eq!(fs::read(&prepared.snapshot_path).unwrap(), b"known\ndir/\n");
    assert_eq!(
        prepared.wordlist_sha256,
        Sha256::digest(b"known\ndir/\n")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let args: Vec<_> = prepared
        .args
        .iter()
        .map(|arg| arg.to_string_lossy())
        .collect();
    for flag in [
        "--clearenv",
        "--no-recursion",
        "--dont-extract-links",
        "--dont-filter",
        "--no-state",
        "--insecure",
    ] {
        assert!(args.iter().any(|arg| arg == flag));
    }
    for path in ["/etc/ssl/certs", "/usr/share/ca-certificates"] {
        assert!(
            args.windows(3)
                .any(|triple| triple == ["--ro-bind", path, path])
        );
    }
    for flag in [
        "--redirects",
        "--proxy",
        "--replay-proxy",
        "--collect-words",
        "--collect-extensions",
        "--collect-backups",
        "--unshare-net",
        "--ro-bind-try",
        "--unshare-user-try",
    ] {
        assert!(!args.iter().any(|arg| arg == flag));
    }
    assert!(args.windows(2).any(|pair| pair == ["--methods", "GET"]));
    assert_eq!(prepared.smoke_args().last().unwrap(), "--version");
    assert!(!prepared.smoke_args().iter().any(|arg| arg == "--url"));
    let snapshot = prepared.snapshot_path.clone();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        fs::metadata(&snapshot).unwrap().permissions().mode() & 0o777,
        0o400
    );
    drop(prepared);
    assert!(!snapshot.exists());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires installed Kali Feroxbuster 2.13.1 and Bubblewrap 0.13.1"]
fn real_namespace_mounts_and_executable_version_smoke() {
    let temp = tempfile::tempdir().unwrap();
    let words = temp.path().join("words.txt");
    fs::write(&words, "known\n").unwrap();
    let url = Url::parse("http://lab.mergen.invalid/app/").unwrap();
    let prepared = feroxbuster::prepare(
        &FeroxSpec {
            url: &url,
            pinned_ip: Ipv4Addr::LOCALHOST,
            wordlist: &words,
            rate: 5,
            insecure_tls: false,
        },
        Path::new("/usr/bin/feroxbuster"),
        Path::new("/usr/bin/bwrap"),
    )
    .unwrap();
    let output = std::process::Command::new(&prepared.program)
        .args(prepared.smoke_args())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert_eq!(
        feroxbuster::parse_version(&output.stdout).as_deref(),
        Some("2.13.1")
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the real Bubblewrap mount/user namespaces in the Kali lab"]
fn real_mount_view_hides_all_config_locations_and_rejects_wordlist_writes() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let words = temp.path().join("words.txt");
    fs::write(&words, "known\n").unwrap();
    let url = Url::parse("http://lab.mergen.invalid/app/").unwrap();
    let prepared = feroxbuster::prepare(
        &FeroxSpec {
            url: &url,
            pinned_ip: Ipv4Addr::LOCALHOST,
            wordlist: &words,
            rate: 5,
            insecure_tls: false,
        },
        Path::new("/bin/sh"),
        Path::new("/usr/bin/bwrap"),
    )
    .unwrap();
    // Allow host writes so this test isolates the mount's read-only property.
    fs::set_permissions(&prepared.snapshot_path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut args = prepared.smoke_args();
    args.pop();
    let hashed_cert = fs::read_dir("/etc/ssl/certs")
        .unwrap()
        .find_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?;
            (name.len() == 10
                && name.ends_with(".0")
                && name[..8].bytes().all(|byte| byte.is_ascii_hexdigit())
                && path.is_file())
            .then_some(path)
        })
        .expect("system hashed CA certificate");
    let ca_mounts = if Path::new("/usr/local/share/ca-certificates").exists() {
        "3"
    } else {
        "2"
    };
    args.extend(["-c".into(), r#"if printf changed > /app/words.txt; then exit 99; fi
test ! -e /etc/feroxbuster/ferox-config.toml && test ! -e /home/.config/feroxbuster/ferox-config.toml && test ! -e /app/ferox-config.toml && test ! -e /work/ferox-config.toml || exit 98
test "$SSL_CERT_FILE" = /etc/ssl/certs/ca-certificates.crt && test "$SSL_CERT_DIR" = /etc/ssl/certs || exit 97
IFS= read -r cert_start < "$1"; test "$cert_start" = '-----BEGIN CERTIFICATE-----' || exit 96
ca_mounts=0
while read -r id parent device root mount options rest; do
    case "$mount" in /etc/ssl/certs|/usr/share/ca-certificates|/usr/local/share/ca-certificates)
        case ",$options," in *,ro,*) ca_mounts=$((ca_mounts + 1));; *) exit 95;; esac;;
    esac
done < /proc/self/mountinfo
test "$ca_mounts" -eq "$2""#.into(), "mount-check".into(), hashed_cert.into_os_string(), ca_mounts.into()]);
    let output = std::process::Command::new(&prepared.program)
        .args(args)
        .env("SSL_CERT_FILE", "/hostile-ca.pem")
        .env("SSL_CERT_DIR", "/hostile-ca-dir")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("Read-only file system"));
    assert_eq!(fs::read(&prepared.snapshot_path).unwrap(), b"known\n");
}

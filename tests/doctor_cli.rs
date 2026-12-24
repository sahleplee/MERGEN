#![cfg(unix)]

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct DoctorFixture {
    root: tempfile::TempDir,
    bin: PathBuf,
    data: PathBuf,
    mounts: PathBuf,
}

impl DoctorFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin ; literal");
        fs::create_dir(&bin).unwrap();
        let data = root.path().join("history ; literal");
        let mounts = root.path().join("mount-argv");
        for (name, banner) in [
            ("rustscan", "rustscan 2.4.1"),
            ("nmap", "Nmap version 7.991 ( https://nmap.org )"),
            ("feroxbuster", "feroxbuster 2.13.1"),
            ("curl", "curl 8.22.0 (fixture)"),
            ("getent", "getent (Debian GLIBC 2.42-15) 2.42"),
        ] {
            script(&bin.join(name), &format!("printf '{banner}\\n'\n"));
        }
        script(
            &bin.join("bwrap"),
            "if [ \"$1\" = --version ]; then printf 'bubblewrap 0.13.1\\n'; exit 0; fi\nprintf '%s\\n' \"$@\" > \"$MERGEN_TEST_MOUNT_LOG\"\nprintf 'feroxbuster 2.13.1\\n'\n",
        );
        Self {
            root,
            bin,
            data,
            mounts,
        }
    }

    fn run(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_mergen"))
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--json")
            .arg("doctor")
            .env("PATH", &self.bin)
            .env("HOME", self.root.path())
            .env("MERGEN_TEST_MOUNT_LOG", &self.mounts)
            .stdin(Stdio::null())
            .current_dir(self.root.path())
            .output()
            .unwrap()
    }
}

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn report(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "doctor report: {error}; stdout={:?}, stderr={:?}",
            output.stdout, output.stderr
        )
    })
}

#[test]
fn doctor_reports_real_paths_versions_and_exercises_mounts_without_creating_history() {
    let fixture = DoctorFixture::new();
    let user_config = fixture.root.path().join("ferox-config.toml");
    fs::write(&user_config, b"redirects = true\n").unwrap();
    let output = fixture.run();
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    let json = report(&output).to_string();
    for name in ["rustscan", "nmap", "feroxbuster", "bwrap", "curl", "getent"] {
        assert!(
            json.contains(&fixture.bin.join(name).display().to_string()),
            "{json}"
        );
    }
    for version in ["2.4.1", "7.991", "2.13.1", "0.13.1", "8.22.0"] {
        assert!(json.contains(version), "{json}");
    }
    let mounts = fs::read_to_string(&fixture.mounts).unwrap();
    for argument in [
        "--unshare-user",
        "--ro-bind",
        "--clearenv",
        "/app/feroxbuster",
        "--version",
    ] {
        assert!(mounts.lines().any(|line| line == argument), "{mounts}");
    }
    assert!(!fixture.data.exists());
    assert_eq!(fs::read(&user_config).unwrap(), b"redirects = true\n");
}

#[test]
fn doctor_rejects_missing_tools_unknown_versions_and_unqualified_rustscan_banner() {
    for body in [
        None,
        Some("printf 'rustscan 9.9.9\\n'\n"),
        Some("printf 'rustscan 2.3.0\\n'\n"),
    ] {
        let fixture = DoctorFixture::new();
        match body {
            Some(body) => script(&fixture.bin.join("rustscan"), body),
            None => fs::remove_file(fixture.bin.join("rustscan")).unwrap(),
        }
        let output = fixture.run();
        assert_eq!(output.status.code(), Some(2), "{:?}", output);
        assert!(report(&output).to_string().contains("rustscan"));
        assert!(!fixture.data.exists());
    }
}

#[test]
fn doctor_reports_namespace_failure_even_when_bwrap_version_is_supported() {
    let fixture = DoctorFixture::new();
    script(
        &fixture.bin.join("bwrap"),
        "if [ \"$1\" = --version ]; then printf 'bubblewrap 0.13.1\\n'; exit 0; fi\nprintf 'namespace denied\\n' >&2\nexit 1\n",
    );
    let output = fixture.run();
    assert_eq!(output.status.code(), Some(2), "{:?}", output);
    assert!(
        report(&output)
            .to_string()
            .to_lowercase()
            .contains("namespace")
    );
    assert!(!fixture.data.exists());
}

#[test]
fn doctor_preserves_existing_data_permissions_and_user_files() {
    let fixture = DoctorFixture::new();
    fs::create_dir(&fixture.data).unwrap();
    fs::set_permissions(&fixture.data, fs::Permissions::from_mode(0o777)).unwrap();
    let evidence = fixture.data.join("user-evidence");
    fs::write(&evidence, b"existing user content").unwrap();
    let output = fixture.run();
    assert_eq!(output.status.code(), Some(2), "{:?}", output);
    report(&output);
    assert_eq!(
        fs::metadata(&fixture.data).unwrap().permissions().mode() & 0o777,
        0o777
    );
    assert_eq!(fs::read(&evidence).unwrap(), b"existing user content");
    assert_eq!(fs::read_dir(&fixture.data).unwrap().count(), 1);
}

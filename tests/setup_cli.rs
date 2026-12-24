#![cfg(unix)]

use serde_json::Value;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct SetupFixture {
    root: tempfile::TempDir,
    bin: PathBuf,
    data: PathBuf,
    sudo_log: PathBuf,
    apt_log: PathBuf,
}

impl SetupFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let data = root.path().join("history");
        let sudo_log = root.path().join("sudo.log");
        let apt_log = root.path().join("apt.log");
        Self {
            root,
            bin,
            data,
            sudo_log,
            apt_log,
        }
    }

    fn install_healthy_tools(&self) {
        for (name, banner) in [
            ("rustscan", "rustscan 2.4.1"),
            ("nmap", "Nmap version 7.991 ( https://nmap.org )"),
            ("feroxbuster", "feroxbuster 2.13.1"),
            ("curl", "curl 8.22.0 (fixture)"),
            ("getent", "getent (Debian GLIBC 2.43-7) 2.43"),
        ] {
            script(&self.bin.join(name), &format!("printf '{banner}\\n'\n"));
        }
        script(
            &self.bin.join("bwrap"),
            "if [ \"$1\" = --version ]; then printf 'bubblewrap 0.13.1\\n'; exit 0; fi\nprintf 'feroxbuster 2.13.1\\n'\n",
        );
    }

    fn install_apt_stubs(&self, policy_out: &str, sim_out: &str, show_out: &str) {
        let policy_path = self.root.path().join("policy.txt");
        let sim_path = self.root.path().join("sim.txt");
        let show_path = self.root.path().join("show.txt");
        let dpkg_path = self.root.path().join("dpkg.txt");
        fs::write(&policy_path, policy_out).unwrap();
        fs::write(&sim_path, sim_out).unwrap();
        fs::write(&show_path, show_out).unwrap();
        fs::write(&dpkg_path, "").unwrap();

        script(
            &self.bin.join("apt-cache"),
            &format!(
                "if [ \"$1\" = policy ]; then /bin/cat '{}'; exit 0; fi\nif [ \"$1\" = show ]; then /bin/cat '{}'; exit 0; fi\nexit 1\n",
                policy_path.display(),
                show_path.display()
            ),
        );
        script(
            &self.bin.join("apt-get"),
            &format!(
                "if [ \"$1\" = -s ]; then /bin/cat '{}'; exit 0; fi\nprintf '%s\\n' \"$@\" >> '{}'\nexit 0\n",
                sim_path.display(),
                self.apt_log.display()
            ),
        );
        script(
            &self.bin.join("dpkg-query"),
            &format!("/bin/cat '{}'\nexit 0\n", dpkg_path.display()),
        );
        script(
            &self.bin.join("sudo"),
            &format!(
                "printf '%s\\n' \"$@\" >> '{}'\nif [ \"$1\" = -n ]; then shift; fi\nexec \"$@\"\n",
                self.sudo_log.display()
            ),
        );
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_mergen"))
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--json")
            .arg("--lang")
            .arg("en")
            .args(args)
            .env("PATH", &self.bin)
            .env("HOME", self.root.path())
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

fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON stdout: {error}; stdout={:?}; stderr={:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn healthy_policy() -> &'static str {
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
  Version table:
 *** 7.991+dfsg-1kali1 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
feroxbuster:
  Installed: 2.13.1-0kali3
  Candidate: 2.13.1-0kali3
  Version table:
 *** 2.13.1-0kali3 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
bubblewrap:
  Installed: 0.13.1-1
  Candidate: 0.13.1-1
  Version table:
 *** 0.13.1-1 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
curl:
  Installed: 8.22.0-1
  Candidate: 8.22.0-1
  Version table:
 *** 8.22.0-1 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
libc-bin:
  Installed: 2.43-7
  Candidate: 2.43-7
  Version table:
 *** 2.43-7 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
ca-certificates:
  Installed: 20250419
  Candidate: 20250419
  Version table:
 *** 20250419 500
        500 http://http.kali.org/kali kali-rolling/main amd64 Packages
"
}

fn missing_rustscan_policy(candidate: &str) -> String {
    healthy_policy().replace(
        "rustscan:\n  Installed: 2.4.1-0kali1\n  Candidate: 2.4.1-0kali1",
        &format!("rustscan:\n  Installed: (none)\n  Candidate: {candidate}"),
    )
}

#[test]
fn setup_is_idempotent_noop_when_compatible_packages_are_installed() {
    let fixture = SetupFixture::new();
    fixture.install_healthy_tools();
    fixture.install_apt_stubs(healthy_policy(), "", "");

    let output = fixture.run(&["setup", "--yes"]);
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    let value = json_out(&output);
    assert_eq!(value["status"], "already_satisfied");
    assert_eq!(value["changes_applied"], false);
    assert_eq!(value["plan"]["changes_required"], false);
    assert!(!fixture.sudo_log.exists());
    assert!(!fixture.apt_log.exists());
    assert!(!fixture.data.exists());
}

#[test]
fn setup_dry_run_prints_plan_without_executing_apt_or_sudo() {
    let fixture = SetupFixture::new();
    let policy = missing_rustscan_policy("2.4.1-0kali1");
    let sim = "Inst rustscan (2.4.1-0kali1 kali-rolling [amd64])\n";
    let show = "Package: rustscan\nVersion: 2.4.1-0kali1\nInstalled-Size: 4609\nSize: 1669108\n";
    fixture.install_apt_stubs(&policy, sim, show);

    let output = fixture.run(&["setup", "--dry-run"]);
    assert_eq!(output.status.code(), Some(0), "{:?}", output);
    let value = json_out(&output);
    assert_eq!(value["changes_required"], true);
    assert_eq!(value["download_bytes"], 1669108);
    assert_eq!(value["installed_kib"], 4609);
    let cmd = value["privileged_commands"][0].to_string();
    assert!(cmd.contains("rustscan=2.4.1-0kali1"), "{cmd}");
    assert!(!fixture.sudo_log.exists());
    assert!(!fixture.apt_log.exists());
}

#[test]
fn setup_rejects_incompatible_candidate_version() {
    let fixture = SetupFixture::new();
    let policy = missing_rustscan_policy("9.9.9-1");
    fixture.install_apt_stubs(&policy, "", "");

    let output = fixture.run(&["setup", "--yes"]);
    assert_eq!(output.status.code(), Some(2), "{:?}", output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("incompatible APT candidate"), "{stderr}");
    assert!(stderr.contains("rustscan"), "{stderr}");
    assert!(!fixture.sudo_log.exists());
    assert!(!fixture.apt_log.exists());
}

#[test]
fn setup_refuses_simulated_package_removals() {
    let fixture = SetupFixture::new();
    let policy = missing_rustscan_policy("2.4.1-0kali1");
    let sim = "Inst rustscan (2.4.1-0kali1 kali-rolling [amd64])\nRemv unrelated-pkg [1.0-1]\n";
    fixture.install_apt_stubs(&policy, sim, "");

    let output = fixture.run(&["setup", "--yes"]);
    assert_eq!(output.status.code(), Some(2), "{:?}", output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("removes packages"), "{stderr}");
    assert!(stderr.contains("unrelated-pkg"), "{stderr}");
    assert!(!fixture.sudo_log.exists());
    assert!(!fixture.apt_log.exists());
}

#[test]
fn setup_requires_yes_when_non_interactive() {
    let fixture = SetupFixture::new();
    let policy = missing_rustscan_policy("2.4.1-0kali1");
    let sim = "Inst rustscan (2.4.1-0kali1 kali-rolling [amd64])\n";
    fixture.install_apt_stubs(&policy, sim, "");

    let output = fixture.run(&["setup"]);
    assert_eq!(output.status.code(), Some(2), "{:?}", output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--yes"), "{stderr}");
    assert!(!fixture.sudo_log.exists());
    assert!(!fixture.apt_log.exists());
}

#[test]
fn setup_installs_via_sudo_passes_doctor_and_second_run_is_noop() {
    let fixture = SetupFixture::new();
    fixture.install_healthy_tools();
    // Temporarily remove rustscan until fake apt-get "installs" it.
    let rustscan_path = fixture.bin.join("rustscan");
    fs::remove_file(&rustscan_path).unwrap();

    let policy_path = fixture.root.path().join("policy.txt");
    let policy_before = missing_rustscan_policy("2.4.1-0kali1");
    let policy_after = healthy_policy();
    let sim = "Inst rustscan (2.4.1-0kali1 kali-rolling [amd64])\n";
    let show = "Package: rustscan\nVersion: 2.4.1-0kali1\nInstalled-Size: 4609\nSize: 1669108\n";
    let dpkg_path = fixture.root.path().join("dpkg.txt");
    let show_path = fixture.root.path().join("show.txt");
    let sim_path = fixture.root.path().join("sim.txt");
    fs::write(&policy_path, &policy_before).unwrap();
    fs::write(&sim_path, sim).unwrap();
    fs::write(&show_path, show).unwrap();
    fs::write(&dpkg_path, "").unwrap();

    script(
        &fixture.bin.join("apt-cache"),
        &format!(
            "if [ \"$1\" = policy ]; then /bin/cat '{}'; exit 0; fi\nif [ \"$1\" = show ]; then /bin/cat '{}'; exit 0; fi\nexit 1\n",
            policy_path.display(),
            show_path.display()
        ),
    );
    script(
        &fixture.bin.join("dpkg-query"),
        &format!("/bin/cat '{}'\nexit 0\n", dpkg_path.display()),
    );
    script(
        &fixture.bin.join("apt-get"),
        &format!(
            "if [ \"$1\" = -s ]; then /bin/cat '{}'; exit 0; fi\n\
printf '%s\\n' \"$@\" >> '{}'\n\
/bin/cat <<'EOF' > '{}'\n\
#!/bin/sh\n\
printf 'rustscan 2.4.1\\n'\n\
EOF\n\
/bin/chmod 700 '{}'\n\
/bin/cat <<'EOF' > '{}'\n\
{}\n\
EOF\n\
printf 'rustscan\\tinstall ok installed\\t2.4.1-0kali1\\n' > '{}'\n\
exit 0\n",
            sim_path.display(),
            fixture.apt_log.display(),
            rustscan_path.display(),
            rustscan_path.display(),
            policy_path.display(),
            policy_after,
            dpkg_path.display()
        ),
    );
    script(
        &fixture.bin.join("sudo"),
        &format!(
            "printf '%s\\n' \"$@\" >> '{}'\nif [ \"$1\" = -n ]; then shift; fi\nexec \"$@\"\n",
            fixture.sudo_log.display()
        ),
    );

    let first = fixture.run(&["setup", "--yes"]);
    assert_eq!(first.status.code(), Some(0), "{:?}", first);
    let value = json_out(&first);
    assert_eq!(value["status"], "installed");
    assert_eq!(value["changes_applied"], true);
    assert_eq!(value["doctor"]["ok"], true);
    let apt_args = fs::read_to_string(&fixture.apt_log).unwrap();
    assert!(apt_args.contains("--no-install-recommends"), "{apt_args}");
    assert!(apt_args.contains("rustscan=2.4.1-0kali1"), "{apt_args}");

    let sudo_before = fs::read_to_string(&fixture.sudo_log).unwrap();
    let second = fixture.run(&["setup", "--yes"]);
    assert_eq!(second.status.code(), Some(0), "{:?}", second);
    let second_value = json_out(&second);
    assert_eq!(second_value["status"], "already_satisfied");
    assert_eq!(second_value["changes_applied"], false);
    assert_eq!(fs::read_to_string(&fixture.sudo_log).unwrap(), sudo_before);
}

#[test]
fn setup_reports_dpkg_diff_and_no_rollback_when_install_fails() {
    let fixture = SetupFixture::new();
    let policy = missing_rustscan_policy("2.4.1-0kali1");
    let sim = "Inst rustscan (2.4.1-0kali1 kali-rolling [amd64])\n";
    let show = "Package: rustscan\nVersion: 2.4.1-0kali1\nInstalled-Size: 4609\nSize: 1669108\n";
    let dpkg_path = fixture.root.path().join("dpkg.txt");
    let policy_path = fixture.root.path().join("policy.txt");
    let sim_path = fixture.root.path().join("sim.txt");
    let show_path = fixture.root.path().join("show.txt");
    fs::write(&policy_path, &policy).unwrap();
    fs::write(&sim_path, sim).unwrap();
    fs::write(&show_path, show).unwrap();
    fs::write(&dpkg_path, "").unwrap();

    script(
        &fixture.bin.join("apt-cache"),
        &format!(
            "if [ \"$1\" = policy ]; then /bin/cat '{}'; exit 0; fi\nif [ \"$1\" = show ]; then /bin/cat '{}'; exit 0; fi\nexit 1\n",
            policy_path.display(),
            show_path.display()
        ),
    );
    script(
        &fixture.bin.join("dpkg-query"),
        &format!("/bin/cat '{}'\nexit 0\n", dpkg_path.display()),
    );
    script(
        &fixture.bin.join("apt-get"),
        &format!(
            "if [ \"$1\" = -s ]; then /bin/cat '{}'; exit 0; fi\n\
printf 'rustscan\\tinstall ok unpacked\\t2.4.1-0kali1\\n' > '{}'\n\
exit 100\n",
            sim_path.display(),
            dpkg_path.display()
        ),
    );
    script(
        &fixture.bin.join("sudo"),
        "if [ \"$1\" = -n ]; then shift; fi\nexec \"$@\"\n",
    );

    let output = fixture.run(&["setup", "--yes"]);
    assert_eq!(output.status.code(), Some(1), "{:?}", output);
    let value = json_out(&output);
    assert_eq!(value["status"], "failed");
    assert_eq!(value["changes_applied"], true);
    assert_eq!(value["changed_packages"][0]["package"], "rustscan");
    assert_eq!(
        value["changed_packages"][0]["after_status"],
        "install ok unpacked"
    );
    assert!(
        value["rollback_note"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("no automatic rollback")
    );
}

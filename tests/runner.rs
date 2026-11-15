#![cfg(unix)]

use mergen::runner::{RunSpec, Termination, run};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{ffi::OsString, path::PathBuf, time::Duration};
use tokio::sync::watch;

static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

fn output_paths() -> (PathBuf, PathBuf) {
    let stem = format!("mergen-runner-{}-{}", std::process::id(), rand_suffix());
    let dir = std::env::temp_dir();
    (
        dir.join(format!("{stem}.out")),
        dir.join(format!("{stem}.err")),
    )
}

fn rand_suffix() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        + u128::from(NEXT_PATH.fetch_add(1, Ordering::Relaxed))
}

fn spec(command: &str, timeout: Duration, output_limit: u64) -> RunSpec {
    let (stdout_path, stderr_path) = output_paths();
    RunSpec {
        program: "/bin/sh".into(),
        args: vec![OsString::from("-c"), OsString::from(command)],
        stdout_path,
        stderr_path,
        timeout,
        output_limit,
    }
}

fn cancellation() -> watch::Receiver<bool> {
    watch::channel(false).1
}

#[tokio::test]
async fn captures_both_streams_and_nonzero_exit() {
    let result = run(
        spec(
            "printf out; printf err >&2; exit 7",
            Duration::from_secs(2),
            20,
        ),
        cancellation(),
    )
    .await
    .unwrap();
    assert_eq!(result.termination, Termination::Exited);
    assert_eq!(result.exit_status.unwrap().code(), Some(7));
    assert_eq!(std::fs::read(&result.stdout.path).unwrap(), b"out");
    assert_eq!(std::fs::read(&result.stderr.path).unwrap(), b"err");
    let bytes = std::fs::read(&result.stdout.path).unwrap();
    assert_eq!(result.stdout.bytes_written, bytes.len() as u64);
    assert_eq!(result.stdout.sha256, hex(Sha256::digest(bytes).as_slice()));
    cleanup(&result.stdout.path, &result.stderr.path);
}

#[tokio::test]
async fn timeout_kills_process_group_even_if_descendant_holds_pipe() {
    let result = run(
        spec("(sleep 20) & exit 0", Duration::from_millis(100), 20),
        cancellation(),
    )
    .await
    .unwrap();
    assert_eq!(result.termination, Termination::TimedOut);
    cleanup(&result.stdout.path, &result.stderr.path);
}

#[tokio::test]
async fn normal_exit_stops_descendant_that_closed_both_pipes() {
    let (stdout, stderr) = output_paths();
    let marker = stdout.with_extension("pid");
    let command = format!(
        "sleep 30 >/dev/null 2>&1 & echo $! > {}; exit 0",
        marker.display()
    );
    let result = run(
        RunSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), command.into()],
            stdout_path: stdout.clone(),
            stderr_path: stderr.clone(),
            timeout: Duration::from_secs(2),
            output_limit: 100,
        },
        cancellation(),
    )
    .await
    .unwrap();
    assert_eq!(result.termination, Termination::Exited);
    let pid: u32 = std::fs::read_to_string(&marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(!linux_process_running(pid));
    cleanup(&stdout, &stderr);
    std::fs::remove_file(marker).unwrap();
}

#[tokio::test]
async fn cancellation_stops_running_process() {
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(run(spec("sleep 20", Duration::from_secs(10), 20), rx));
    tokio::time::sleep(Duration::from_millis(100)).await;
    tx.send(true).unwrap();
    let result = task.await.unwrap().unwrap();
    assert_eq!(result.termination, Termination::Cancelled);
    cleanup(&result.stdout.path, &result.stderr.path);
}

#[tokio::test]
async fn combined_output_limit_truncates_captured_data() {
    let result = run(
        spec("printf 123456; printf abc >&2", Duration::from_secs(2), 5),
        cancellation(),
    )
    .await
    .unwrap();
    assert_eq!(result.termination, Termination::OutputLimit);
    assert_eq!(result.stdout.bytes_written + result.stderr.bytes_written, 5);
    assert!(result.stdout.truncated || result.stderr.truncated);
    cleanup(&result.stdout.path, &result.stderr.path);
}

#[tokio::test]
async fn fast_finite_output_limit_is_reported_even_when_child_exits_first() {
    let result = run(
        spec("head -c 65536 /dev/zero", Duration::from_secs(2), 4096),
        cancellation(),
    )
    .await
    .unwrap();
    assert_eq!(result.termination, Termination::OutputLimit);
    assert_eq!(
        result.stdout.bytes_written + result.stderr.bytes_written,
        4096
    );
    assert!(result.stdout.truncated || result.stderr.truncated);
    cleanup(&result.stdout.path, &result.stderr.path);
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn runner_waits_for_child_cleanup_after_artifact_write_failure() {
    let helper = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "isolated_fsize_helper",
            "--ignored",
            "--nocapture",
        ])
        .env("MERGEN_RUNNER_FSIZE_HELPER", "1")
        .output()
        .await
        .unwrap();
    assert!(
        helper.status.success(),
        "isolated helper failed: {}{}",
        String::from_utf8_lossy(&helper.stdout),
        String::from_utf8_lossy(&helper.stderr)
    );
}

#[tokio::test]
#[cfg(target_os = "linux")]
async fn sigkill_of_runner_parent_stops_its_direct_child() {
    let (output_seed, _) = output_paths();
    let marker = output_seed.with_extension("parent-death-pid");
    let mut helper = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "isolated_parent_death_helper",
            "--ignored",
            "--nocapture",
        ])
        .env("MERGEN_PARENT_DEATH_HELPER", "1")
        .env("MERGEN_PARENT_DEATH_CHILD_PID", &marker)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let helper_pid = helper.id().unwrap() as libc::pid_t;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !marker.exists() && tokio::time::Instant::now() < deadline {
        if let Some(status) = helper.try_wait().unwrap() {
            panic!("isolated helper exited before starting runner: {status}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(marker.exists(), "helper did not start its child in time");
    let child_pid: u32 = std::fs::read_to_string(&marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(unsafe { libc::kill(helper_pid, libc::SIGKILL) }, 0);
    helper.wait().await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while linux_process_running(child_pid) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !linux_process_running(child_pid),
        "direct child {child_pid} survived parent SIGKILL"
    );
    std::fs::remove_file(marker.with_extension("out")).unwrap();
    std::fs::remove_file(marker.with_extension("err")).unwrap();
    std::fs::remove_file(marker).unwrap();
}

#[tokio::test]
#[cfg(target_os = "linux")]
#[ignore = "run only as a child to test Linux parent-death signaling"]
async fn isolated_parent_death_helper() {
    if std::env::var_os("MERGEN_PARENT_DEATH_HELPER").is_none() {
        return;
    }
    let marker = PathBuf::from(std::env::var_os("MERGEN_PARENT_DEATH_CHILD_PID").unwrap());
    let stdout = marker.with_extension("out");
    let stderr = marker.with_extension("err");
    unsafe {
        std::env::set_var("MERGEN_PARENT_DEATH_MARKER", &marker);
    }
    let result = run(
        RunSpec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "echo $$ > \"$MERGEN_PARENT_DEATH_MARKER\"; exec /bin/sleep 30".into(),
            ],
            stdout_path: stdout,
            stderr_path: stderr,
            timeout: Duration::from_secs(60),
            output_limit: 1024,
        },
        cancellation(),
    )
    .await;
    panic!("runner unexpectedly completed: {result:?}");
}

#[tokio::test]
#[cfg(target_os = "linux")]
#[ignore = "run only in a child process with a private RLIMIT_FSIZE"]
async fn isolated_fsize_helper() {
    if std::env::var_os("MERGEN_RUNNER_FSIZE_HELPER").is_none() {
        return;
    }

    let limit = libc::rlimit {
        rlim_cur: 1024,
        rlim_max: 1024,
    };
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
    assert_ne!(
        unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) },
        libc::SIG_ERR
    );

    let (stdout, stderr) = output_paths();
    let marker = stdout.with_extension("pid");
    unsafe {
        std::env::set_var("MERGEN_RUNNER_MARKER", &marker);
    }
    let started = std::time::Instant::now();
    let result = run(
        RunSpec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "echo $$ > \"$MERGEN_RUNNER_MARKER\"; head -c 8192 /dev/zero; sleep 20".into(),
            ],
            stdout_path: stdout.clone(),
            stderr_path: stderr.clone(),
            timeout: Duration::from_secs(50),
            output_limit: 65_536,
        },
        cancellation(),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "runner waited for its child instead of stopping on EFBIG ({}s)",
        started.elapsed().as_secs()
    );
    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EFBIG));
    let pid: u32 = std::fs::read_to_string(&marker)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(!linux_process_running(pid), "child {pid} is still running");
    assert!(std::fs::metadata(&stdout).unwrap().len() <= 1024);
    assert!(std::fs::metadata(&stderr).unwrap().len() <= 1024);
    cleanup(&stdout, &stderr);
    std::fs::remove_file(marker).unwrap();
}

#[tokio::test]
async fn output_collision_fails_before_spawn() {
    let (stdout, stderr) = output_paths();
    let marker = stdout.with_extension("should-not-run");
    let marker_arg = marker.to_string_lossy().replace('\'', "'\\''");
    std::fs::write(&stdout, b"keep").unwrap();
    let result = run(
        RunSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), format!("touch '{marker_arg}'").into()],
            stdout_path: stdout.clone(),
            stderr_path: stderr.clone(),
            timeout: Duration::from_secs(1),
            output_limit: 10,
        },
        cancellation(),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(std::fs::read(&stdout).unwrap(), b"keep");
    assert!(!stderr.exists());
    assert!(!marker.exists());
    std::fs::remove_file(stdout).unwrap();
}

#[tokio::test]
async fn already_cancelled_run_does_not_spawn() {
    let (tx, rx) = watch::channel(true);
    drop(tx);
    let result = run(spec("exit 9", Duration::from_secs(1), 10), rx)
        .await
        .unwrap();
    assert_eq!(result.termination, Termination::Cancelled);
    assert_eq!(result.stdout.bytes_written, 0);
    cleanup(&result.stdout.path, &result.stderr.path);
}

fn cleanup(stdout: &std::path::Path, stderr: &std::path::Path) {
    std::fs::remove_file(stdout).unwrap();
    std::fs::remove_file(stderr).unwrap();
}

#[cfg(target_os = "linux")]
fn linux_process_running(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().chars().next())
        .is_some_and(|state| state != 'Z')
}

#[cfg(not(target_os = "linux"))]
fn linux_process_running(_: u32) -> bool {
    false
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#![cfg(unix)]

use mergen::runner::{RunSpec, Termination, run};
use std::{ffi::OsString, path::PathBuf, time::Duration};
use tokio::sync::watch;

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
async fn output_collision_fails_before_spawn() {
    let (stdout, stderr) = output_paths();
    std::fs::write(&stdout, b"keep").unwrap();
    let result = run(
        RunSpec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                "touch /tmp/mergen-runner-should-not-run".into(),
            ],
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

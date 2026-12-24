use sha2::{Digest, Sha256};
use std::{ffi::OsString, io, path::PathBuf, process::ExitStatus, sync::Arc, time::Duration};
use tokio::{
    fs::{File, OpenOptions},
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::{Mutex, mpsc},
    time::Instant,
};

const TERM_GRACE: Duration = Duration::from_secs(5);

pub struct RunSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
    pub timeout: Duration,
    pub output_limit: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    Exited,
    TimedOut,
    Cancelled,
    OutputLimit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    pub path: PathBuf,
    pub bytes_written: u64,
    pub sha256: String,
    pub truncated: bool,
}

#[derive(Debug)]
pub struct RunOutcome {
    pub termination: Termination,
    pub exit_status: Option<ExitStatus>,
    pub stdout: Artifact,
    pub stderr: Artifact,
}

#[cfg(windows)]
pub async fn run(_: RunSpec, _: tokio::sync::watch::Receiver<bool>) -> io::Result<RunOutcome> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "process groups are not supported on Windows",
    ))
}

#[cfg(windows)]
pub async fn run_with_env(
    _: RunSpec,
    _: &[(OsString, OsString)],
    _: tokio::sync::watch::Receiver<bool>,
) -> io::Result<RunOutcome> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "process groups are not supported on Windows",
    ))
}

#[cfg(unix)]
pub async fn run(
    spec: RunSpec,
    cancel: tokio::sync::watch::Receiver<bool>,
) -> io::Result<RunOutcome> {
    run_with_env(spec, &[], cancel).await
}

#[cfg(unix)]
pub async fn run_with_env(
    spec: RunSpec,
    env: &[(OsString, OsString)],
    mut cancel: tokio::sync::watch::Receiver<bool>,
) -> io::Result<RunOutcome> {
    let stdout_file = create_output(&spec.stdout_path).await?;
    let stderr_file = match create_output(&spec.stderr_path).await {
        Ok(file) => file,
        Err(error) => {
            drop(stdout_file);
            let _ = tokio::fs::remove_file(&spec.stdout_path).await;
            return Err(error);
        }
    };
    if *cancel.borrow() {
        return Ok(RunOutcome {
            termination: Termination::Cancelled,
            exit_status: None,
            stdout: empty_artifact(spec.stdout_path),
            stderr: empty_artifact(spec.stderr_path),
        });
    }

    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    for (key, value) in env {
        command.env(key, value);
    }
    use std::os::unix::process::CommandExt;
    command.as_std_mut().process_group(0);
    #[cfg(target_os = "linux")]
    {
        let parent_pid = unsafe { libc::getpid() };
        // Keep the direct tool process from surviving a SIGKILL of MERGEN.
        unsafe {
            command.as_std_mut().pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    return Err(io::Error::from_raw_os_error(libc::EINTR));
                }
                Ok(())
            });
        }
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = tokio::fs::remove_file(&spec.stdout_path).await;
            let _ = tokio::fs::remove_file(&spec.stderr_path).await;
            return Err(error);
        }
    };
    let pid = child
        .id()
        .ok_or_else(|| io::Error::other("spawned process has no pid"))?
        as libc::pid_t;
    let mut group = ProcessGroupGuard { pid, armed: true };
    let out = child.stdout.take().expect("stdout configured as piped");
    let err = child.stderr.take().expect("stderr configured as piped");

    let (tx, mut rx) = mpsc::unbounded_channel();
    let (limit_tx, mut limit_rx) = tokio::sync::watch::channel(false);
    let capture = Arc::new(CaptureBudget {
        state: Mutex::new(CaptureState::default()),
        limit: spec.output_limit,
        reached: limit_tx,
    });
    let out_task = tokio::spawn(copy_bounded(
        out,
        stdout_file,
        spec.stdout_path.clone(),
        capture.clone(),
        tx.clone(),
        true,
    ));
    let err_task = tokio::spawn(copy_bounded(
        err,
        stderr_file,
        spec.stderr_path.clone(),
        capture,
        tx.clone(),
        false,
    ));
    let wait_tx = tx.clone();
    let wait_task = tokio::spawn(async move {
        let status = child.wait().await;
        let _ = wait_tx.send(Event::Exited(status));
    });
    drop(tx);

    let mut stdout = None;
    let mut stderr = None;
    let mut status = None;
    let mut failure = None;
    let mut termination = Termination::Exited;
    let mut deadline = Instant::now() + spec.timeout;
    let mut stopping = false;
    let mut killed = false;
    let mut cancel_open = true;
    let mut limit_open = true;
    let (mut stdout_done, mut stderr_done, mut status_done) = (false, false, false);
    while !stdout_done || !stderr_done || !status_done {
        tokio::select! {
            event = rx.recv() => match event {
                Some(Event::Stdout(result)) => {
                    stdout_done = true;
                    match result { Ok(artifact) => stdout = Some(artifact), Err(error) => { failure.get_or_insert(error); stop_group(pid); stopping = true; deadline = Instant::now() + TERM_GRACE; } }
                }
                Some(Event::Stderr(result)) => {
                    stderr_done = true;
                    match result { Ok(artifact) => stderr = Some(artifact), Err(error) => { failure.get_or_insert(error); stop_group(pid); stopping = true; deadline = Instant::now() + TERM_GRACE; } }
                }
                Some(Event::Exited(result)) => {
                    status_done = true;
                    match result { Ok(exit_status) => status = Some(exit_status), Err(error) => { failure.get_or_insert(error); stop_group(pid); stopping = true; deadline = Instant::now() + TERM_GRACE; } }
                }
                None => { failure.get_or_insert_with(|| io::Error::other("runner event channel closed")); stop_group(pid); break; },
            },
            _ = tokio::time::sleep_until(deadline), if !stopping => {
                termination = Termination::TimedOut; stop_group(pid); stopping = true; deadline = Instant::now() + TERM_GRACE;
            }
            changed = cancel.changed(), if !stopping && cancel_open => {
                if changed.is_err() {
                    cancel_open = false;
                } else if *cancel.borrow() {
                    termination = Termination::Cancelled; stop_group(pid); stopping = true; deadline = Instant::now() + TERM_GRACE;
                }
            }
            changed = limit_rx.changed(), if !stopping && limit_open => {
                if changed.is_ok() && *limit_rx.borrow() {
                    termination = Termination::OutputLimit; stop_group(pid); stopping = true; deadline = Instant::now() + TERM_GRACE;
                } else {
                    limit_open = false;
                }
            }
            _ = tokio::time::sleep_until(deadline), if stopping && !killed => { kill_group(pid); killed = true; }
        }
    }
    for task in [out_task, err_task, wait_task] {
        if let Err(error) = task.await {
            failure.get_or_insert_with(|| join_error(error));
            stop_group(pid);
        }
    }
    cleanup_group(pid).await;
    group.armed = false;
    if let Some(error) = failure {
        return Err(error);
    }
    let stdout = stdout.expect("successful stdout completion has an artifact");
    let stderr = stderr.expect("successful stderr completion has an artifact");
    if termination == Termination::Exited && (stdout.truncated || stderr.truncated) {
        termination = Termination::OutputLimit;
    }
    Ok(RunOutcome {
        termination,
        exit_status: status,
        stdout,
        stderr,
    })
}

#[cfg(unix)]
enum Event {
    Stdout(io::Result<Artifact>),
    Stderr(io::Result<Artifact>),
    Exited(io::Result<ExitStatus>),
}

#[cfg(unix)]
struct CaptureBudget {
    state: Mutex<CaptureState>,
    limit: u64,
    reached: tokio::sync::watch::Sender<bool>,
}

#[cfg(unix)]
#[derive(Default)]
struct CaptureState {
    used: u64,
    notified: bool,
}

async fn create_output(path: &std::path::Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).await
}

fn empty_artifact(path: PathBuf) -> Artifact {
    Artifact {
        path,
        bytes_written: 0,
        sha256: hex(Sha256::digest([]).as_slice()),
        truncated: false,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(unix)]
async fn copy_bounded<R: AsyncRead + Unpin>(
    mut input: R,
    mut file: File,
    path: PathBuf,
    capture: Arc<CaptureBudget>,
    events: mpsc::UnboundedSender<Event>,
    stdout: bool,
) {
    let mut hash = Sha256::new();
    let mut bytes_written = 0;
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    let result = loop {
        let n = match input.read(&mut buf).await {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => break Err(e),
        };
        let mut state = capture.state.lock().await;
        let take = (capture.limit.saturating_sub(state.used) as usize).min(n);
        if take != n {
            truncated = true;
            if !state.notified {
                capture.reached.send_replace(true);
                state.notified = true;
            }
        }
        if take > 0 {
            if let Err(e) = file.write_all(&buf[..take]).await {
                break Err(e);
            }
            if let Err(e) = file.flush().await {
                break Err(e);
            }
            hash.update(&buf[..take]);
            bytes_written += take as u64;
            state.used += take as u64;
        }
    };
    let result = result.map(|_| Artifact {
        path,
        bytes_written,
        sha256: hex(hash.finalize().as_slice()),
        truncated,
    });
    let result = match result {
        Ok(artifact) => match file.flush().await {
            Ok(()) => file.sync_all().await.map(|_| artifact),
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    let _ = events.send(if stdout {
        Event::Stdout(result)
    } else {
        Event::Stderr(result)
    });
}

#[cfg(unix)]
fn stop_group(pid: libc::pid_t) {
    unsafe {
        libc::kill(-pid, libc::SIGTERM);
    }
}
#[cfg(unix)]
fn kill_group(pid: libc::pid_t) {
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

#[cfg(unix)]
fn group_exists(pid: libc::pid_t) -> bool {
    if unsafe { libc::kill(-pid, 0) } == 0 {
        true
    } else {
        io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
}

#[cfg(unix)]
async fn cleanup_group(pid: libc::pid_t) {
    if !group_exists(pid) {
        return;
    }
    stop_group(pid);
    let deadline = Instant::now() + TERM_GRACE;
    while group_exists(pid) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    if group_exists(pid) {
        kill_group(pid);
    }
}

#[cfg(unix)]
struct ProcessGroupGuard {
    pid: libc::pid_t,
    armed: bool,
}
#[cfg(unix)]
impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if self.armed {
            // shortcut: descendants that leave this process group survive, upgrade when OS-level containment is available.
            kill_group(self.pid);
        }
    }
}

fn join_error(error: tokio::task::JoinError) -> io::Error {
    io::Error::other(error.to_string())
}

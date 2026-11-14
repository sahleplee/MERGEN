use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    io,
    path::PathBuf,
    process::ExitStatus,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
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

#[cfg(unix)]
pub async fn run(
    spec: RunSpec,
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
    use std::os::unix::process::CommandExt;
    command.as_std_mut().process_group(0);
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
    let (limit_tx, mut limit_rx) = mpsc::unbounded_channel();
    let capture = Arc::new(CaptureBudget {
        used: AtomicU64::new(0),
        lock: Mutex::new(()),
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
    let wait_task = tokio::spawn(async move {
        let status = child.wait().await;
        let _ = tx.send(Event::Exited(status));
    });

    let mut stdout = None;
    let mut stderr = None;
    let mut status = None;
    let mut termination = Termination::Exited;
    let mut deadline = Instant::now() + spec.timeout;
    let mut stopping = false;
    let mut killed = false;
    let mut cancel_open = true;
    let mut limit_open = true;
    while stdout.is_none() || stderr.is_none() || status.is_none() {
        tokio::select! {
            event = rx.recv() => match event {
                Some(Event::Stdout(result)) => stdout = Some(result?),
                Some(Event::Stderr(result)) => stderr = Some(result?),
                Some(Event::Exited(result)) => status = Some(result?),
                None => return Err(io::Error::other("runner event channel closed")),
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
            limited = limit_rx.recv(), if !stopping && limit_open => {
                if limited.is_some() {
                    termination = Termination::OutputLimit; stop_group(pid); stopping = true; deadline = Instant::now() + TERM_GRACE;
                } else {
                    limit_open = false;
                }
            }
            _ = tokio::time::sleep_until(deadline), if stopping && !killed => { kill_group(pid); killed = true; }
        }
    }
    out_task.await.map_err(join_error)?;
    err_task.await.map_err(join_error)?;
    wait_task.await.map_err(join_error)?;
    group.armed = false;
    Ok(RunOutcome {
        termination,
        exit_status: status,
        stdout: stdout.unwrap(),
        stderr: stderr.unwrap(),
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
    used: AtomicU64,
    lock: Mutex<()>,
    limit: u64,
    reached: mpsc::UnboundedSender<()>,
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
        let _lock = capture.lock.lock().await;
        let current = capture.used.load(Ordering::Relaxed);
        let take = (capture.limit.saturating_sub(current) as usize).min(n);
        if take != n {
            truncated = true;
            let _ = capture.reached.send(());
        }
        if take > 0 {
            if let Err(e) = file.write_all(&buf[..take]).await {
                break Err(e);
            }
            hash.update(&buf[..take]);
            bytes_written += take as u64;
            capture.used.fetch_add(take as u64, Ordering::Relaxed);
        }
    };
    let result = result.map(|_| Artifact {
        path,
        bytes_written,
        sha256: hex(hash.finalize().as_slice()),
        truncated,
    });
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

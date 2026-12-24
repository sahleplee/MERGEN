use crate::{
    model::{Report, Scan, ScanStatus, TaskStatus},
    report::check_version,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    fmt::Write as _,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read},
    net::Ipv4Addr,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECOVERY_TIMESTAMP_JSON_BYTES: usize = 64;
// "interrupted" adds four bytes and a timestamp replaces at least two bytes.
const RECOVERY_BYTES_PER_RUNNING_RECORD: usize = MAX_RECOVERY_TIMESTAMP_JSON_BYTES + 2;
const RECOVERY_BYTES_PER_PENDING_HASH: usize = 62; // null becomes a quoted 64-digit hash.
const MAX_RECOVERED_EVIDENCE_BYTES: u64 = 8 * 1024 * 1024;

pub struct Store {
    db: Connection,
    directory: File,
    dir_path: PathBuf,
    _writer_lock: File,
}

impl Store {
    pub fn open(directory: &Path) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let directory_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(directory)?;
        let dir = directory_fd.metadata()?;
        if dir.permissions().mode() & 0o077 != 0 {
            return Err("data directory must be a private directory".into());
        }

        let writer_lock = private_file(&directory.join("writer.lock"))?;
        writer_lock.try_lock().map_err(io::Error::from)?;
        let path = directory.join("scans.sqlite3");
        private_file(&path)?;
        let db = Connection::open(&path)?;
        let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => db.execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE scans (id TEXT PRIMARY KEY NOT NULL, snapshot BLOB NOT NULL);
                 PRAGMA user_version = 1;
                 COMMIT;",
            )?,
            1 => {
                db.prepare("SELECT id, snapshot FROM scans LIMIT 0")?;
            }
            _ => return Err(format!("unsupported database schema version {version}").into()),
        }
        Ok(Self {
            db,
            directory: directory_fd,
            dir_path: directory.to_path_buf(),
            _writer_lock: writer_lock,
        })
    }

    pub fn save(&mut self, report: &Report) -> Result<()> {
        let snapshot = encode(report)?;
        let running_records = usize::from(matches!(report.scan.status, ScanStatus::Running))
            + report
                .tasks
                .iter()
                .filter(|task| matches!(task.status, TaskStatus::Running))
                .count();
        let pending_hashes = report
            .evidence
            .iter()
            .filter(|evidence| evidence.sha256.is_none())
            .count();
        let headroom = running_records
            .saturating_mul(RECOVERY_BYTES_PER_RUNNING_RECORD)
            .saturating_add(pending_hashes.saturating_mul(RECOVERY_BYTES_PER_PENDING_HASH));
        if headroom > MAX_SNAPSHOT_BYTES - snapshot.len() {
            return Err("report snapshot exceeds 16 MiB with recovery space reserved".into());
        }
        // A single statement replaces the task and all linked evidence atomically.
        self.db.execute(
            "INSERT INTO scans (id, snapshot) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET snapshot = excluded.snapshot",
            params![report.scan.id, snapshot],
        )?;
        Ok(())
    }

    pub fn load(&self, id: &str) -> Result<Option<Report>> {
        let snapshot: Option<Vec<u8>> = self
            .db
            .query_row("SELECT snapshot FROM scans WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        snapshot.map(|data| decode(&data)).transpose()
    }

    pub fn list(&self) -> Result<Vec<Scan>> {
        let mut statement = self.db.prepare("SELECT snapshot FROM scans ORDER BY id")?;
        let mut rows = statement.query([])?;
        let mut scans = Vec::new();
        while let Some(row) = rows.next()? {
            scans.push(decode(&row.get::<_, Vec<u8>>(0)?)?.scan);
        }
        Ok(scans)
    }

    /// Deletes a single scan snapshot from SQLite and removes its evidence directory safely.
    /// Returns `Ok(true)` if a row was deleted, or `Ok(false)` if no matching scan existed.
    pub fn delete(&mut self, id: &str) -> Result<bool> {
        validate_scan_id(id)?;
        let deleted = self
            .db
            .execute("DELETE FROM scans WHERE id = ?1", params![id])?;
        if deleted > 0 {
            remove_scan_evidence_dir(&self.dir_path, id)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Deletes all scan snapshots and their evidence directories, then compacts SQLite.
    /// Returns the list of deleted scan IDs.
    pub fn delete_all(&mut self) -> Result<Vec<String>> {
        let transaction = self.db.transaction()?;
        let ids: Vec<String> = {
            let mut statement = transaction.prepare("SELECT id FROM scans ORDER BY id")?;
            let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        transaction.execute("DELETE FROM scans", [])?;
        transaction.commit()?;
        for id in &ids {
            if validate_scan_id(id).is_ok() {
                remove_scan_evidence_dir(&self.dir_path, id)?;
            }
        }
        self.db.execute_batch("VACUUM;")?;
        Ok(ids)
    }

    /// Call once at startup while holding the writer lock.
    pub fn recover_interrupted(&mut self, finished_at: &str) -> Result<usize> {
        if finished_at.len() > MAX_RECOVERY_TIMESTAMP_JSON_BYTES
            || serde_json::to_string(finished_at)?.len() > MAX_RECOVERY_TIMESTAMP_JSON_BYTES
        {
            return Err("recovery timestamp exceeds 64 bytes in JSON".into());
        }
        let transaction = self.db.transaction()?;
        let mut recovered = 0;
        {
            let mut statement = transaction.prepare("SELECT snapshot FROM scans ORDER BY id")?;
            let mut rows = statement.query([])?;
            // Collect mutations before updating the table being iterated.
            let mut updates = Vec::new();
            while let Some(row) = rows.next()? {
                let mut report = decode(&row.get::<_, Vec<u8>>(0)?)?;
                let mut changed = false;
                if matches!(report.scan.status, ScanStatus::Running) {
                    report.scan.status = ScanStatus::Interrupted;
                    report.scan.finished_at = Some(finished_at.to_owned());
                    changed = true;
                }
                for task in &mut report.tasks {
                    if matches!(task.status, TaskStatus::Running) {
                        for evidence in &mut report.evidence {
                            if evidence.task_id == task.id && evidence.sha256.is_none() {
                                evidence.truncated = true;
                                evidence.sha256 =
                                    recover_hash(&self.directory, &report.scan.id, &evidence.path);
                            }
                        }
                        task.status = TaskStatus::Interrupted;
                        task.finished_at = Some(finished_at.to_owned());
                        changed = true;
                    }
                }
                if changed {
                    updates.push((encode(&report)?, report.scan.id));
                }
            }
            for (snapshot, id) in updates {
                recovered += transaction.execute(
                    "UPDATE scans SET snapshot = ?1 WHERE id = ?2",
                    params![snapshot, id],
                )?;
            }
        }
        transaction.commit()?;
        Ok(recovered)
    }
}

fn validate_scan_id(id: &str) -> Result<()> {
    if id.is_empty() || id.chars().any(char::is_control) {
        return Err("invalid scan ID".into());
    }
    let mut components = Path::new(id).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) if id != "." && id != ".." => Ok(()),
        _ => Err("invalid scan ID: must be a single normal path segment".into()),
    }
}

fn remove_scan_evidence_dir(base_dir: &Path, id: &str) -> Result<bool> {
    validate_scan_id(id)?;
    let target = base_dir.join(id);
    match fs::symlink_metadata(&target) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Err("refusing to remove symlinked scan evidence path".into());
            }
            if !metadata.is_dir() {
                return Err("scan evidence path is not a directory".into());
            }
            fs::remove_dir_all(&target)?;
            Ok(true)
        }
    }
}

fn recover_hash(directory: &File, scan_id: &str, path: &Path) -> Option<String> {
    let mut components = path.components();
    let (Some(Component::Normal(scan)), Some(Component::Normal(name)), None) =
        (components.next(), components.next(), components.next())
    else {
        return None;
    };
    if scan != scan_id || !recovery_evidence_name(name) {
        return None;
    }
    // Require the stored spelling to match the two components exactly.
    if Path::new(scan).join(name).as_os_str() != path.as_os_str() {
        return None;
    }
    let owner = directory.metadata().ok()?.uid();
    let scan_dir = open_relative(directory, scan, libc::O_DIRECTORY)?;
    let metadata = scan_dir.metadata().ok()?;
    if metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
        return None;
    }
    let file = open_relative(&scan_dir, name, libc::O_NONBLOCK)?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > MAX_RECOVERED_EVIDENCE_BYTES
    {
        return None;
    }
    let mut hash = Sha256::new();
    let mut bounded = file.take(MAX_RECOVERED_EVIDENCE_BYTES + 1);
    let mut buffer = [0; 8192];
    loop {
        let read = bounded.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    if bounded.limit() == 0 {
        return None;
    }
    let mut encoded = String::with_capacity(64);
    for byte in hash.finalize() {
        write!(encoded, "{byte:02x}").expect("formatting into a String cannot fail");
    }
    Some(encoded)
}

fn recovery_evidence_name(name: &std::ffi::OsStr) -> bool {
    if matches!(
        name.as_bytes(),
        b"nmap.stdout"
            | b"nmap.stderr"
            | b"web-dns.json"
            | b"web-dns.stdout"
            | b"web-dns.stderr"
            | b"web-http.stdout"
            | b"web-http.stderr"
    ) {
        return true;
    }
    if let Some((number, artifact)) = name
        .to_str()
        .and_then(|name| name.strip_prefix("web-"))
        .and_then(|name| name.split_once('-'))
    {
        return number
            .parse::<u16>()
            .is_ok_and(|value| value != 0 && value.to_string() == number)
            && matches!(
                artifact,
                "dns.json"
                    | "dns.stdout"
                    | "dns.stderr"
                    | "http.stdout"
                    | "http.stderr"
                    | "ferox.stdout"
                    | "ferox.stderr"
                    | "wordlist.txt"
            );
    }
    let Some((address, tool_stream)) = name.to_str().and_then(|name| name.split_once('-')) else {
        return false;
    };
    if !address
        .parse::<Ipv4Addr>()
        .is_ok_and(|ip| ip.to_string() == address)
    {
        return false;
    }
    if matches!(
        tool_stream,
        "rustscan.stdout" | "rustscan.stderr" | "nmap.stdout" | "nmap.stderr"
    ) {
        return true;
    }
    let Some(batch) = tool_stream.strip_prefix("nmap-").and_then(|name| {
        name.strip_suffix(".stdout")
            .or_else(|| name.strip_suffix(".stderr"))
    }) else {
        return false;
    };
    batch
        .parse::<u8>()
        .is_ok_and(|number| (1..=66).contains(&number) && number.to_string() == batch)
}

fn open_relative(parent: &File, name: &std::ffi::OsStr, flags: libc::c_int) -> Option<File> {
    let name = CString::new(name.as_bytes()).ok()?;
    // SAFETY: The live parent descriptor and NUL-terminated name outlive the call.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | flags,
        )
    };
    // SAFETY: A successful openat returns a new descriptor owned by the caller.
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
}

fn private_file(path: &Path) -> io::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "storage file must be a private regular file",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

fn encode(report: &Report) -> Result<Vec<u8>> {
    check_version(report)?;
    let data = serde_json::to_vec(report)?;
    if data.len() > MAX_SNAPSHOT_BYTES {
        return Err("report snapshot exceeds 16 MiB".into());
    }
    Ok(data)
}

fn decode(data: &[u8]) -> Result<Report> {
    if data.len() > MAX_SNAPSHOT_BYTES {
        return Err("report snapshot exceeds 16 MiB".into());
    }
    let report = serde_json::from_slice(data)?;
    check_version(&report)?;
    Ok(report)
}

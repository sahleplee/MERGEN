use crate::{
    model::{Report, Scan, ScanStatus, TaskStatus},
    report::check_version,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const MAX_RECOVERY_TIMESTAMP_JSON_BYTES: usize = 64;
// "interrupted" adds four bytes and a timestamp replaces at least two bytes.
const RECOVERY_BYTES_PER_RUNNING_RECORD: usize = MAX_RECOVERY_TIMESTAMP_JSON_BYTES + 2;

pub struct Store {
    db: Connection,
    _writer_lock: File,
}

impl Store {
    pub fn open(directory: &Path) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let dir = fs::symlink_metadata(directory)?;
        if !dir.is_dir() || dir.permissions().mode() & 0o077 != 0 {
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
        if running_records
            > (MAX_SNAPSHOT_BYTES - snapshot.len()) / RECOVERY_BYTES_PER_RUNNING_RECORD
        {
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

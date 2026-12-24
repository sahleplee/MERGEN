use crate::{cve::VersionRange, model::Severity};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{
    Deserialize,
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const NVD_FEED_BASE_URL: &str = "https://nvd.nist.gov/feeds/json/cve/2.0";
pub const EPSS_CSV_GZ_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
pub const DEBIAN_TRACKER_URL: &str = "https://security-tracker.debian.org/tracker/data/json";
pub const NVD_MIN_YEAR: u16 = 2002;
pub const LOCAL_DB_FILE: &str = "cve.sqlite3";

const SCHEMA_VERSION: u32 = 2;
const MAX_META_BYTES: u64 = 64 * 1024;
const MAX_NVD_UNCOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB safety cap
const MAX_SUMMARY_CHARS: usize = 240;

#[derive(Clone, Debug, serde::Serialize)]
pub struct DbStats {
    pub path: PathBuf,
    pub exists: bool,
    pub size_bytes: u64,
    pub cve_count: usize,
    pub range_count: usize,
    pub epss_count: usize,
    pub debian_fix_count: usize,
    pub feeds_synced: usize,
    pub last_updated: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DebianFixRow {
    pub release: String,
    pub status: String,
    pub fixed_version: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DbCveRow {
    pub id: String,
    pub vendor: String,
    pub product: String,
    pub severity: Severity,
    pub cvss: Option<f32>,
    pub kev: bool,
    pub summary: String,
    pub reference: Option<String>,
    pub range: VersionRange,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvdMeta {
    pub last_modified: String,
    pub size: u64,
    pub gz_size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestResult {
    pub cves_indexed: usize,
    pub cves_rejected: usize,
    pub ranges_indexed: usize,
    pub sha256: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct PurgeSummary {
    pub removed_files: Vec<PathBuf>,
    pub freed_bytes: u64,
}

pub struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOCAL_DB_FILE)
}

pub fn open_db(data_dir: &Path, create_if_missing: bool) -> Result<Option<Connection>, String> {
    let path = db_path(data_dir);
    if !create_if_missing && !path.exists() {
        return Ok(None);
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    if !path.exists() {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    }
    let conn =
        Connection::open(&path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(|e| format!("cannot configure CVE SQLite database: {e}"))?;

    let version: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|e| format!("cannot read CVE database schema version: {e}"))?;
    match version {
        0 => {
            conn.execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE IF NOT EXISTS feed_state (
                     feed_name TEXT PRIMARY KEY NOT NULL,
                     last_modified TEXT NOT NULL,
                     sha256 TEXT NOT NULL,
                     cve_count INTEGER NOT NULL,
                     updated_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS cves (
                     id TEXT PRIMARY KEY NOT NULL,
                     severity INTEGER NOT NULL,
                     cvss REAL,
                     kev INTEGER NOT NULL DEFAULT 0,
                     summary TEXT NOT NULL,
                     reference TEXT,
                     published TEXT NOT NULL DEFAULT '',
                     last_modified TEXT NOT NULL DEFAULT ''
                 );
                 CREATE TABLE IF NOT EXISTS cpe_ranges (
                     cve_id TEXT NOT NULL,
                     vendor TEXT NOT NULL,
                     product TEXT NOT NULL,
                     exact_ver TEXT,
                     min_incl TEXT,
                     min_excl TEXT,
                     max_incl TEXT,
                     max_excl TEXT,
                     FOREIGN KEY (cve_id) REFERENCES cves(id) ON DELETE CASCADE
                 );
                 CREATE INDEX IF NOT EXISTS idx_cpe_product ON cpe_ranges(product, vendor);
                 CREATE INDEX IF NOT EXISTS idx_cpe_cve_id ON cpe_ranges(cve_id);
                 CREATE TABLE IF NOT EXISTS epss_scores (
                     cve_id TEXT PRIMARY KEY NOT NULL,
                     epss REAL NOT NULL,
                     percentile REAL NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS debian_fixes (
                     cve_id TEXT NOT NULL,
                     package TEXT NOT NULL,
                     release TEXT NOT NULL,
                     status TEXT NOT NULL,
                     fixed_version TEXT,
                     PRIMARY KEY (cve_id, package, release)
                 );
                 CREATE INDEX IF NOT EXISTS idx_debian_cve ON debian_fixes(cve_id, package);
                 PRAGMA user_version = 2;
                 COMMIT;",
            )
            .map_err(|e| format!("cannot initialize CVE database schema: {e}"))?;
        }
        1 => {
            conn.execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE IF NOT EXISTS epss_scores (
                     cve_id TEXT PRIMARY KEY NOT NULL,
                     epss REAL NOT NULL,
                     percentile REAL NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS debian_fixes (
                     cve_id TEXT NOT NULL,
                     package TEXT NOT NULL,
                     release TEXT NOT NULL,
                     status TEXT NOT NULL,
                     fixed_version TEXT,
                     PRIMARY KEY (cve_id, package, release)
                 );
                 CREATE INDEX IF NOT EXISTS idx_debian_cve ON debian_fixes(cve_id, package);
                 PRAGMA user_version = 2;
                 COMMIT;",
            )
            .map_err(|e| format!("cannot migrate CVE database schema v1 -> v2: {e}"))?;
        }
        v if v == SCHEMA_VERSION => {}
        v => {
            return Err(format!(
                "unsupported CVE database schema version {v} (expected {SCHEMA_VERSION})"
            ));
        }
    }
    Ok(Some(conn))
}

pub fn parse_meta(text: &str) -> Result<NvdMeta, String> {
    let mut last_modified = String::new();
    let mut size = 0u64;
    let mut gz_size = 0u64;
    let mut sha256 = String::new();

    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "lastModifiedDate" => last_modified = value.to_owned(),
            "size" => {
                size = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid meta size: {value}"))?;
            }
            "gzSize" => {
                gz_size = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid meta gzSize: {value}"))?;
            }
            "sha256" => sha256 = value.to_ascii_lowercase(),
            _ => {}
        }
    }

    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("NVD meta file is missing a valid 64-hex sha256".into());
    }
    Ok(NvdMeta {
        last_modified,
        size,
        gz_size,
        sha256,
    })
}

pub fn feed_sha256(data_dir: &Path, feed_name: &str) -> Option<String> {
    let conn = open_db(data_dir, false).ok().flatten()?;
    conn.query_row(
        "SELECT sha256 FROM feed_state WHERE feed_name = ?1",
        params![feed_name],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
}

pub fn fetch_meta(feed_name: &str) -> Result<NvdMeta, String> {
    let url = format!("{NVD_FEED_BASE_URL}/{feed_name}.meta");
    let output = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            "3",
            "--max-time",
            "30",
            "--proto",
            "=https",
            &url,
        ])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "failed to fetch metadata for {feed_name}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if output.stdout.len() as u64 > MAX_META_BYTES {
        return Err(format!("metadata for {feed_name} exceeds size limit"));
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| format!("metadata for {feed_name} is not valid UTF-8"))?;
    parse_meta(&text)
}

pub fn download_feed_gz(data_dir: &Path, feed_name: &str) -> Result<TempFileGuard, String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let tmp_path = data_dir.join(format!(".{feed_name}-{}.json.gz.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("cannot create {}: {e}", tmp_path.display()))?;
    let guard = TempFileGuard {
        path: tmp_path.clone(),
    };
    let url = format!("{NVD_FEED_BASE_URL}/{feed_name}.json.gz");
    let output = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            "3",
            "--max-time",
            "180",
            "--proto",
            "=https",
            "-o",
        ])
        .arg(&tmp_path)
        .arg(&url)
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "failed to download {feed_name}.json.gz: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(guard)
}

struct HashingReader<R: Read> {
    inner: R,
    hasher: Sha256,
    bytes_read: u64,
    limit: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_read: 0,
            limit,
        }
    }

    fn finish_hex(mut self) -> Result<String, io::Error> {
        let mut buf = [0u8; 8192];
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                break;
            }
        }
        Ok(self
            .hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NVD feed uncompressed stream exceeds 1 GiB limit",
            ));
        }
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

#[derive(Default)]
struct IngestCounters {
    cves_indexed: usize,
    cves_rejected: usize,
    ranges_indexed: usize,
    saw_vulnerabilities: bool,
}

#[derive(Deserialize)]
struct NvdVulnWrapper {
    cve: NvdCve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCve {
    id: String,
    #[serde(default)]
    published: String,
    #[serde(default)]
    last_modified: String,
    #[serde(default)]
    vuln_status: String,
    #[serde(default)]
    descriptions: Vec<NvdDescription>,
    #[serde(default)]
    metrics: NvdMetrics,
    #[serde(default)]
    configurations: Vec<NvdConfiguration>,
    #[serde(default)]
    references: Vec<NvdReference>,
}

#[derive(Deserialize)]
struct NvdDescription {
    #[serde(default)]
    lang: String,
    #[serde(default)]
    value: String,
}

#[derive(Default, Deserialize)]
struct NvdMetrics {
    #[serde(rename = "cvssMetricV31", default)]
    v31: Vec<NvdCvssMetric>,
    #[serde(rename = "cvssMetricV30", default)]
    v30: Vec<NvdCvssMetric>,
    #[serde(rename = "cvssMetricV40", default)]
    v40: Vec<NvdCvssMetric>,
    #[serde(rename = "cvssMetricV2", default)]
    v2: Vec<NvdCvssMetricV2>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCvssMetric {
    #[serde(rename = "type", default)]
    kind: String,
    cvss_data: NvdCvssData,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCvssData {
    #[serde(default)]
    base_score: Option<f32>,
    #[serde(default)]
    base_severity: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCvssMetricV2 {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    base_severity: Option<String>,
    cvss_data: NvdCvssDataV2,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCvssDataV2 {
    #[serde(default)]
    base_score: Option<f32>,
}

#[derive(Deserialize)]
struct NvdConfiguration {
    #[serde(default)]
    nodes: Vec<NvdNode>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdNode {
    #[serde(default)]
    cpe_match: Vec<NvdCpeMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdCpeMatch {
    #[serde(default)]
    vulnerable: bool,
    #[serde(default)]
    criteria: String,
    #[serde(default)]
    version_start_including: Option<String>,
    #[serde(default)]
    version_start_excluding: Option<String>,
    #[serde(default)]
    version_end_including: Option<String>,
    #[serde(default)]
    version_end_excluding: Option<String>,
}

#[derive(Deserialize)]
struct NvdReference {
    #[serde(default)]
    url: String,
}

struct RootSeed<'a, 'b> {
    tx: &'a Transaction<'b>,
    counters: &'a mut IngestCounters,
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for RootSeed<'a, 'b> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_map(RootVisitor {
            tx: self.tx,
            counters: self.counters,
        })
    }
}

struct RootVisitor<'a, 'b> {
    tx: &'a Transaction<'b>,
    counters: &'a mut IngestCounters,
}

impl<'de, 'a, 'b> Visitor<'de> for RootVisitor<'a, 'b> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an NVD JSON 2.0 feed object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        while let Some(key) = map.next_key::<String>()? {
            if key == "vulnerabilities" {
                self.counters.saw_vulnerabilities = true;
                map.next_value_seed(VulnsSeed {
                    tx: self.tx,
                    counters: self.counters,
                })?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct VulnsSeed<'a, 'b> {
    tx: &'a Transaction<'b>,
    counters: &'a mut IngestCounters,
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for VulnsSeed<'a, 'b> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_seq(VulnsVisitor {
            tx: self.tx,
            counters: self.counters,
        })
    }
}

struct VulnsVisitor<'a, 'b> {
    tx: &'a Transaction<'b>,
    counters: &'a mut IngestCounters,
}

impl<'de, 'a, 'b> Visitor<'de> for VulnsVisitor<'a, 'b> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of NVD vulnerability entries")
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut del_ranges = self
            .tx
            .prepare_cached("DELETE FROM cpe_ranges WHERE cve_id = ?1")
            .map_err(de::Error::custom)?;
        let mut del_cve = self
            .tx
            .prepare_cached("DELETE FROM cves WHERE id = ?1")
            .map_err(de::Error::custom)?;
        let mut upsert_cve = self
            .tx
            .prepare_cached(
                "INSERT INTO cves (id, severity, cvss, kev, summary, reference, published, last_modified)
                 VALUES (?1, ?2, ?3, COALESCE((SELECT kev FROM cves WHERE id = ?1), 0), ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                     severity = excluded.severity,
                     cvss = excluded.cvss,
                     summary = excluded.summary,
                     reference = excluded.reference,
                     published = excluded.published,
                     last_modified = excluded.last_modified",
            )
            .map_err(de::Error::custom)?;
        let mut insert_range = self
            .tx
            .prepare_cached(
                "INSERT INTO cpe_ranges (cve_id, vendor, product, exact_ver, min_incl, min_excl, max_incl, max_excl)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(de::Error::custom)?;

        while let Some(wrapper) = seq.next_element::<NvdVulnWrapper>()? {
            let cve = wrapper.cve;
            let id = cve.id.trim().to_ascii_uppercase();
            if id.is_empty() {
                continue;
            }
            if cve.vuln_status.eq_ignore_ascii_case("rejected") {
                del_ranges
                    .execute(params![&id])
                    .map_err(de::Error::custom)?;
                del_cve.execute(params![&id]).map_err(de::Error::custom)?;
                self.counters.cves_rejected += 1;
                continue;
            }

            let ranges = extract_ranges(&cve.configurations);
            if ranges.is_empty() {
                del_ranges
                    .execute(params![&id])
                    .map_err(de::Error::custom)?;
                del_cve.execute(params![&id]).map_err(de::Error::custom)?;
                continue;
            }

            let (severity, cvss) = extract_cvss(&cve.metrics);
            let summary = extract_summary(&cve.descriptions);
            let reference = cve
                .references
                .into_iter()
                .map(|r| r.url.trim().to_owned())
                .find(|u| !u.is_empty())
                .unwrap_or_else(|| format!("https://nvd.nist.gov/vuln/detail/{id}"));

            upsert_cve
                .execute(params![
                    &id,
                    severity_to_int(severity),
                    cvss,
                    &summary,
                    &reference,
                    cve.published.trim(),
                    cve.last_modified.trim(),
                ])
                .map_err(de::Error::custom)?;
            del_ranges
                .execute(params![&id])
                .map_err(de::Error::custom)?;
            for r in &ranges {
                insert_range
                    .execute(params![
                        &id,
                        &r.0,
                        &r.1,
                        r.2.as_deref(),
                        r.3.as_deref(),
                        r.4.as_deref(),
                        r.5.as_deref(),
                        r.6.as_deref(),
                    ])
                    .map_err(de::Error::custom)?;
            }
            self.counters.cves_indexed += 1;
            self.counters.ranges_indexed += ranges.len();
        }
        Ok(())
    }
}

type ExtractedRange = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn clean_opt(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "*" && s != "-")
}

fn extract_ranges(configurations: &[NvdConfiguration]) -> BTreeSet<ExtractedRange> {
    let mut out = BTreeSet::new();
    for cfg in configurations {
        for node in &cfg.nodes {
            for m in &node.cpe_match {
                if !m.vulnerable {
                    continue;
                }
                let Some((vendor, product, cpe_ver)) = crate::cve::parse_cpe(&m.criteria) else {
                    continue;
                };
                let min_incl = clean_opt(m.version_start_including.clone());
                let min_excl = clean_opt(m.version_start_excluding.clone());
                let max_incl = clean_opt(m.version_end_including.clone());
                let max_excl = clean_opt(m.version_end_excluding.clone());

                if min_incl.is_some()
                    || min_excl.is_some()
                    || max_incl.is_some()
                    || max_excl.is_some()
                {
                    out.insert((
                        vendor, product, None, min_incl, min_excl, max_incl, max_excl,
                    ));
                } else if let Some(exact) = cpe_ver {
                    out.insert((vendor, product, Some(exact), None, None, None, None));
                }
            }
        }
    }
    out
}

fn pick_metric(metrics: &[NvdCvssMetric]) -> Option<(Severity, Option<f32>)> {
    if metrics.is_empty() {
        return None;
    }
    let chosen = metrics
        .iter()
        .find(|m| m.kind.eq_ignore_ascii_case("primary"))
        .unwrap_or(&metrics[0]);
    let sev = parse_severity(chosen.cvss_data.base_severity.as_deref());
    Some((sev, chosen.cvss_data.base_score))
}

fn extract_cvss(metrics: &NvdMetrics) -> (Severity, Option<f32>) {
    if let Some(m) = pick_metric(&metrics.v31) {
        return m;
    }
    if let Some(m) = pick_metric(&metrics.v30) {
        return m;
    }
    if let Some(m) = pick_metric(&metrics.v40) {
        return m;
    }
    if !metrics.v2.is_empty() {
        let chosen = metrics
            .v2
            .iter()
            .find(|m| m.kind.eq_ignore_ascii_case("primary"))
            .unwrap_or(&metrics.v2[0]);
        let sev = parse_severity(chosen.base_severity.as_deref());
        return (sev, chosen.cvss_data.base_score);
    }
    (Severity::Info, None)
}

fn parse_severity(raw: Option<&str>) -> Severity {
    match raw.map(|s| s.trim().to_ascii_uppercase()).as_deref() {
        Some("CRITICAL") => Severity::Critical,
        Some("HIGH") => Severity::High,
        Some("MEDIUM") => Severity::Medium,
        Some("LOW") => Severity::Low,
        _ => Severity::Info,
    }
}

fn severity_to_int(sev: Severity) -> i64 {
    match sev {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

fn int_to_severity(v: i64) -> Severity {
    match v {
        0 => Severity::Critical,
        1 => Severity::High,
        2 => Severity::Medium,
        3 => Severity::Low,
        _ => Severity::Info,
    }
}

fn extract_summary(descriptions: &[NvdDescription]) -> String {
    let raw = descriptions
        .iter()
        .find(|d| d.lang.eq_ignore_ascii_case("en"))
        .or_else(|| descriptions.first())
        .map(|d| d.value.as_str())
        .unwrap_or("");
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let prefix: String = chars.by_ref().take(MAX_SUMMARY_CHARS).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}

fn ingest_nvd_into_tx<R: Read>(
    tx: &Transaction<'_>,
    feed_name: &str,
    last_modified: &str,
    expected_sha256: Option<&str>,
    reader: R,
) -> Result<IngestResult, String> {
    let mut hashing = HashingReader::new(
        BufReader::with_capacity(64 * 1024, reader),
        MAX_NVD_UNCOMPRESSED_BYTES,
    );
    let mut de = serde_json::Deserializer::from_reader(&mut hashing);
    let mut counters = IngestCounters::default();
    RootSeed {
        tx,
        counters: &mut counters,
    }
    .deserialize(&mut de)
    .map_err(|e| format!("invalid NVD JSON 2.0 stream for {feed_name}: {e}"))?;
    if !counters.saw_vulnerabilities {
        return Err(format!(
            "NVD JSON 2.0 stream for {feed_name} is missing 'vulnerabilities' array"
        ));
    }
    drop(de);
    let computed_sha256 = hashing
        .finish_hex()
        .map_err(|e| format!("failed to finalize NVD stream hash for {feed_name}: {e}"))?;
    if let Some(expected) = expected_sha256
        && !computed_sha256.eq_ignore_ascii_case(expected)
    {
        return Err(format!(
            "SHA-256 mismatch for {feed_name}: expected {expected}, got {computed_sha256}"
        ));
    }
    let updated_at = now_rfc3339();
    tx.execute(
        "INSERT INTO feed_state (feed_name, last_modified, sha256, cve_count, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(feed_name) DO UPDATE SET
             last_modified = excluded.last_modified,
             sha256 = excluded.sha256,
             cve_count = excluded.cve_count,
             updated_at = excluded.updated_at",
        params![
            feed_name,
            last_modified,
            &computed_sha256,
            counters.cves_indexed as i64,
            &updated_at,
        ],
    )
    .map_err(|e| format!("failed to update feed_state for {feed_name}: {e}"))?;
    Ok(IngestResult {
        cves_indexed: counters.cves_indexed,
        cves_rejected: counters.cves_rejected,
        ranges_indexed: counters.ranges_indexed,
        sha256: computed_sha256,
    })
}

pub fn ingest_nvd_reader<R: Read>(
    conn: &mut Connection,
    feed_name: &str,
    last_modified: &str,
    expected_sha256: Option<&str>,
    reader: R,
) -> Result<IngestResult, String> {
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start CVE database transaction: {e}"))?;
    let res = ingest_nvd_into_tx(&tx, feed_name, last_modified, expected_sha256, reader)?;
    tx.commit()
        .map_err(|e| format!("cannot commit CVE database transaction: {e}"))?;
    Ok(res)
}

pub fn ingest_nvd_json_file(
    data_dir: &Path,
    feed_name: &str,
    last_modified: &str,
    expected_sha256: Option<&str>,
    path: &Path,
) -> Result<IngestResult, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut conn = open_db(data_dir, true)?.expect("create_if_missing=true");
    ingest_nvd_reader(&mut conn, feed_name, last_modified, expected_sha256, file)
}

pub fn ingest_nvd_gz_file(
    data_dir: &Path,
    feed_name: &str,
    last_modified: &str,
    expected_sha256: Option<&str>,
    gz_path: &Path,
) -> Result<IngestResult, String> {
    let mut conn = open_db(data_dir, true)?.expect("create_if_missing=true");
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start CVE database transaction: {e}"))?;

    let mut child = Command::new("gzip")
        .args(["-dc"])
        .arg(gz_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run gzip: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture gzip stdout".to_owned())?;

    let ingest_res = ingest_nvd_into_tx(&tx, feed_name, last_modified, expected_sha256, stdout);
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for gzip: {e}"))?;

    let res = ingest_res?;
    if !output.status.success() {
        return Err(format!(
            "gzip failed for {}: {}",
            gz_path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    tx.commit()
        .map_err(|e| format!("cannot commit CVE database transaction: {e}"))?;
    Ok(res)
}

pub fn apply_kev_ids(data_dir: &Path, kev_ids: &HashSet<String>) -> Result<usize, String> {
    let Some(mut conn) = open_db(data_dir, false)? else {
        return Ok(0);
    };
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start KEV sync transaction: {e}"))?;
    tx.execute("UPDATE cves SET kev = 0 WHERE kev != 0", [])
        .map_err(|e| format!("cannot reset KEV flags: {e}"))?;
    let mut updated = 0usize;
    {
        let mut stmt = tx
            .prepare_cached("UPDATE cves SET kev = 1 WHERE id = ?1")
            .map_err(|e| format!("cannot prepare KEV update statement: {e}"))?;
        for id in kev_ids {
            let normalized = id.trim().to_ascii_uppercase();
            if let Ok(changed) = stmt.execute(params![&normalized]) {
                updated += changed;
            }
        }
    }
    tx.commit()
        .map_err(|e| format!("cannot commit KEV sync transaction: {e}"))?;
    Ok(updated)
}

pub fn query_by_product(data_dir: &Path, product_candidates: &[String]) -> Vec<DbCveRow> {
    if product_candidates.is_empty() {
        return Vec::new();
    }
    let Some(conn) = open_db(data_dir, false).ok().flatten() else {
        return Vec::new();
    };
    let placeholders = (1..=product_candidates.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT c.id, r.vendor, r.product, c.severity, c.cvss, c.kev, c.summary, c.reference,
                r.exact_ver, r.min_incl, r.min_excl, r.max_incl, r.max_excl
         FROM cpe_ranges r
         JOIN cves c ON c.id = r.cve_id
         WHERE r.product IN ({placeholders})"
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let params_vec: Vec<&dyn rusqlite::ToSql> = product_candidates
        .iter()
        .map(|s| s as &dyn rusqlite::ToSql)
        .collect();
    let Ok(rows) = stmt.query_map(params_vec.as_slice(), |row| {
        let cvss: Option<f64> = row.get(4)?;
        let kev: i64 = row.get(5)?;
        Ok(DbCveRow {
            id: row.get(0)?,
            vendor: row.get(1)?,
            product: row.get(2)?,
            severity: int_to_severity(row.get(3)?),
            cvss: cvss.map(|v| v as f32),
            kev: kev != 0,
            summary: row.get(6)?,
            reference: row.get(7)?,
            range: VersionRange {
                exact: row.get(8)?,
                min_incl: row.get(9)?,
                min_excl: row.get(10)?,
                max_excl: row.get(12)?,
                max_incl: row.get(11)?,
            },
        })
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

pub fn query_by_cve_id(data_dir: &Path, cve_id: &str) -> Option<DbCveRow> {
    let conn = open_db(data_dir, false).ok().flatten()?;
    let upper = cve_id.trim().to_ascii_uppercase();
    conn.query_row(
        "SELECT c.id,
                COALESCE((SELECT r.vendor FROM cpe_ranges r WHERE r.cve_id = c.id LIMIT 1), ''),
                COALESCE((SELECT r.product FROM cpe_ranges r WHERE r.cve_id = c.id LIMIT 1), ''),
                c.severity, c.cvss, c.kev, c.summary, c.reference
         FROM cves c
         WHERE c.id = ?1",
        params![upper],
        |row| {
            let cvss: Option<f64> = row.get(4)?;
            let kev: i64 = row.get(5)?;
            Ok(DbCveRow {
                id: row.get(0)?,
                vendor: row.get(1)?,
                product: row.get(2)?,
                severity: int_to_severity(row.get(3)?),
                cvss: cvss.map(|v| v as f32),
                kev: kev != 0,
                summary: row.get(6)?,
                reference: row.get(7)?,
                range: VersionRange {
                    exact: None,
                    min_incl: None,
                    min_excl: None,
                    max_excl: None,
                    max_incl: None,
                },
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

pub fn count_overlap_ids(data_dir: &Path, ids: &[String]) -> usize {
    if ids.is_empty() {
        return 0;
    }
    let Some(conn) = open_db(data_dir, false).ok().flatten() else {
        return 0;
    };
    let mut overlap = 0usize;
    let Ok(mut stmt) = conn.prepare_cached("SELECT 1 FROM cves WHERE id = ?1") else {
        return 0;
    };
    for id in ids {
        let upper = id.trim().to_ascii_uppercase();
        if matches!(stmt.exists(params![upper]), Ok(true)) {
            overlap += 1;
        }
    }
    overlap
}

pub fn stats(data_dir: &Path) -> DbStats {
    let path = db_path(data_dir);
    if !path.exists() {
        return DbStats {
            path,
            exists: false,
            size_bytes: 0,
            cve_count: 0,
            range_count: 0,
            epss_count: 0,
            debian_fix_count: 0,
            feeds_synced: 0,
            last_updated: None,
        };
    }
    let mut size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    for suffix in ["-wal", "-shm"] {
        let aux = data_dir.join(format!("{LOCAL_DB_FILE}{suffix}"));
        size_bytes = size_bytes.saturating_add(fs::metadata(&aux).map(|m| m.len()).unwrap_or(0));
    }
    let Some(conn) = open_db(data_dir, false).ok().flatten() else {
        return DbStats {
            path,
            exists: true,
            size_bytes,
            cve_count: 0,
            range_count: 0,
            epss_count: 0,
            debian_fix_count: 0,
            feeds_synced: 0,
            last_updated: None,
        };
    };
    let cve_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM cves", [], |r| r.get(0))
        .unwrap_or(0);
    let range_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM cpe_ranges", [], |r| r.get(0))
        .unwrap_or(0);
    let epss_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM epss_scores", [], |r| r.get(0))
        .unwrap_or(0);
    let debian_fix_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM debian_fixes", [], |r| r.get(0))
        .unwrap_or(0);
    let feeds_synced: i64 = conn
        .query_row("SELECT COUNT(*) FROM feed_state", [], |r| r.get(0))
        .unwrap_or(0);
    let last_updated: Option<String> = conn
        .query_row("SELECT MAX(updated_at) FROM feed_state", [], |r| r.get(0))
        .optional()
        .ok()
        .flatten()
        .flatten();
    DbStats {
        path,
        exists: true,
        size_bytes,
        cve_count: cve_count.max(0) as usize,
        range_count: range_count.max(0) as usize,
        epss_count: epss_count.max(0) as usize,
        debian_fix_count: debian_fix_count.max(0) as usize,
        feeds_synced: feeds_synced.max(0) as usize,
        last_updated,
    }
}

pub fn download_epss_gz(data_dir: &Path) -> Result<TempFileGuard, String> {
    download_to_temp(data_dir, "epss-current.csv.gz", EPSS_CSV_GZ_URL, 120)
}

pub fn download_debian_tracker(data_dir: &Path) -> Result<TempFileGuard, String> {
    download_to_temp(data_dir, "debian-tracker.json", DEBIAN_TRACKER_URL, 180)
}

fn download_to_temp(
    data_dir: &Path,
    label: &str,
    url: &str,
    max_time_secs: u32,
) -> Result<TempFileGuard, String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let tmp_path = data_dir.join(format!(".{label}-{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("cannot create {}: {e}", tmp_path.display()))?;
    let guard = TempFileGuard {
        path: tmp_path.clone(),
    };
    let output = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            "5",
            "--max-time",
            &max_time_secs.to_string(),
            "--proto",
            "=https",
            "-o",
        ])
        .arg(&tmp_path)
        .arg(url)
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "failed to download {label}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(guard)
}

fn ingest_epss_into_tx<R: Read>(
    tx: &Transaction<'_>,
    reader: R,
) -> Result<(usize, String), String> {
    use std::io::BufRead;
    let hashing = HashingReader::new(reader, MAX_NVD_UNCOMPRESSED_BYTES);
    let mut buf = BufReader::with_capacity(64 * 1024, hashing);
    tx.execute("DELETE FROM epss_scores", [])
        .map_err(|e| format!("cannot clear epss_scores: {e}"))?;
    let mut count = 0usize;
    let mut line = String::new();
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile) VALUES (?1, ?2, ?3)",
            )
            .map_err(|e| format!("cannot prepare epss insert: {e}"))?;
        loop {
            line.clear();
            let n = buf
                .read_line(&mut line)
                .map_err(|e| format!("failed reading EPSS CSV stream: {e}"))?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("cve,") {
                continue;
            }
            let mut parts = trimmed.split(',');
            let (Some(id), Some(epss_s), Some(pct_s)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let upper = id.trim().to_ascii_uppercase();
            if !upper.starts_with("CVE-") {
                continue;
            }
            let (Ok(epss), Ok(pct)) = (epss_s.trim().parse::<f64>(), pct_s.trim().parse::<f64>())
            else {
                continue;
            };
            stmt.execute(params![upper, epss, pct])
                .map_err(|e| format!("cannot insert EPSS score: {e}"))?;
            count += 1;
        }
    }
    let sha256 = buf
        .into_inner()
        .finish_hex()
        .map_err(|e| format!("failed hashing EPSS stream: {e}"))?;
    let updated_at = now_rfc3339();
    tx.execute(
        "INSERT INTO feed_state (feed_name, last_modified, sha256, cve_count, updated_at)
         VALUES ('epss-current', ?1, ?2, ?3, ?1)
         ON CONFLICT(feed_name) DO UPDATE SET
             last_modified = excluded.last_modified,
             sha256 = excluded.sha256,
             cve_count = excluded.cve_count,
             updated_at = excluded.updated_at",
        params![&updated_at, &sha256, count as i64],
    )
    .map_err(|e| format!("cannot update EPSS feed_state: {e}"))?;
    Ok((count, sha256))
}

pub fn ingest_epss_csv_file(data_dir: &Path, path: &Path) -> Result<(usize, String), String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut conn = open_db(data_dir, true)?.expect("create_if_missing=true");
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start EPSS transaction: {e}"))?;
    let res = ingest_epss_into_tx(&tx, file)?;
    tx.commit()
        .map_err(|e| format!("cannot commit EPSS transaction: {e}"))?;
    Ok(res)
}

pub fn ingest_epss_gz_file(data_dir: &Path, gz_path: &Path) -> Result<(usize, String), String> {
    let mut conn = open_db(data_dir, true)?.expect("create_if_missing=true");
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start EPSS transaction: {e}"))?;
    let mut child = Command::new("gzip")
        .args(["-dc"])
        .arg(gz_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run gzip: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture gzip stdout".to_owned())?;
    let res = ingest_epss_into_tx(&tx, stdout);
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for gzip: {e}"))?;
    let ok = res?;
    if !output.status.success() {
        return Err(format!(
            "gzip failed for {}: {}",
            gz_path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    tx.commit()
        .map_err(|e| format!("cannot commit EPSS transaction: {e}"))?;
    Ok(ok)
}

pub fn load_epss_map(
    data_dir: &Path,
    cve_ids: &[String],
) -> std::collections::HashMap<String, (f32, f32)> {
    let mut out = std::collections::HashMap::new();
    if cve_ids.is_empty() {
        return out;
    }
    let Some(conn) = open_db(data_dir, false).ok().flatten() else {
        return out;
    };
    let Ok(mut stmt) =
        conn.prepare_cached("SELECT epss, percentile FROM epss_scores WHERE cve_id = ?1")
    else {
        return out;
    };
    for id in cve_ids {
        let upper = id.trim().to_ascii_uppercase();
        if let Ok(Some((epss, pct))) = stmt
            .query_row(params![&upper], |r| {
                Ok((r.get::<_, f64>(0)?, r.get::<_, f64>(1)?))
            })
            .optional()
        {
            out.insert(upper, (epss as f32, pct as f32));
        }
    }
    out
}

#[derive(Deserialize)]
struct DebianCveRecord {
    #[serde(default)]
    releases: std::collections::HashMap<String, DebianReleaseRecord>,
}

#[derive(Deserialize)]
struct DebianReleaseRecord {
    #[serde(default)]
    status: String,
    #[serde(default)]
    fixed_version: Option<String>,
}

struct DebianRootSeed<'a, 'b> {
    tx: &'a Transaction<'b>,
    count: &'a mut usize,
}

impl<'de, 'a, 'b> DeserializeSeed<'de> for DebianRootSeed<'a, 'b> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_map(DebianRootVisitor {
            tx: self.tx,
            count: self.count,
        })
    }
}

struct DebianRootVisitor<'a, 'b> {
    tx: &'a Transaction<'b>,
    count: &'a mut usize,
}

impl<'de, 'a, 'b> Visitor<'de> for DebianRootVisitor<'a, 'b> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Debian Security Tracker JSON object keyed by source package")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut stmt = self
            .tx
            .prepare_cached(
                "INSERT OR REPLACE INTO debian_fixes (cve_id, package, release, status, fixed_version)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(de::Error::custom)?;
        while let Some((pkg, cves)) =
            map.next_entry::<String, std::collections::HashMap<String, DebianCveRecord>>()?
        {
            let pkg_lower = pkg.trim().to_ascii_lowercase();
            for (cve_id, rec) in cves {
                let id_upper = cve_id.trim().to_ascii_uppercase();
                if !id_upper.starts_with("CVE-") {
                    continue;
                }
                for (release, rel_rec) in rec.releases {
                    let rel_lower = release.trim().to_ascii_lowercase();
                    let status_lower = rel_rec.status.trim().to_ascii_lowercase();
                    let fixed = rel_rec
                        .fixed_version
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    stmt.execute(params![
                        &id_upper,
                        &pkg_lower,
                        &rel_lower,
                        &status_lower,
                        fixed
                    ])
                    .map_err(de::Error::custom)?;
                    *self.count += 1;
                }
            }
        }
        Ok(())
    }
}

fn ingest_debian_into_tx<R: Read>(
    tx: &Transaction<'_>,
    reader: R,
) -> Result<(usize, String), String> {
    tx.execute("DELETE FROM debian_fixes", [])
        .map_err(|e| format!("cannot clear debian_fixes: {e}"))?;
    let mut hashing = HashingReader::new(
        BufReader::with_capacity(64 * 1024, reader),
        MAX_NVD_UNCOMPRESSED_BYTES,
    );
    let mut de = serde_json::Deserializer::from_reader(&mut hashing);
    let mut count = 0usize;
    DebianRootSeed {
        tx,
        count: &mut count,
    }
    .deserialize(&mut de)
    .map_err(|e| format!("invalid Debian Security Tracker JSON: {e}"))?;
    drop(de);
    let sha256 = hashing
        .finish_hex()
        .map_err(|e| format!("failed hashing Debian tracker stream: {e}"))?;
    let updated_at = now_rfc3339();
    tx.execute(
        "INSERT INTO feed_state (feed_name, last_modified, sha256, cve_count, updated_at)
         VALUES ('debian-tracker', ?1, ?2, ?3, ?1)
         ON CONFLICT(feed_name) DO UPDATE SET
             last_modified = excluded.last_modified,
             sha256 = excluded.sha256,
             cve_count = excluded.cve_count,
             updated_at = excluded.updated_at",
        params![&updated_at, &sha256, count as i64],
    )
    .map_err(|e| format!("cannot update Debian tracker feed_state: {e}"))?;
    Ok((count, sha256))
}

pub fn ingest_debian_tracker_file(data_dir: &Path, path: &Path) -> Result<(usize, String), String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut conn = open_db(data_dir, true)?.expect("create_if_missing=true");
    let tx = conn
        .transaction()
        .map_err(|e| format!("cannot start Debian tracker transaction: {e}"))?;
    let res = ingest_debian_into_tx(&tx, file)?;
    tx.commit()
        .map_err(|e| format!("cannot commit Debian tracker transaction: {e}"))?;
    Ok(res)
}

pub fn query_debian_fixes(data_dir: &Path, cve_id: &str, packages: &[String]) -> Vec<DebianFixRow> {
    if packages.is_empty() {
        return Vec::new();
    }
    let Some(conn) = open_db(data_dir, false).ok().flatten() else {
        return Vec::new();
    };
    let placeholders = (2..=packages.len() + 1)
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT release, status, fixed_version
         FROM debian_fixes
         WHERE cve_id = ?1 AND package IN ({placeholders})"
    );
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return Vec::new();
    };
    let upper = cve_id.trim().to_ascii_uppercase();
    let mut args: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(packages.len() + 1);
    args.push(&upper);
    for p in packages {
        args.push(p);
    }
    let Ok(rows) = stmt.query_map(args.as_slice(), |row| {
        Ok(DebianFixRow {
            release: row.get(0)?,
            status: row.get(1)?,
            fixed_version: row.get(2)?,
        })
    }) else {
        return Vec::new();
    };
    rows.filter_map(Result::ok).collect()
}

pub fn purge(data_dir: &Path) -> Result<PurgeSummary, String> {
    let candidates = [
        LOCAL_DB_FILE,
        "cve.sqlite3-wal",
        "cve.sqlite3-shm",
        "cve-kev.json",
        "cve-catalog.json",
    ];
    let mut removed_files = Vec::new();
    let mut freed_bytes = 0u64;
    for name in candidates {
        let path = data_dir.join(name);
        if let Ok(meta) = fs::metadata(&path) {
            let len = meta.len();
            fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            freed_bytes = freed_bytes.saturating_add(len);
            removed_files.push(path);
        }
    }
    Ok(PurgeSummary {
        removed_files,
        freed_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sample_nvd_json() -> &'static str {
        r#"{
  "format": "NVD_CVE",
  "version": "2.0",
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2026-0001",
        "published": "2026-01-10T00:00:00.000",
        "lastModified": "2026-01-11T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [
          {"lang": "es", "value": "Ignorar"},
          {"lang": "en", "value": "OpenSSH   test\nvulnerability"}
        ],
        "metrics": {
          "cvssMetricV31": [
            {
              "type": "Secondary",
              "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}
            },
            {
              "type": "Primary",
              "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}
            }
          ]
        },
        "configurations": [
          {
            "nodes": [
              {
                "cpeMatch": [
                  {
                    "vulnerable": true,
                    "criteria": "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"
                  },
                  {
                    "vulnerable": true,
                    "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                    "versionStartExcluding": "1.20.0",
                    "versionEndExcluding": "1.25.3"
                  },
                  {
                    "vulnerable": true,
                    "criteria": "cpe:2.3:a:unbounded:pkg:*:*:*:*:*:*:*:*"
                  },
                  {
                    "vulnerable": false,
                    "criteria": "cpe:2.3:o:linux:linux_kernel:6.1:*:*:*:*:*:*:*"
                  }
                ]
              }
            ]
          }
        ],
        "references": [{"url": "https://example.invalid/cve-2026-0001"}]
      }
    },
    {
      "cve": {
        "id": "CVE-2026-0002",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "Legacy V2 entry"}],
        "metrics": {
          "cvssMetricV2": [
            {
              "type": "Primary",
              "baseSeverity": "HIGH",
              "cvssData": {"baseScore": 7.5}
            }
          ]
        },
        "configurations": [
          {
            "nodes": [
              {
                "cpeMatch": [
                  {
                    "vulnerable": true,
                    "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                    "versionStartIncluding": "2.4.0",
                    "versionEndIncluding": "2.4.58"
                  }
                ]
              }
            ]
          }
        ]
      }
    },
    {
      "cve": {
        "id": "CVE-2026-0003",
        "vulnStatus": "Rejected",
        "descriptions": [{"lang": "en", "value": "Rejected"}]
      }
    },
    {
      "cve": {
        "id": "CVE-2026-0004",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "No bounds"}],
        "configurations": [
          {
            "nodes": [
              {
                "cpeMatch": [
                  {"vulnerable": true, "criteria": "cpe:2.3:a:foo:bar:*:*:*:*:*:*:*:*"}
                ]
              }
            ]
          }
        ]
      }
    }
  ]
}
"#
    }

    #[test]
    fn parses_nvd_meta() {
        let meta = parse_meta(
            "lastModifiedDate:2026-12-24T12:00:07-05:00\r\n\
size:61325679\r\n\
zipSize:4848980\r\n\
gzSize:4848836\r\n\
sha256:F21E897D0A736F93AF4BE63727D68889E1847722FCF6C3253792D5E7B24FCC88\r\n",
        )
        .unwrap();
        assert_eq!(meta.last_modified, "2026-12-24T12:00:07-05:00");
        assert_eq!(meta.size, 61_325_679);
        assert_eq!(meta.gz_size, 4_848_836);
        assert_eq!(
            meta.sha256,
            "f21e897d0a736f93af4be63727d68889e1847722fcf6c3253792d5e7b24fcc88"
        );
        assert!(parse_meta("size:10\n").is_err());
    }

    #[test]
    fn streams_nvd_json_handles_ranges_cvss_rejected_and_sha_check() {
        let tmp = tempfile::tempdir().unwrap();
        let data = sample_nvd_json();
        let expected_sha: String = Sha256::digest(data.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        // Wrong SHA-256 must roll back transaction.
        let mut conn = open_db(tmp.path(), true).unwrap().unwrap();
        let bad = ingest_nvd_reader(
            &mut conn,
            "nvdcve-2.0-test",
            "2026-01-11T00:00:00",
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            data.as_bytes(),
        );
        assert!(bad.is_err());
        assert_eq!(stats(tmp.path()).cve_count, 0);

        // Matching SHA-256 commits cleanly.
        let ok = ingest_nvd_reader(
            &mut conn,
            "nvdcve-2.0-test",
            "2026-01-11T00:00:00",
            Some(&expected_sha.to_ascii_uppercase()),
            data.as_bytes(),
        )
        .unwrap();
        assert_eq!(ok.cves_indexed, 2);
        assert_eq!(ok.cves_rejected, 1);
        assert_eq!(ok.ranges_indexed, 3);
        assert_eq!(
            feed_sha256(tmp.path(), "nvdcve-2.0-test"),
            Some(expected_sha)
        );

        // Verify CVE-2026-0001 details.
        let row = query_by_cve_id(tmp.path(), "cve-2026-0001").unwrap();
        assert_eq!(row.severity, Severity::Critical);
        assert_eq!(row.cvss, Some(9.8));
        assert_eq!(row.summary, "OpenSSH test vulnerability");
        assert_eq!(
            row.reference.as_deref(),
            Some("https://example.invalid/cve-2026-0001")
        );

        let ssh_rows = query_by_product(tmp.path(), &["openssh".into()]);
        assert_eq!(ssh_rows.len(), 1);
        assert_eq!(ssh_rows[0].range.exact.as_deref(), Some("8.2p1"));

        let nginx_rows = query_by_product(tmp.path(), &["nginx".into()]);
        assert_eq!(nginx_rows.len(), 1);
        assert_eq!(nginx_rows[0].range.min_excl.as_deref(), Some("1.20.0"));
        assert_eq!(nginx_rows[0].range.max_excl.as_deref(), Some("1.25.3"));

        // Verify V2 metric extraction.
        let apache = query_by_cve_id(tmp.path(), "CVE-2026-0002").unwrap();
        assert_eq!(apache.severity, Severity::High);
        assert_eq!(apache.cvss, Some(7.5));

        // Rejected and unbounded CVEs must not be indexed.
        assert!(query_by_cve_id(tmp.path(), "CVE-2026-0003").is_none());
        assert!(query_by_cve_id(tmp.path(), "CVE-2026-0004").is_none());

        // KEV sync updates matching row.
        let mut kevs = HashSet::new();
        kevs.insert("CVE-2026-0001".into());
        assert_eq!(apply_kev_ids(tmp.path(), &kevs).unwrap(), 1);
        assert!(query_by_cve_id(tmp.path(), "CVE-2026-0001").unwrap().kev);

        // Re-ingesting as rejected removes previously indexed CVE.
        let reject_json =
            r#"{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","vulnStatus":"Rejected"}}]}"#;
        let rej = ingest_nvd_reader(
            &mut conn,
            "nvdcve-2.0-modified",
            "now",
            None,
            reject_json.as_bytes(),
        )
        .unwrap();
        assert_eq!(rej.cves_rejected, 1);
        assert!(query_by_cve_id(tmp.path(), "CVE-2026-0001").is_none());

        // Purge deletes DB + KEV overlay files.
        let mut f = File::create(tmp.path().join("cve-kev.json")).unwrap();
        f.write_all(b"{}").unwrap();
        let purged = purge(tmp.path()).unwrap();
        assert!(!db_path(tmp.path()).exists());
        assert!(!purged.removed_files.is_empty());
        assert!(purged.freed_bytes > 0);
    }
}

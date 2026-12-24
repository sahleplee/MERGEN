use crate::{
    cve_db::{self, PurgeSummary},
    model::{Finding, FindingStatus, Observation, ServiceMethod, Severity},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};
use time::OffsetDateTime;

pub const BUNDLED_CATALOG_JSON: &str = include_str!("../config/cve-catalog.json");
pub const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const MAX_IMPORT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FINDINGS_PER_TARGET: usize = 50;
const LOCAL_CATALOG_FILE: &str = "cve-catalog.json";
const LOCAL_KEV_FILE: &str = "cve-kev.json";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Catalog {
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub source_note: String,
    pub entries: Vec<CatalogEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CatalogEntry {
    pub id: String,
    pub vendor: String,
    pub product: String,
    pub severity: Severity,
    #[serde(default)]
    pub cvss: Option<f32>,
    #[serde(default)]
    pub kev: bool,
    pub ranges: Vec<VersionRange>,
    pub summary_tr: String,
    pub summary_en: String,
    #[serde(default)]
    pub reference: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct VersionRange {
    #[serde(default)]
    pub exact: Option<String>,
    #[serde(default)]
    pub min_incl: Option<String>,
    #[serde(default)]
    pub min_excl: Option<String>,
    #[serde(default)]
    pub max_excl: Option<String>,
    #[serde(default)]
    pub max_incl: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KevFeed {
    vulnerabilities: Vec<KevVulnerability>,
}

#[derive(Debug, Deserialize)]
struct KevVulnerability {
    #[serde(rename = "cveID")]
    cve_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct CatalogStatus {
    pub bundled_entries: usize,
    pub bundled_updated_at: String,
    pub local_catalog_path: PathBuf,
    pub local_catalog_entries: usize,
    pub kev_path: PathBuf,
    pub kev_entries: usize,
    pub nvd_db_path: PathBuf,
    pub nvd_db_exists: bool,
    pub nvd_db_size_bytes: u64,
    pub nvd_cve_count: usize,
    pub nvd_range_count: usize,
    pub nvd_feeds_synced: usize,
    pub nvd_last_updated: Option<String>,
    pub epss_count: usize,
    pub debian_fix_count: usize,
    pub effective_entries: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource {
    All,
    Nvd,
    Kev,
    Epss,
    Debian,
}

#[derive(Clone, Debug)]
pub struct UpdateOptions {
    pub source: UpdateSource,
    pub since_year: Option<u16>,
    pub full: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdatePlan {
    pub source: UpdateSource,
    pub start_year: Option<u16>,
    pub end_year: Option<u16>,
    pub nvd_feeds: Vec<String>,
    pub include_kev: bool,
    pub include_epss: bool,
    pub include_debian: bool,
    pub db_path: PathBuf,
    pub kev_path: PathBuf,
    pub base_url: String,
    pub kev_url: String,
    pub epss_url: String,
    pub debian_url: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FeedUpdateResult {
    pub feed_name: String,
    pub status: String,
    pub cves_indexed: usize,
    pub cves_rejected: usize,
    pub ranges_indexed: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateSummary {
    pub feeds: Vec<FeedUpdateResult>,
    pub kev_entries: Option<usize>,
    pub kev_matched_in_db: usize,
    pub epss_entries: Option<usize>,
    pub debian_fix_entries: Option<usize>,
    pub db_cve_count: usize,
    pub db_range_count: usize,
    pub db_size_bytes: u64,
    pub db_path: PathBuf,
}

#[derive(Clone, Debug, Serialize)]
pub struct ImportSummary {
    pub kind: String,
    pub destination: PathBuf,
    pub entries: usize,
    pub sha256: String,
}

pub fn load_catalog(data_dir: Option<&Path>) -> Catalog {
    let mut catalog: Catalog =
        serde_json::from_str(BUNDLED_CATALOG_JSON).expect("bundled CVE catalog must be valid JSON");
    if let Some(dir) = data_dir {
        let local_path = dir.join(LOCAL_CATALOG_FILE);
        if let Ok(bytes) = read_bounded(&local_path)
            && let Ok(extra) = serde_json::from_slice::<Catalog>(&bytes)
        {
            for entry in extra.entries {
                if let Some(existing) = catalog.entries.iter_mut().find(|e| e.id == entry.id) {
                    *existing = entry;
                } else {
                    catalog.entries.push(entry);
                }
            }
        }
        let kev_path = dir.join(LOCAL_KEV_FILE);
        if let Ok(bytes) = read_bounded(&kev_path)
            && let Ok(feed) = serde_json::from_slice::<KevFeed>(&bytes)
        {
            let kev_ids: HashSet<String> = feed
                .vulnerabilities
                .into_iter()
                .map(|v| v.cve_id.to_ascii_uppercase())
                .collect();
            for entry in &mut catalog.entries {
                if kev_ids.contains(&entry.id.to_ascii_uppercase()) {
                    entry.kev = true;
                }
            }
        }
    }
    catalog
}

/// Parses CPE 2.2 (`cpe:/a:vendor:product:version`) and CPE 2.3 (`cpe:2.3:a:vendor:product:version:update:...`).
/// For CPE 2.3, a concrete `update` field (e.g. `p1` with version `8.2`) is joined as `8.2p1`.
pub fn parse_cpe(cpe: &str) -> Option<(String, String, Option<String>)> {
    let trimmed = cpe.trim();
    let (is_v23, parts): (bool, Vec<&str>) = if let Some(rest) = trimmed.strip_prefix("cpe:2.3:") {
        (true, rest.split(':').collect())
    } else {
        let rest = trimmed.strip_prefix("cpe:/")?;
        (false, rest.split(':').collect())
    };
    if parts.len() < 3 {
        return None;
    }
    let vendor = parts[1].trim().to_ascii_lowercase();
    let product = parts[2].trim().to_ascii_lowercase();
    if vendor.is_empty() || product.is_empty() || vendor == "*" || product == "*" {
        return None;
    }
    let base_ver = parts
        .get(3)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty() && *v != "*" && *v != "-");
    let version = if is_v23 {
        let update = parts
            .get(4)
            .map(|u| u.trim())
            .filter(|u| !u.is_empty() && *u != "*" && *u != "-");
        match (base_ver, update) {
            (Some(v), Some(u)) => Some(format!("{v}{u}")),
            (Some(v), None) => Some(v.to_owned()),
            (None, _) => None,
        }
    } else {
        base_ver.map(str::to_owned)
    };
    Some((vendor, product, version))
}

fn product_query_candidates(product: &str) -> Vec<String> {
    let p = product.trim().to_ascii_lowercase();
    let mut out = vec![p.clone()];
    match p.as_str() {
        "http_server" | "httpd" | "apache" => {
            for alias in ["http_server", "httpd", "apache"] {
                if alias != p {
                    out.push(alias.to_owned());
                }
            }
        }
        "mysql" | "mariadb" => {
            let other = if p == "mysql" { "mariadb" } else { "mysql" };
            out.push(other.to_owned());
        }
        "dropbear_ssh" | "dropbear" => {
            let other = if p == "dropbear_ssh" {
                "dropbear"
            } else {
                "dropbear_ssh"
            };
            out.push(other.to_owned());
        }
        _ => {}
    }
    out
}

fn product_matches(entry_vendor: &str, entry_product: &str, vendor: &str, product: &str) -> bool {
    let ev = entry_vendor.to_ascii_lowercase();
    let ep = entry_product.to_ascii_lowercase();
    let v = vendor.to_ascii_lowercase();
    let p = product.to_ascii_lowercase();
    if ep == p
        && (ev == v
            || v.is_empty()
            || (ep == "nginx" && matches!(v.as_str(), "f5" | "nginx" | "igor_sysoev")))
    {
        return true;
    }
    // Common alias for nginx/apache/mariadb in older Nmap CPEs.
    matches!(
        (ep.as_str(), p.as_str()),
        ("http_server", "httpd" | "apache") | ("mysql", "mariadb") | ("dropbear_ssh", "dropbear")
    )
}

pub fn normalize_product_alias(product: &str) -> Option<(&'static str, &'static str)> {
    let lower = product.trim().to_ascii_lowercase();
    if lower.contains("openssh") {
        Some(("openbsd", "openssh"))
    } else if lower.contains("apache httpd") || lower == "apache" || lower == "httpd" {
        Some(("apache", "http_server"))
    } else if lower.contains("tomcat") {
        Some(("apache", "tomcat"))
    } else if lower.contains("nginx") {
        Some(("f5", "nginx"))
    } else if lower.contains("vsftpd") {
        Some(("vsftpd_project", "vsftpd"))
    } else if lower.contains("proftpd") {
        Some(("proftpd", "proftpd"))
    } else if lower.contains("exim") {
        Some(("exim", "exim"))
    } else if lower.contains("samba") {
        Some(("samba", "samba"))
    } else if lower.contains("openssl") {
        Some(("openssl", "openssl"))
    } else if lower.contains("redis") {
        Some(("redis", "redis"))
    } else if lower.contains("postgresql") || lower == "postgres" {
        Some(("postgresql", "postgresql"))
    } else if lower.contains("mysql") || lower.contains("mariadb") {
        Some(("oracle", "mysql"))
    } else if lower.contains("jenkins") {
        Some(("jenkins", "jenkins"))
    } else if lower == "php" || lower.starts_with("php ") || lower.starts_with("php/") {
        Some(("php", "php"))
    } else if lower.contains("dropbear") {
        Some(("dropbear_ssh_project", "dropbear_ssh"))
    } else if lower.contains("lighttpd") {
        Some(("lighttpd", "lighttpd"))
    } else if lower.contains("mosquitto") {
        Some(("eclipse", "mosquitto"))
    } else if lower.contains("memcached") {
        Some(("memcached", "memcached"))
    } else if lower.contains("postfix") {
        Some(("postfix", "postfix"))
    } else if lower.contains("dovecot") {
        Some(("dovecot", "dovecot"))
    } else {
        None
    }
}

pub fn has_backport_marker(version: Option<&str>, extrainfo: Option<&str>) -> bool {
    let markers = [
        "ubuntu", "debian", "deb", "kali", "el7", "el8", "el9", "el10", "rhel", "centos", "alma",
        "rocky", "fedora", "suse", "raspbian",
    ];
    for text in [version, extrainfo].into_iter().flatten() {
        let lower = text.to_ascii_lowercase();
        if markers.iter().any(|m| lower.contains(m)) {
            return true;
        }
    }
    false
}

/// Strips distro packaging suffixes so `8.2p1 Ubuntu-4ubuntu0.5` parses as `8.2p1`.
fn clean_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    let head = trimmed.split_whitespace().next().unwrap_or(trimmed);
    let head = head.split('+').next().unwrap_or(head);
    let head = head.split('~').next().unwrap_or(head);
    head.split('-').next().unwrap_or(head)
}

#[derive(Debug, PartialEq, Eq)]
struct VerToken {
    num: u64,
    suffix: String,
}

fn tokenize_version(raw: &str) -> Vec<VerToken> {
    let cleaned = clean_version(raw);
    let mut tokens = Vec::new();
    for part in cleaned.split('.') {
        let digit_end = part
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(part.len());
        let num = part[..digit_end].parse::<u64>().unwrap_or(0);
        let suffix = part[digit_end..].to_ascii_lowercase();
        tokens.push(VerToken { num, suffix });
    }
    tokens
}

pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let ta = tokenize_version(a);
    let tb = tokenize_version(b);
    let len = ta.len().max(tb.len());
    for i in 0..len {
        let default = VerToken {
            num: 0,
            suffix: String::new(),
        };
        let va = ta.get(i).unwrap_or(&default);
        let vb = tb.get(i).unwrap_or(&default);
        match va.num.cmp(&vb.num) {
            Ordering::Equal => {}
            ord => return ord,
        }
        if va.suffix != vb.suffix {
            // Handle OpenSSH `p1` / `p2` numerically if both start with `p` + digits.
            if let (Some(pa), Some(pb)) = (va.suffix.strip_prefix('p'), vb.suffix.strip_prefix('p'))
                && let (Ok(na), Ok(nb)) = (pa.parse::<u64>(), pb.parse::<u64>())
            {
                return na.cmp(&nb);
            }
            return va.suffix.cmp(&vb.suffix);
        }
    }
    Ordering::Equal
}

fn range_matches(range: &VersionRange, version: &str) -> bool {
    if let Some(exact) = range.exact.as_deref() {
        return compare_versions(version, exact) == Ordering::Equal;
    }
    if let Some(min_incl) = range.min_incl.as_deref()
        && compare_versions(version, min_incl) == Ordering::Less
    {
        return false;
    }
    if let Some(min_excl) = range.min_excl.as_deref()
        && compare_versions(version, min_excl) != Ordering::Greater
    {
        return false;
    }
    if let Some(max_excl) = range.max_excl.as_deref()
        && compare_versions(version, max_excl) != Ordering::Less
    {
        return false;
    }
    if let Some(max_incl) = range.max_incl.as_deref()
        && compare_versions(version, max_incl) == Ordering::Greater
    {
        return false;
    }
    range.min_incl.is_some()
        || range.min_excl.is_some()
        || range.max_excl.is_some()
        || range.max_incl.is_some()
}

struct MatchContext<'a> {
    target: &'a str,
    service_label: &'a str,
    matched_cpe: Option<String>,
    status: FindingStatus,
    backport_possible: bool,
    evidence_ids: Vec<String>,
}

fn match_entry(
    catalog: &Catalog,
    vendor: &str,
    product: &str,
    version: &str,
    ctx: &MatchContext<'_>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for entry in &catalog.entries {
        if !product_matches(&entry.vendor, &entry.product, vendor, product) {
            continue;
        }
        if entry.ranges.iter().any(|r| range_matches(r, version)) {
            out.push(Finding {
                id: entry.id.clone(),
                target: ctx.target.to_owned(),
                service: ctx.service_label.to_owned(),
                matched_cpe: ctx.matched_cpe.clone(),
                severity: entry.severity,
                cvss: entry.cvss,
                epss: None,
                epss_percentile: None,
                kev: entry.kev,
                status: ctx.status,
                backport_possible: ctx.backport_possible,
                backport_note: None,
                summary_tr: entry.summary_tr.clone(),
                summary_en: entry.summary_en.clone(),
                reference: entry.reference.clone(),
                source_evidence_ids: ctx.evidence_ids.clone(),
            });
        }
    }
    out
}

fn match_sqlite(
    data_dir: Option<&Path>,
    vendor: &str,
    product: &str,
    version: &str,
    ctx: &MatchContext<'_>,
) -> Vec<Finding> {
    let Some(dir) = data_dir else {
        return Vec::new();
    };
    let candidates = product_query_candidates(product);
    let rows = cve_db::query_by_product(dir, &candidates);
    let mut out = Vec::new();
    for row in rows {
        if !product_matches(&row.vendor, &row.product, vendor, product) {
            continue;
        }
        if range_matches(&row.range, version) {
            out.push(Finding {
                id: row.id,
                target: ctx.target.to_owned(),
                service: ctx.service_label.to_owned(),
                matched_cpe: ctx.matched_cpe.clone(),
                severity: row.severity,
                cvss: row.cvss,
                epss: None,
                epss_percentile: None,
                kev: row.kev,
                status: ctx.status,
                backport_possible: ctx.backport_possible,
                backport_note: None,
                summary_tr: row.summary.clone(),
                summary_en: row.summary,
                reference: row.reference,
                source_evidence_ids: ctx.evidence_ids.clone(),
            });
        }
    }
    out
}

/// Matches ONLY `probed` Nmap service observations against the offline catalog and optional local SQLite NVD DB.
/// Table guesses (`ServiceMethod::Table`) never generate CVE candidates.
pub fn match_observations(observations: &[Observation], data_dir: Option<&Path>) -> Vec<Finding> {
    let catalog = load_catalog(data_dir);
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut findings = Vec::new();

    for obs in observations {
        let Observation::Service {
            address,
            port,
            name,
            method,
            product,
            version,
            extrainfo,
            cpes,
            evidence_id,
            ..
        } = obs
        else {
            continue;
        };
        if !matches!(method, ServiceMethod::Probed) {
            continue;
        }
        let target = format!("{address}:{port}");
        let service_label = match (product.as_deref(), version.as_deref()) {
            (Some(p), Some(v)) => format!("{p} {v}"),
            (Some(p), None) => p.to_owned(),
            (None, Some(v)) => format!("{name} {v}"),
            (None, None) => name.clone(),
        };
        let backport = has_backport_marker(version.as_deref(), extrainfo.as_deref());
        let mut matched_any_cpe = false;

        for cpe in cpes {
            if let Some((vendor, prod, cpe_ver)) = parse_cpe(cpe) {
                let effective_ver = cpe_ver.as_deref().or(version.as_deref());
                if let Some(ver) = effective_ver {
                    matched_any_cpe = true;
                    let ctx = MatchContext {
                        target: &target,
                        service_label: &service_label,
                        matched_cpe: Some(cpe.clone()),
                        status: FindingStatus::NeedsVerification,
                        backport_possible: backport,
                        evidence_ids: vec![evidence_id.clone()],
                    };
                    for mut f in match_entry(&catalog, &vendor, &prod, ver, &ctx) {
                        if seen.insert((f.target.clone(), f.id.clone())) {
                            refine_debian_backport(
                                &mut f,
                                data_dir,
                                &prod,
                                version.as_deref(),
                                extrainfo.as_deref(),
                            );
                            findings.push(f);
                        }
                    }
                    for mut f in match_sqlite(data_dir, &vendor, &prod, ver, &ctx) {
                        if seen.insert((f.target.clone(), f.id.clone())) {
                            refine_debian_backport(
                                &mut f,
                                data_dir,
                                &prod,
                                version.as_deref(),
                                extrainfo.as_deref(),
                            );
                            findings.push(f);
                        }
                    }
                }
            }
        }

        if !matched_any_cpe
            && let Some(prod_raw) = product.as_deref()
            && let Some(ver) = version.as_deref()
            && let Some((vendor, prod)) = normalize_product_alias(prod_raw)
        {
            let ctx = MatchContext {
                target: &target,
                service_label: &service_label,
                matched_cpe: None,
                status: FindingStatus::Potential,
                backport_possible: backport,
                evidence_ids: vec![evidence_id.clone()],
            };
            for mut f in match_entry(&catalog, vendor, prod, ver, &ctx) {
                if seen.insert((f.target.clone(), f.id.clone())) {
                    refine_debian_backport(
                        &mut f,
                        data_dir,
                        prod,
                        version.as_deref(),
                        extrainfo.as_deref(),
                    );
                    findings.push(f);
                }
            }
            for mut f in match_sqlite(data_dir, vendor, prod, ver, &ctx) {
                if seen.insert((f.target.clone(), f.id.clone())) {
                    refine_debian_backport(
                        &mut f,
                        data_dir,
                        prod,
                        version.as_deref(),
                        extrainfo.as_deref(),
                    );
                    findings.push(f);
                }
            }
        }
    }

    enrich_epss(&mut findings, data_dir);
    sort_findings(&mut findings);

    let mut per_target: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    findings.retain(|f| {
        let count = per_target.entry(f.target.clone()).or_insert(0);
        if *count >= MAX_FINDINGS_PER_TARGET {
            false
        } else {
            *count += 1;
            true
        }
    });

    findings
}

pub fn lookup(query: &str, version: Option<&str>, data_dir: Option<&Path>) -> Vec<Finding> {
    lookup_limited(query, version, data_dir, None)
}

pub fn lookup_limited(
    query: &str,
    version: Option<&str>,
    data_dir: Option<&Path>,
    limit: Option<usize>,
) -> Vec<Finding> {
    let catalog = load_catalog(data_dir);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut findings = Vec::new();
    let trimmed = query.trim();

    if trimmed.to_ascii_uppercase().starts_with("CVE-") {
        let target_id = trimmed.to_ascii_uppercase();
        if let Some(entry) = catalog
            .entries
            .into_iter()
            .find(|e| e.id.eq_ignore_ascii_case(&target_id))
        {
            seen.insert(entry.id.clone());
            findings.push(Finding {
                id: entry.id,
                target: "lookup".into(),
                service: format!("{} {}", entry.vendor, entry.product),
                matched_cpe: None,
                severity: entry.severity,
                cvss: entry.cvss,
                epss: None,
                epss_percentile: None,
                kev: entry.kev,
                status: FindingStatus::NeedsVerification,
                backport_possible: false,
                backport_note: None,
                summary_tr: entry.summary_tr,
                summary_en: entry.summary_en,
                reference: entry.reference,
                source_evidence_ids: vec![],
            });
        } else if let Some(dir) = data_dir
            && let Some(row) = cve_db::query_by_cve_id(dir, &target_id)
        {
            findings.push(Finding {
                id: row.id,
                target: "lookup".into(),
                service: if row.product.is_empty() {
                    "nvd".into()
                } else {
                    format!("{} {}", row.vendor, row.product)
                },
                matched_cpe: None,
                severity: row.severity,
                cvss: row.cvss,
                epss: None,
                epss_percentile: None,
                kev: row.kev,
                status: FindingStatus::NeedsVerification,
                backport_possible: false,
                backport_note: None,
                summary_tr: row.summary.clone(),
                summary_en: row.summary,
                reference: row.reference,
                source_evidence_ids: vec![],
            });
        }
        enrich_epss(&mut findings, data_dir);
        return findings;
    }

    let (vendor, product, cpe_ver, matched_cpe, status) =
        if let Some((v, p, ver)) = parse_cpe(trimmed) {
            (
                v,
                p,
                ver,
                Some(trimmed.to_owned()),
                FindingStatus::NeedsVerification,
            )
        } else if let Some((v, p)) = normalize_product_alias(trimmed) {
            (
                v.to_owned(),
                p.to_owned(),
                None,
                None,
                FindingStatus::Potential,
            )
        } else {
            (
                String::new(),
                trimmed.to_ascii_lowercase(),
                None,
                None,
                FindingStatus::Potential,
            )
        };
    let effective_ver = version.or(cpe_ver.as_deref());
    let backport = has_backport_marker(effective_ver, None);

    for entry in &catalog.entries {
        if !product_matches(&entry.vendor, &entry.product, &vendor, &product) {
            continue;
        }
        let matches = match effective_ver {
            Some(ver) => entry.ranges.iter().any(|r| range_matches(r, ver)),
            None => true,
        };
        if matches && seen.insert(entry.id.clone()) {
            findings.push(Finding {
                id: entry.id.clone(),
                target: "lookup".into(),
                service: match effective_ver {
                    Some(v) => format!("{trimmed} {v}"),
                    None => trimmed.to_owned(),
                },
                matched_cpe: matched_cpe.clone(),
                severity: entry.severity,
                cvss: entry.cvss,
                epss: None,
                epss_percentile: None,
                kev: entry.kev,
                status,
                backport_possible: backport,
                backport_note: None,
                summary_tr: entry.summary_tr.clone(),
                summary_en: entry.summary_en.clone(),
                reference: entry.reference.clone(),
                source_evidence_ids: vec![],
            });
        }
    }

    if let Some(dir) = data_dir {
        let candidates = product_query_candidates(&product);
        for row in cve_db::query_by_product(dir, &candidates) {
            if !product_matches(&row.vendor, &row.product, &vendor, &product) {
                continue;
            }
            let matches = match effective_ver {
                Some(ver) => range_matches(&row.range, ver),
                None => true,
            };
            if matches && seen.insert(row.id.clone()) {
                findings.push(Finding {
                    id: row.id,
                    target: "lookup".into(),
                    service: match effective_ver {
                        Some(v) => format!("{trimmed} {v}"),
                        None => trimmed.to_owned(),
                    },
                    matched_cpe: matched_cpe.clone(),
                    severity: row.severity,
                    cvss: row.cvss,
                    epss: None,
                    epss_percentile: None,
                    kev: row.kev,
                    status,
                    backport_possible: backport,
                    backport_note: None,
                    summary_tr: row.summary.clone(),
                    summary_en: row.summary,
                    reference: row.reference,
                    source_evidence_ids: vec![],
                });
            }
        }
    }

    enrich_epss(&mut findings, data_dir);
    sort_findings(&mut findings);
    if let Some(max) = limit
        && max > 0
        && findings.len() > max
    {
        findings.truncate(max);
    }
    findings
}

fn enrich_epss(findings: &mut [Finding], data_dir: Option<&Path>) {
    let Some(dir) = data_dir else {
        return;
    };
    if findings.is_empty() {
        return;
    }
    let ids: Vec<String> = findings.iter().map(|f| f.id.clone()).collect();
    let map = cve_db::load_epss_map(dir, &ids);
    for f in findings {
        if let Some(&(epss, pct)) = map.get(&f.id.to_ascii_uppercase()) {
            f.epss = Some(epss);
            f.epss_percentile = Some(pct);
        }
    }
}

fn debian_source_packages(product: &str) -> Vec<String> {
    let p = product.trim().to_ascii_lowercase();
    let mut out = vec![p.clone()];
    let alias = match p.as_str() {
        "http_server" | "httpd" | "apache" => Some("apache2"),
        "exim" => Some("exim4"),
        "proftpd" => Some("proftpd-dfsg"),
        "dropbear_ssh" => Some("dropbear"),
        "bind" => Some("bind9"),
        _ => None,
    };
    if let Some(a) = alias {
        out.push(a.to_owned());
    }
    out
}

fn extract_debian_context(
    version: Option<&str>,
    extrainfo: Option<&str>,
) -> Option<(Option<String>, String)> {
    let combined = format!("{} {}", version.unwrap_or(""), extrainfo.unwrap_or(""));
    let lower = combined.to_ascii_lowercase();
    let release = if lower.contains("deb10") || lower.contains("buster") {
        Some("buster".to_owned())
    } else if lower.contains("deb11") || lower.contains("bullseye") {
        Some("bullseye".to_owned())
    } else if lower.contains("deb12") || lower.contains("bookworm") {
        Some("bookworm".to_owned())
    } else if lower.contains("deb13") || lower.contains("trixie") {
        Some("trixie".to_owned())
    } else if lower.contains("deb14") || lower.contains("forky") {
        Some("forky".to_owned())
    } else if lower.contains("debian") {
        None
    } else {
        return None;
    };

    let up = version.unwrap_or("").trim();
    if up.is_empty() {
        return None;
    }
    let pkg_ver = if up.contains('-') {
        up.to_owned()
    } else {
        let extra = extrainfo?;
        let rev = extra.split_whitespace().find_map(|tok| {
            tok.strip_prefix("Debian-")
                .or_else(|| tok.strip_prefix("debian-"))
        })?;
        format!("{up}-{rev}")
    };
    Some((release, pkg_ver))
}

fn cmp_debian_rev(a: &str, b: &str) -> Ordering {
    let (mut ia, mut ib) = (a.as_bytes(), b.as_bytes());
    let char_weight = |c: u8| -> i32 {
        match c {
            b'~' => -1,
            b'+' | b'.' | b'-' | b'_' => 256,
            _ => c as i32,
        }
    };
    while !ia.is_empty() || !ib.is_empty() {
        // Non-digit run
        while !ia.is_empty() && !ia[0].is_ascii_digit() || !ib.is_empty() && !ib[0].is_ascii_digit()
        {
            let ca = ia.first().copied().map(char_weight).unwrap_or(0);
            let cb = ib.first().copied().map(char_weight).unwrap_or(0);
            match ca.cmp(&cb) {
                Ordering::Equal => {
                    if !ia.is_empty() {
                        ia = &ia[1..];
                    }
                    if !ib.is_empty() {
                        ib = &ib[1..];
                    }
                }
                ord => return ord,
            }
            if !ia.is_empty() && ia[0].is_ascii_digit() && !ib.is_empty() && ib[0].is_ascii_digit()
            {
                break;
            }
        }
        // Digit run
        let da = ia
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(ia.len());
        let db = ib
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(ib.len());
        let na: u64 = std::str::from_utf8(&ia[..da])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let nb: u64 = std::str::from_utf8(&ib[..db])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        match na.cmp(&nb) {
            Ordering::Equal => {
                ia = &ia[da..];
                ib = &ib[db..];
            }
            ord => return ord,
        }
    }
    Ordering::Equal
}

pub fn compare_debian_versions(a: &str, b: &str) -> Ordering {
    fn strip_epoch(v: &str) -> (Option<u64>, &str) {
        if let Some((ep, rest)) = v.split_once(':')
            && let Ok(n) = ep.parse::<u64>()
        {
            (Some(n), rest)
        } else {
            (None, v)
        }
    }
    let (ea, va) = strip_epoch(a.trim());
    let (eb, vb) = strip_epoch(b.trim());
    // Split upstream and Debian revision on the last '-'.
    let (ua, ra) = va.rsplit_once('-').unwrap_or((va, ""));
    let (ub, rb) = vb.rsplit_once('-').unwrap_or((vb, ""));
    // Nmap banners omit Debian epochs (e.g. OpenSSH `1:8.4p1-5+deb11u2` appears as `8.4p1 Debian-5+deb11u2`).
    // Compare epochs only when both strings carry one explicitly.
    if let (Some(na), Some(nb)) = (ea, eb) {
        match na.cmp(&nb) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    match compare_versions(ua, ub) {
        Ordering::Equal => cmp_debian_rev(ra, rb),
        ord => ord,
    }
}

fn refine_debian_backport(
    finding: &mut Finding,
    data_dir: Option<&Path>,
    product: &str,
    version: Option<&str>,
    extrainfo: Option<&str>,
) {
    let Some(dir) = data_dir else {
        return;
    };
    let Some((release_opt, pkg_ver)) = extract_debian_context(version, extrainfo) else {
        return;
    };
    let pkgs = debian_source_packages(product);
    let fixes = cve_db::query_debian_fixes(dir, &finding.id, &pkgs);
    if fixes.is_empty() {
        return;
    }
    let chosen = if let Some(rel) = release_opt.as_deref() {
        fixes.iter().find(|r| r.release == rel)
    } else {
        ["bookworm", "trixie", "bullseye"]
            .iter()
            .find_map(|rel| fixes.iter().find(|r| r.release == *rel))
    };
    let Some(fix) = chosen else {
        return;
    };
    if fix.status == "resolved" {
        if fix.fixed_version.as_deref() == Some("0") {
            finding.status = FindingStatus::NotAffected;
            finding.backport_note = Some(format!(
                "Debian {}: etkilenmiyor (not affected)",
                fix.release
            ));
        } else if let Some(fixed) = fix.fixed_version.as_deref() {
            if compare_debian_versions(&pkg_ver, fixed) != Ordering::Less {
                finding.status = FindingStatus::NotAffected;
                finding.backport_note = Some(format!("Debian {}: {fixed} ile yamalı", fix.release));
            } else {
                finding.backport_note = Some(format!(
                    "Debian {}: {fixed} sürümünde yamalandı (gözlemlenen {pkg_ver} daha eski)",
                    fix.release
                ));
            }
        }
    } else if fix.status == "open" {
        finding.backport_note = Some(format!("Debian {}: henüz yama yok (open)", fix.release));
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        let a_na = a.status == FindingStatus::NotAffected;
        let b_na = b.status == FindingStatus::NotAffected;
        a_na.cmp(&b_na)
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| b.kev.cmp(&a.kev))
            .then_with(|| {
                b.epss
                    .unwrap_or(0.0)
                    .partial_cmp(&a.epss.unwrap_or(0.0))
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| {
                b.cvss
                    .unwrap_or(0.0)
                    .partial_cmp(&a.cvss.unwrap_or(0.0))
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.id.cmp(&b.id))
    });
}

pub fn status(data_dir: &Path) -> CatalogStatus {
    let bundled: Catalog =
        serde_json::from_str(BUNDLED_CATALOG_JSON).expect("bundled catalog valid");
    let local_catalog_path = data_dir.join(LOCAL_CATALOG_FILE);
    let local_catalog_entries = read_bounded(&local_catalog_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Catalog>(&b).ok())
        .map_or(0, |c| c.entries.len());
    let kev_path = data_dir.join(LOCAL_KEV_FILE);
    let kev_entries = read_bounded(&kev_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<KevFeed>(&b).ok())
        .map_or(0, |f| f.vulnerabilities.len());
    let effective = load_catalog(Some(data_dir));
    let db = cve_db::stats(data_dir);
    let overlap = if db.exists && db.cve_count > 0 {
        let ids: Vec<String> = effective.entries.iter().map(|e| e.id.clone()).collect();
        cve_db::count_overlap_ids(data_dir, &ids)
    } else {
        0
    };
    let effective_entries = effective
        .entries
        .len()
        .saturating_add(db.cve_count)
        .saturating_sub(overlap);
    CatalogStatus {
        bundled_entries: bundled.entries.len(),
        bundled_updated_at: bundled.updated_at,
        local_catalog_path,
        local_catalog_entries,
        kev_path,
        kev_entries,
        nvd_db_path: db.path,
        nvd_db_exists: db.exists,
        nvd_db_size_bytes: db.size_bytes,
        nvd_cve_count: db.cve_count,
        nvd_range_count: db.range_count,
        nvd_feeds_synced: db.feeds_synced,
        nvd_last_updated: db.last_updated,
        epss_count: db.epss_count,
        debian_fix_count: db.debian_fix_count,
        effective_entries,
    }
}

fn read_local_kev_ids(data_dir: &Path) -> Option<HashSet<String>> {
    let bytes = read_bounded(&data_dir.join(LOCAL_KEV_FILE)).ok()?;
    let feed = serde_json::from_slice::<KevFeed>(&bytes).ok()?;
    Some(
        feed.vulnerabilities
            .into_iter()
            .map(|v| v.cve_id.to_ascii_uppercase())
            .collect(),
    )
}

fn is_gzip_file(path: &Path) -> bool {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
    {
        return true;
    }
    let mut magic = [0u8; 2];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && magic == [0x1f, 0x8b]
}

fn is_csv_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    name.ends_with(".csv") || name.ends_with(".csv.gz")
}

pub fn import_file(src: &Path, data_dir: &Path) -> Result<ImportSummary, String> {
    if is_gzip_file(src) {
        if is_csv_file(src) {
            let (entries, sha256) = cve_db::ingest_epss_gz_file(data_dir, src)?;
            return Ok(ImportSummary {
                kind: "epss".into(),
                destination: cve_db::db_path(data_dir),
                entries,
                sha256,
            });
        }
        let res = cve_db::ingest_nvd_gz_file(data_dir, "imported", "local", None, src)?;
        if let Some(kev_ids) = read_local_kev_ids(data_dir) {
            let _ = cve_db::apply_kev_ids(data_dir, &kev_ids);
        }
        return Ok(ImportSummary {
            kind: "nvd_json_2_0".into(),
            destination: cve_db::db_path(data_dir),
            entries: res.cves_indexed,
            sha256: res.sha256,
        });
    }

    if is_csv_file(src) {
        let (entries, sha256) = cve_db::ingest_epss_csv_file(data_dir, src)?;
        return Ok(ImportSummary {
            kind: "epss".into(),
            destination: cve_db::db_path(data_dir),
            entries,
            sha256,
        });
    }

    let len = fs::metadata(src)
        .map_err(|e| format!("cannot stat {}: {e}", src.display()))?
        .len();
    if len <= MAX_IMPORT_BYTES {
        let bytes = read_bounded(src)?;
        if let Ok(catalog) = serde_json::from_slice::<Catalog>(&bytes) {
            let dest = write_private_file(data_dir, LOCAL_CATALOG_FILE, &bytes)?;
            return Ok(ImportSummary {
                kind: "catalog".into(),
                destination: dest,
                entries: catalog.entries.len(),
                sha256: sha256_hex(&bytes),
            });
        }
        if let Ok(kev) = serde_json::from_slice::<KevFeed>(&bytes) {
            let kev_ids: HashSet<String> = kev
                .vulnerabilities
                .iter()
                .map(|v| v.cve_id.to_ascii_uppercase())
                .collect();
            let dest = write_private_file(data_dir, LOCAL_KEV_FILE, &bytes)?;
            let _ = cve_db::apply_kev_ids(data_dir, &kev_ids);
            return Ok(ImportSummary {
                kind: "cisa_kev".into(),
                destination: dest,
                entries: kev.vulnerabilities.len(),
                sha256: sha256_hex(&bytes),
            });
        }
    }

    match cve_db::ingest_nvd_json_file(data_dir, "imported", "local", None, src) {
        Ok(res) => {
            if let Some(kev_ids) = read_local_kev_ids(data_dir) {
                let _ = cve_db::apply_kev_ids(data_dir, &kev_ids);
            }
            Ok(ImportSummary {
                kind: "nvd_json_2_0".into(),
                destination: cve_db::db_path(data_dir),
                entries: res.cves_indexed,
                sha256: res.sha256,
            })
        }
        Err(nvd_err) => {
            let (entries, sha256) = cve_db::ingest_debian_tracker_file(data_dir, src)
                .map_err(|deb_err| format!("{nvd_err}; not Debian tracker either: {deb_err}"))?;
            Ok(ImportSummary {
                kind: "debian_tracker".into(),
                destination: cve_db::db_path(data_dir),
                entries,
                sha256,
            })
        }
    }
}

pub fn update_kev(data_dir: &Path) -> Result<ImportSummary, String> {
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
            CISA_KEV_URL,
        ])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "failed to download CISA KEV feed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if output.stdout.len() as u64 > MAX_IMPORT_BYTES {
        return Err("downloaded CISA KEV feed exceeds 16 MiB limit".into());
    }
    let feed: KevFeed = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("downloaded file is not valid CISA KEV JSON: {e}"))?;
    let kev_ids: HashSet<String> = feed
        .vulnerabilities
        .iter()
        .map(|v| v.cve_id.to_ascii_uppercase())
        .collect();
    let dest = write_private_file(data_dir, LOCAL_KEV_FILE, &output.stdout)?;
    let _ = cve_db::apply_kev_ids(data_dir, &kev_ids);
    Ok(ImportSummary {
        kind: "cisa_kev".into(),
        destination: dest,
        entries: feed.vulnerabilities.len(),
        sha256: sha256_hex(&output.stdout),
    })
}

fn current_utc_year() -> u16 {
    OffsetDateTime::now_utc()
        .year()
        .max(cve_db::NVD_MIN_YEAR as i32) as u16
}

fn default_since_year(current_year: u16) -> u16 {
    current_year.saturating_sub(4).max(cve_db::NVD_MIN_YEAR)
}

pub fn plan_update(data_dir: &Path, options: &UpdateOptions) -> Result<UpdatePlan, String> {
    let current = current_utc_year();
    let include_nvd = matches!(options.source, UpdateSource::All | UpdateSource::Nvd);
    let include_kev = matches!(options.source, UpdateSource::All | UpdateSource::Kev);
    let include_epss = matches!(options.source, UpdateSource::All | UpdateSource::Epss);
    let include_debian = matches!(options.source, UpdateSource::All | UpdateSource::Debian);

    let (start_year, end_year, nvd_feeds) = if include_nvd {
        let start = if options.full {
            cve_db::NVD_MIN_YEAR
        } else {
            options
                .since_year
                .unwrap_or_else(|| default_since_year(current))
        };
        if start < cve_db::NVD_MIN_YEAR || start > current {
            return Err(format!(
                "invalid --since year {start}; expected {}..={current}",
                cve_db::NVD_MIN_YEAR
            ));
        }
        let mut feeds: Vec<String> = (start..=current)
            .map(|y| format!("nvdcve-2.0-{y}"))
            .collect();
        feeds.push("nvdcve-2.0-modified".into());
        feeds.push("nvdcve-2.0-recent".into());
        (Some(start), Some(current), feeds)
    } else {
        (None, None, Vec::new())
    };

    Ok(UpdatePlan {
        source: options.source,
        start_year,
        end_year,
        nvd_feeds,
        include_kev,
        include_epss,
        include_debian,
        db_path: cve_db::db_path(data_dir),
        kev_path: data_dir.join(LOCAL_KEV_FILE),
        base_url: cve_db::NVD_FEED_BASE_URL.into(),
        kev_url: CISA_KEV_URL.into(),
        epss_url: cve_db::EPSS_CSV_GZ_URL.into(),
        debian_url: cve_db::DEBIAN_TRACKER_URL.into(),
    })
}

pub fn run_update<F>(
    data_dir: &Path,
    options: &UpdateOptions,
    mut on_progress: F,
) -> Result<UpdateSummary, String>
where
    F: FnMut(&str),
{
    let plan = plan_update(data_dir, options)?;
    let mut feeds = Vec::new();

    for feed_name in &plan.nvd_feeds {
        on_progress(&format!("[meta] {feed_name}..."));
        let meta = cve_db::fetch_meta(feed_name)?;
        if cve_db::feed_sha256(data_dir, feed_name).as_deref() == Some(meta.sha256.as_str()) {
            on_progress(&format!("[skip] {feed_name} (güncel)"));
            feeds.push(FeedUpdateResult {
                feed_name: feed_name.clone(),
                status: "skipped".into(),
                cves_indexed: 0,
                cves_rejected: 0,
                ranges_indexed: 0,
            });
            continue;
        }
        let mb = (meta.gz_size as f64) / (1024.0 * 1024.0);
        on_progress(&format!("[down] {feed_name}.json.gz ({mb:.1} MiB)..."));
        let tmp_gz = cve_db::download_feed_gz(data_dir, feed_name)?;
        on_progress(&format!("[idx ] {feed_name} -> cve.sqlite3..."));
        let res = cve_db::ingest_nvd_gz_file(
            data_dir,
            feed_name,
            &meta.last_modified,
            Some(&meta.sha256),
            tmp_gz.path(),
        )?;
        drop(tmp_gz);
        on_progress(&format!(
            "[ ok ] {feed_name}: {} CVE, {} aralık, {} reddedilen",
            res.cves_indexed, res.ranges_indexed, res.cves_rejected
        ));
        feeds.push(FeedUpdateResult {
            feed_name: feed_name.clone(),
            status: "updated".into(),
            cves_indexed: res.cves_indexed,
            cves_rejected: res.cves_rejected,
            ranges_indexed: res.ranges_indexed,
        });
    }

    let mut kev_entries = None;
    let mut kev_matched_in_db = 0usize;
    if plan.include_kev {
        on_progress("[down] CISA KEV...");
        let summary = update_kev(data_dir)?;
        kev_entries = Some(summary.entries);
        if let Some(kev_ids) = read_local_kev_ids(data_dir) {
            kev_matched_in_db = cve_db::apply_kev_ids(data_dir, &kev_ids)?;
        }
        on_progress(&format!(
            "[ ok ] CISA KEV: {} kayıt ({kev_matched_in_db} eşleşti)",
            summary.entries
        ));
    } else if let Some(kev_ids) = read_local_kev_ids(data_dir) {
        kev_matched_in_db = cve_db::apply_kev_ids(data_dir, &kev_ids)?;
    }

    let mut epss_entries = None;
    if plan.include_epss {
        on_progress("[down] EPSS skorları (.csv.gz)...");
        let tmp_gz = cve_db::download_epss_gz(data_dir)?;
        on_progress("[idx ] EPSS -> cve.sqlite3...");
        let (count, _) = cve_db::ingest_epss_gz_file(data_dir, tmp_gz.path())?;
        drop(tmp_gz);
        epss_entries = Some(count);
        on_progress(&format!("[ ok ] EPSS: {count} skor"));
    }

    let mut debian_fix_entries = None;
    if plan.include_debian {
        on_progress("[down] Debian Security Tracker JSON...");
        let tmp_json = cve_db::download_debian_tracker(data_dir)?;
        on_progress("[idx ] Debian tracker -> cve.sqlite3...");
        let (count, _) = cve_db::ingest_debian_tracker_file(data_dir, tmp_json.path())?;
        drop(tmp_json);
        debian_fix_entries = Some(count);
        on_progress(&format!("[ ok ] Debian: {count} kayıt"));
    }

    let st = cve_db::stats(data_dir);
    Ok(UpdateSummary {
        feeds,
        kev_entries,
        kev_matched_in_db,
        epss_entries,
        debian_fix_entries,
        db_cve_count: st.cve_count,
        db_range_count: st.range_count,
        db_size_bytes: st.size_bytes,
        db_path: st.path,
    })
}

pub fn purge(data_dir: &Path) -> Result<PurgeSummary, String> {
    cve_db::purge(data_dir)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_IMPORT_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_IMPORT_BYTES {
        return Err(format!("{} exceeds 16 MiB limit", path.display()));
    }
    Ok(bytes)
}

fn write_private_file(data_dir: &Path, filename: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let dest = data_dir.join(filename);
    let tmp = data_dir.join(format!(".{filename}.tmp"));
    let _ = fs::remove_file(&tmp);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("cannot replace {}: {e}", dest.display())
    })?;
    Ok(dest)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Ipv4Addr, num::NonZeroU16};

    #[test]
    fn parses_cpe_22_and_23() {
        assert_eq!(
            parse_cpe("cpe:/a:openbsd:openssh:8.2p1"),
            Some(("openbsd".into(), "openssh".into(), Some("8.2p1".into())))
        );
        assert_eq!(
            parse_cpe("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"),
            Some(("apache".into(), "http_server".into(), Some("2.4.49".into())))
        );
        assert_eq!(
            parse_cpe("cpe:/a:apache:http_server"),
            Some(("apache".into(), "http_server".into(), None))
        );
        assert_eq!(parse_cpe("not-a-cpe"), None);
    }

    #[test]
    fn compares_openssh_and_openssl_versions() {
        assert_eq!(compare_versions("8.2p1", "9.3p2"), Ordering::Less);
        assert_eq!(compare_versions("9.3p2", "9.3p2"), Ordering::Equal);
        assert_eq!(compare_versions("9.10p1", "9.3p2"), Ordering::Greater);
        assert_eq!(compare_versions("1.0.1f", "1.0.1g"), Ordering::Less);
        assert_eq!(
            compare_versions("8.2p1-4ubuntu0.5", "8.2p1"),
            Ordering::Equal
        );
    }

    #[test]
    fn detects_distro_backport_markers() {
        assert!(has_backport_marker(
            Some("8.2p1"),
            Some("Ubuntu Linux; protocol 2.0")
        ));
        assert!(has_backport_marker(Some("2.4.49-1deb11u2"), None));
        assert!(!has_backport_marker(Some("2.4.49"), Some("Unix")));
    }

    #[test]
    fn rejects_table_method_and_matches_probed_cpe() {
        let obs = vec![
            Observation::Service {
                address: Ipv4Addr::LOCALHOST,
                port: NonZeroU16::new(80).unwrap(),
                name: "http".into(),
                method: ServiceMethod::Table,
                tls: false,
                product: Some("Apache httpd".into()),
                version: Some("2.4.49".into()),
                extrainfo: None,
                cpes: vec!["cpe:/a:apache:http_server:2.4.49".into()],
                scripts: vec![],
                evidence_id: "ev-table".into(),
            },
            Observation::Service {
                address: Ipv4Addr::LOCALHOST,
                port: NonZeroU16::new(8080).unwrap(),
                name: "http".into(),
                method: ServiceMethod::Probed,
                tls: false,
                product: Some("Apache httpd".into()),
                version: Some("2.4.49".into()),
                extrainfo: None,
                cpes: vec!["cpe:/a:apache:http_server:2.4.49".into()],
                scripts: vec![],
                evidence_id: "ev-probed".into(),
            },
        ];
        let findings = match_observations(&obs, None);
        assert!(findings.iter().all(|f| f.target == "127.0.0.1:8080"));
        assert!(findings.iter().any(|f| f.id == "CVE-2021-41773" && f.kev));
        assert!(findings.iter().any(|f| f.id == "CVE-2021-42013"));
        assert!(
            findings
                .iter()
                .all(|f| f.status == FindingStatus::NeedsVerification)
        );
    }

    #[test]
    fn bundled_catalog_is_valid_and_nonempty() {
        let catalog = load_catalog(None);
        assert!(catalog.entries.len() >= 30);
    }

    #[test]
    fn parses_cpe23_update_and_checks_min_excl() {
        assert_eq!(
            parse_cpe("cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"),
            Some(("openbsd".into(), "openssh".into(), Some("8.2p1".into())))
        );
        let r = VersionRange {
            exact: None,
            min_incl: None,
            min_excl: Some("1.20.0".into()),
            max_excl: Some("1.25.0".into()),
            max_incl: None,
        };
        assert!(!range_matches(&r, "1.20.0"));
        assert!(range_matches(&r, "1.20.1"));
        assert!(range_matches(&r, "1.24.9"));
        assert!(!range_matches(&r, "1.25.0"));
    }
}
